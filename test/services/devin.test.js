import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import axios from 'axios';

vi.mock('axios', () => {
  const mockCreate = vi.fn(() => ({
    get: vi.fn(),
    post: vi.fn(),
  }));
  return {
    default: {
      create: mockCreate,
      get: vi.fn(),
    },
  };
});

vi.mock('../../src/utils/logger.js', () => ({
  logger: { child: () => ({ info: vi.fn(), warn: vi.fn(), error: vi.fn() }) },
  logAxiosError: vi.fn(),
}));

vi.mock('../../src/config.js', () => ({
  config: {
    devin: {
      apiKey: 'test-api-key',
      orgId: 'test-org',
      baseUrl: 'https://api.devin.ai/v3',
      maxAcuPerSession: 50,
      pollIntervalMs: 10,
      sessionTimeoutMs: 500,
      humanWaitMaxMs: 50,
    },
    github: {
      owner: 'test-owner',
      name: 'test-repo',
      repo: 'test-owner/test-repo',
      branch: 'main',
      token: 'ghp_testtoken',
    },
  },
}));

import {
  verifyCredentials,
  createSession,
  sendMessage,
  extractStep1Assessment,
  extractPlanOutput,
  extractLatestMessageText,
  extractMigrationPlan,
  getPullRequestUrl,
  pollUntilDone,
} from '../../src/services/devin.js';

let mockClient;

beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  vi.clearAllMocks();
  mockClient = {
    get: vi.fn(),
    post: vi.fn(),
  };
  axios.create.mockReturnValue(mockClient);
});

afterEach(() => {
  vi.useRealTimers();
});

describe('verifyCredentials', () => {
  it('returns data on success', async () => {
    mockClient.get.mockResolvedValue({
      data: { principal_type: 'service_user', service_user_name: 'dep-guard' },
    });
    const result = await verifyCredentials();
    expect(result.principal_type).toBe('service_user');
  });

  it('throws on API error', async () => {
    mockClient.get.mockRejectedValue(new Error('Unauthorized'));
    await expect(verifyCredentials()).rejects.toThrow('Unauthorized');
  });

  it('uses user_name fallback when service_user_name is missing', async () => {
    mockClient.get.mockResolvedValue({
      data: { principal_type: 'user', user_name: 'joe' },
    });
    const result = await verifyCredentials();
    expect(result.user_name).toBe('joe');
  });
});

describe('createSession', () => {
  it('creates a session and normalizes session ID', async () => {
    mockClient.post.mockResolvedValue({
      data: {
        session_id: 'abc123',
        url: 'https://devin.ai/sessions/abc123',
      },
    });
    const result = await createSession('test prompt', ['tag1'], { package: 'django', step: 1 });
    expect(result.sessionId).toBe('devin-abc123');
    expect(result.sessionUrl).toBe('https://devin.ai/sessions/abc123');
  });

  it('handles session_url and sessionId response fields', async () => {
    mockClient.post.mockResolvedValue({
      data: {
        sessionId: 'xyz',
        session_url: 'https://devin.ai/sessions/xyz',
      },
    });
    const result = await createSession('prompt', [], {});
    expect(result.sessionId).toBe('devin-xyz');
    expect(result.sessionUrl).toBe('https://devin.ai/sessions/xyz');
  });

  it('throws on API error', async () => {
    mockClient.post.mockRejectedValue(new Error('Quota exceeded'));
    await expect(createSession('prompt', [], {})).rejects.toThrow('Quota exceeded');
  });

  it('handles already-prefixed devin- session id', async () => {
    mockClient.post.mockResolvedValue({
      data: { session_id: 'devin-already', sessionUrl: 'https://devin.ai/x' },
    });
    const result = await createSession('prompt');
    expect(result.sessionId).toBe('devin-already');
  });
});

describe('sendMessage', () => {
  it('sends a message and returns data', async () => {
    mockClient.post.mockResolvedValue({ data: { ok: true } });
    const result = await sendMessage('abc', 'hello', { step: 2 });
    expect(result.ok).toBe(true);
    // normalizes session id
    expect(mockClient.post).toHaveBeenCalledWith(
      expect.stringContaining('devin-abc'),
      { message: 'hello' }
    );
  });

  it('throws on API error', async () => {
    mockClient.post.mockRejectedValue(new Error('fail'));
    await expect(sendMessage('abc', 'hello', {})).rejects.toThrow('fail');
  });

  it('handles already-prefixed session id', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    await sendMessage('devin-abc', 'msg', { step: 1 });
    expect(mockClient.post).toHaveBeenCalledWith(
      expect.stringContaining('devin-abc'),
      expect.any(Object)
    );
  });
});

describe('extractStep1Assessment', () => {
  it('parses "Affected: yes" with pinned version', async () => {
    mockClient.get.mockResolvedValue({
      data: { items: [{ content: 'Affected: yes\nPinned version: 2.28.0' }] },
    });
    const result = await extractStep1Assessment({ session: { session_id: 'devin-abc' } });
    expect(result.affected).toBe(true);
    expect(result.pinnedVersion).toBe('2.28.0');
  });

  it('parses "Affected: no"', async () => {
    mockClient.get.mockResolvedValue({
      data: { items: [{ content: 'Affected: no\nPinned version: 3.0.0' }] },
    });
    const result = await extractStep1Assessment({ session: { session_id: 'devin-abc' } });
    expect(result.affected).toBe(false);
  });

  it('detects "not affected" in text', async () => {
    mockClient.get.mockResolvedValue({
      data: { items: [{ content: 'The project is not affected by this CVE.' }] },
    });
    const result = await extractStep1Assessment({ session: { session_id: 'devin-abc' } });
    expect(result.affected).toBe(false);
  });

  it('detects "outside the affected range"', async () => {
    mockClient.get.mockResolvedValue({
      data: { items: [{ content: 'The version is outside the affected range.' }] },
    });
    const result = await extractStep1Assessment({ session: { session_id: 'devin-abc' } });
    expect(result.affected).toBe(false);
  });

  it('detects "outside affected range" (without "the")', async () => {
    mockClient.get.mockResolvedValue({
      data: { items: [{ content: 'Version is outside affected range.' }] },
    });
    const result = await extractStep1Assessment({ session: { session_id: 'devin-abc' } });
    expect(result.affected).toBe(false);
  });

  it('uses "yes" heuristic when no explicit Affected line', async () => {
    mockClient.get.mockResolvedValue({
      data: { items: [{ content: 'The package is yes affected.' }] },
    });
    const result = await extractStep1Assessment({ session: { session_id: 'devin-abc' } });
    expect(result.affected).toBe(true);
  });

  it('uses "no" heuristic fallback', async () => {
    mockClient.get.mockResolvedValue({
      data: { items: [{ content: 'no, this package is not vulnerable' }] },
    });
    const result = await extractStep1Assessment({ session: { session_id: 'devin-abc' } });
    expect(result.affected).toBe(false);
  });

  it('returns null affected when unparseable', async () => {
    mockClient.get.mockResolvedValue({
      data: { items: [{ content: 'Something completely unrelated without keywords' }] },
    });
    const result = await extractStep1Assessment({ session: { session_id: 'devin-abc' } });
    expect(result.affected).toBeNull();
  });

  it('extracts pinned version from prose format', async () => {
    mockClient.get.mockResolvedValue({
      data: { items: [{ content: 'The pinned version: 4.5.6 is vulnerable' }] },
    });
    const result = await extractStep1Assessment({ session: { session_id: 'devin-abc' } });
    expect(result.pinnedVersion).toBe('4.5.6');
  });

  it('handles session with no messages', async () => {
    mockClient.get.mockResolvedValue({ data: { items: [] } });
    const result = await extractStep1Assessment({ session: { session_id: 'devin-abc' } });
    expect(result.affected).toBeNull();
    expect(result.pinnedVersion).toBeNull();
  });

  it('handles session output directly', async () => {
    const result = await extractStep1Assessment({
      session: { output: 'Affected: yes\nPinned version: 1.0.0' },
    });
    expect(result.affected).toBe(true);
    expect(result.pinnedVersion).toBe('1.0.0');
  });

  it('handles structured_output as string', async () => {
    const result = await extractStep1Assessment({
      session: { structured_output: 'Affected: no\nPinned version: 2.0.0' },
    });
    expect(result.affected).toBe(false);
  });

  it('handles structured_output as object with plan field', async () => {
    const result = await extractStep1Assessment({
      session: { structured_output: { plan: 'Affected: yes\nPinned version: 3.0.0' } },
    });
    expect(result.affected).toBe(true);
  });

  it('handles structured_output as object with migration_plan field', async () => {
    const result = await extractStep1Assessment({
      session: { structured_output: { migration_plan: 'Affected: no' } },
    });
    expect(result.affected).toBe(false);
  });

  it('handles structured_output as object with output field', async () => {
    const result = await extractStep1Assessment({
      session: { structured_output: { output: 'Affected: yes' } },
    });
    expect(result.affected).toBe(true);
  });

  it('handles structured_output as object with text field', async () => {
    const result = await extractStep1Assessment({
      session: { structured_output: { text: 'Affected: no' } },
    });
    expect(result.affected).toBe(false);
  });

  it('handles structured_output as object falling back to JSON.stringify', async () => {
    const result = await extractStep1Assessment({
      session: { structured_output: { custom: 'Affected: yes' } },
    });
    // Falls back to JSON.stringify which includes "Affected" but may not parse correctly
    expect(result.raw).toBeTruthy();
  });

  it('handles null session', async () => {
    const result = await extractStep1Assessment({ session: null });
    expect(result.affected).toBeNull();
  });

  it('handles text field in message', async () => {
    mockClient.get.mockResolvedValue({
      data: { items: [{ text: 'Affected: yes\nPinned version: 5.0.0' }] },
    });
    const result = await extractStep1Assessment({ session: { session_id: 'devin-x' } });
    expect(result.affected).toBe(true);
  });

  it('handles message field in items', async () => {
    mockClient.get.mockResolvedValue({
      data: { items: [{ message: 'Affected: no\nPinned version: 4.0.0' }] },
    });
    const result = await extractStep1Assessment({ session: { session_id: 'devin-x' } });
    expect(result.affected).toBe(false);
  });

  it('handles content as array of parts', async () => {
    mockClient.get.mockResolvedValue({
      data: { items: [{ content: [{ text: 'Affected: yes' }, { text: 'Pinned version: 9.0.0' }] }] },
    });
    const result = await extractStep1Assessment({ session: { session_id: 'devin-x' } });
    expect(result.affected).toBe(true);
  });

  it('handles parts array', async () => {
    mockClient.get.mockResolvedValue({
      data: { items: [{ parts: [{ text: 'Affected: no' }] }] },
    });
    const result = await extractStep1Assessment({ session: { session_id: 'devin-x' } });
    expect(result.affected).toBe(false);
  });

  it('handles content as object with text', async () => {
    mockClient.get.mockResolvedValue({
      data: { items: [{ content: { text: 'Affected: yes\nPinned version: 7.0' } }] },
    });
    const result = await extractStep1Assessment({ session: { session_id: 'devin-x' } });
    expect(result.affected).toBe(true);
  });

  it('handles content.value fallback', async () => {
    mockClient.get.mockResolvedValue({
      data: { items: [{ content: { value: 'Affected: no' } }] },
    });
    const result = await extractStep1Assessment({ session: { session_id: 'devin-x' } });
    expect(result.affected).toBe(false);
  });

  it('handles content.message fallback', async () => {
    mockClient.get.mockResolvedValue({
      data: { items: [{ content: { message: 'Affected: yes' } }] },
    });
    const result = await extractStep1Assessment({ session: { session_id: 'devin-x' } });
    expect(result.affected).toBe(true);
  });

  it('handles messages key in data', async () => {
    mockClient.get.mockResolvedValue({
      data: { messages: [{ content: 'Affected: yes\nPinned version: 8.0.0' }] },
    });
    const result = await extractStep1Assessment({ session: { session_id: 'devin-abc' } });
    expect(result.affected).toBe(true);
  });

  it('handles content array with value and content sub-fields', async () => {
    mockClient.get.mockResolvedValue({
      data: { items: [{ content: [{ value: 'Affected: yes' }, { content: 'Pinned version: 11.0' }] }] },
    });
    const result = await extractStep1Assessment({ session: { session_id: 'devin-x' } });
    expect(result.affected).toBe(true);
  });

  it('handles parts with value field', async () => {
    mockClient.get.mockResolvedValue({
      data: { items: [{ parts: [{ value: 'Affected: no' }] }] },
    });
    const result = await extractStep1Assessment({ session: { session_id: 'devin-x' } });
    expect(result.affected).toBe(false);
  });

  it('handles string item directly', async () => {
    mockClient.get.mockResolvedValue({
      data: { items: ['Affected: yes\nPinned version: 12.0'] },
    });
    const result = await extractStep1Assessment({ session: { session_id: 'devin-x' } });
    expect(result.affected).toBe(true);
  });

  it('falls back to sessionId on sessionResult when session has no id', async () => {
    mockClient.get.mockResolvedValue({
      data: { items: [{ content: 'Affected: yes' }] },
    });
    const result = await extractStep1Assessment({ sessionId: 'devin-fallback', session: {} });
    expect(result.affected).toBe(true);
  });

  it('handles error when fetching messages (returns empty)', async () => {
    mockClient.get.mockRejectedValue(new Error('Network error'));
    const result = await extractStep1Assessment({ session: { session_id: 'devin-abc' } });
    expect(result.affected).toBeNull();
  });
});

describe('extractFromStructuredOutput (via extractStep1Assessment)', () => {
  it('handles null structured_output', async () => {
    const result = await extractStep1Assessment({
      session: { structured_output: null },
    });
    expect(result.affected).toBeNull();
  });

  it('handles non-string non-object structured_output', async () => {
    const result = await extractStep1Assessment({
      session: { structured_output: 42 },
    });
    // returns '' for non-string non-object
    expect(result.affected).toBeNull();
  });
});

describe('getPullRequestUrl', () => {
  it('returns url from pull_requests list', () => {
    const result = getPullRequestUrl({
      session: {
        pull_requests: [{ pr_url: 'https://github.com/owner/repo/pull/1' }],
      },
    });
    expect(result).toBe('https://github.com/owner/repo/pull/1');
  });

  it('returns url field from pull_requests list', () => {
    const result = getPullRequestUrl({
      session: {
        pull_requests: [{ url: 'https://github.com/owner/repo/pull/1b' }],
      },
    });
    expect(result).toBe('https://github.com/owner/repo/pull/1b');
  });

  it('returns last PR from list with multiple entries', () => {
    const result = getPullRequestUrl({
      session: {
        pull_requests: [
          { pr_url: 'https://github.com/owner/repo/pull/1' },
          { pr_url: 'https://github.com/owner/repo/pull/2' },
        ],
      },
    });
    expect(result).toBe('https://github.com/owner/repo/pull/2');
  });

  it('returns url from single pull_request field', () => {
    const result = getPullRequestUrl({
      session: { pull_request: { url: 'https://github.com/owner/repo/pull/2' } },
    });
    expect(result).toBe('https://github.com/owner/repo/pull/2');
  });

  it('returns url from links.pull_request', () => {
    const result = getPullRequestUrl({
      session: { links: { pull_request: { url: 'https://github.com/owner/repo/pull/3' } } },
    });
    expect(result).toBe('https://github.com/owner/repo/pull/3');
  });

  it('returns url from pull_request_url', () => {
    const result = getPullRequestUrl({
      session: { pull_request_url: 'https://github.com/owner/repo/pull/4' },
    });
    expect(result).toBe('https://github.com/owner/repo/pull/4');
  });

  it('returns url from pr_url', () => {
    const result = getPullRequestUrl({
      session: { pr_url: 'https://github.com/owner/repo/pull/5' },
    });
    expect(result).toBe('https://github.com/owner/repo/pull/5');
  });

  it('returns null when no PR info exists', () => {
    expect(getPullRequestUrl({ session: {} })).toBeNull();
  });

  it('handles flat sessionResult', () => {
    const result = getPullRequestUrl({
      pull_request: { url: 'https://github.com/owner/repo/pull/6' },
    });
    expect(result).toBe('https://github.com/owner/repo/pull/6');
  });

  it('returns null for empty pull_requests list', () => {
    expect(getPullRequestUrl({ session: { pull_requests: [] } })).toBeNull();
  });

  it('returns null for pull_requests list entry without url', () => {
    const result = getPullRequestUrl({ session: { pull_requests: [{}] } });
    expect(result).toBeNull();
  });
});

describe('pollUntilDone', () => {
  it('returns on finished status', async () => {
    mockClient.get.mockResolvedValue({
      data: { status: 'running', status_detail: 'finished' },
    });
    const result = await pollUntilDone('abc', { step: 1 });
    expect(result.stepComplete).toBe(true);
    expect(result.sessionId).toBe('devin-abc');
  });

  it('returns on exit status', async () => {
    mockClient.get
      .mockResolvedValueOnce({ data: { status: 'running', status_detail: 'working' } })
      .mockResolvedValueOnce({ data: { status: 'exit', status_detail: '' } });
    const result = await pollUntilDone('abc', { step: 1 });
    expect(result.status).toBe('exit');
  });

  it('returns timedOut when session exceeds timeout', async () => {
    mockClient.get.mockResolvedValue({
      data: { status: 'running', status_detail: 'working' },
    });
    const resultPromise = pollUntilDone('abc', { step: 1 });
    await vi.advanceTimersByTimeAsync(600);
    const result = await resultPromise;
    expect(result.timedOut).toBe(true);
  });

  it('returns blocked on suspended status', async () => {
    mockClient.get.mockResolvedValue({
      data: { status: 'suspended', status_detail: '' },
    });
    const result = await pollUntilDone('abc', { step: 1 });
    expect(result.blocked).toBe(true);
  });

  it('returns stopped on error status', async () => {
    mockClient.get.mockResolvedValue({
      data: { status: 'error', status_detail: '' },
    });
    const result = await pollUntilDone('abc', { step: 1 });
    expect(result.stopped).toBe(true);
  });

  it('completes when waiting_for_user with completeOnWaitingForUser', async () => {
    mockClient.get.mockResolvedValue({
      data: { status: 'running', status_detail: 'waiting_for_user' },
    });
    const result = await pollUntilDone('abc', {
      step: 1,
      completeOnWaitingForUser: true,
    });
    expect(result.stepComplete).toBe(true);
  });

  it('completes on waiting_for_approval with completeOnWaitingForUser', async () => {
    mockClient.get.mockResolvedValue({
      data: { status: 'running', status_detail: 'waiting_for_approval' },
    });
    const result = await pollUntilDone('abc', {
      step: 1,
      completeOnWaitingForUser: true,
    });
    expect(result.stepComplete).toBe(true);
  });

  it('returns blocked when waiting_for_user exceeds humanWaitMaxMs', async () => {
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/messages')) {
        return Promise.resolve({ data: { items: [{ content: 'waiting...' }] } });
      }
      return Promise.resolve({
        data: { status: 'running', status_detail: 'waiting_for_user' },
      });
    });
    const resultPromise = pollUntilDone('abc', { step: 1 });
    await vi.advanceTimersByTimeAsync(200);
    const result = await resultPromise;
    expect(result.blocked).toBe(true);
  });

  it('requires sawWorking before completing with mustSeeWorkingFirst', async () => {
    let callCount = 0;
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/messages')) {
        return Promise.resolve({ data: { items: [] } });
      }
      callCount++;
      if (callCount === 1) {
        return Promise.resolve({ data: { status: 'running', status_detail: 'working' } });
      }
      return Promise.resolve({ data: { status: 'running', status_detail: 'waiting_for_user' } });
    });
    const result = await pollUntilDone('abc', {
      step: 1,
      completeOnWaitingForUser: true,
      mustSeeWorkingFirst: true,
    });
    expect(result.stepComplete).toBe(true);
  });

  it('calls onProgress callback during polling', async () => {
    const onProgress = vi.fn();
    mockClient.get.mockResolvedValue({
      data: { status: 'running', status_detail: 'finished' },
    });
    await pollUntilDone('abc', { step: 1, onProgress });
    expect(onProgress).toHaveBeenCalledWith(
      expect.objectContaining({ event: 'poll' })
    );
    expect(onProgress).toHaveBeenCalledWith(
      expect.objectContaining({ event: 'complete' })
    );
  });

  it('calls onProgress with waiting event', async () => {
    const onProgress = vi.fn();
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/messages')) {
        return Promise.resolve({ data: { items: [] } });
      }
      return Promise.resolve({
        data: { status: 'running', status_detail: 'waiting_for_user' },
      });
    });
    const resultPromise = pollUntilDone('abc', { step: 1, onProgress });
    await vi.advanceTimersByTimeAsync(200);
    await resultPromise;
    expect(onProgress).toHaveBeenCalledWith(
      expect.objectContaining({ event: 'waiting' })
    );
  });

  it('calls onProgress with complete on exit', async () => {
    const onProgress = vi.fn();
    mockClient.get.mockResolvedValue({
      data: { status: 'exit', status_detail: '' },
    });
    await pollUntilDone('abc', { step: 1, onProgress });
    expect(onProgress).toHaveBeenCalledWith(
      expect.objectContaining({ event: 'complete' })
    );
  });

  it('throws when polling get fails', async () => {
    mockClient.get.mockRejectedValue(new Error('API down'));
    await expect(pollUntilDone('abc', { step: 1 })).rejects.toThrow('API down');
  });

  it('resets waitingForHumanSinceMs when status changes from waiting', async () => {
    let callCount = 0;
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/messages')) {
        return Promise.resolve({ data: { items: [] } });
      }
      callCount++;
      if (callCount === 1) {
        return Promise.resolve({ data: { status: 'running', status_detail: 'waiting_for_user' } });
      }
      if (callCount === 2) {
        return Promise.resolve({ data: { status: 'running', status_detail: 'working' } });
      }
      return Promise.resolve({ data: { status: 'running', status_detail: 'finished' } });
    });
    const result = await pollUntilDone('abc', { step: 1 });
    expect(result.stepComplete).toBe(true);
  });

  it('handles null status_detail', async () => {
    mockClient.get.mockResolvedValue({
      data: { status: 'exit' },
    });
    const result = await pollUntilDone('abc', { step: 1 });
    expect(result.status).toBe('exit');
  });

  it('uses status_enum fallback', async () => {
    mockClient.get.mockResolvedValue({
      data: { status_enum: 'exit' },
    });
    const result = await pollUntilDone('abc', { step: 1 });
    expect(result.status).toBe('exit');
  });
});

describe('extractPlanOutput', () => {
  it('returns content from extractMigrationPlan', async () => {
    const result = await extractPlanOutput({
      session: { output: 'migration plan here' },
    });
    expect(result).toBe('migration plan here');
  });

  it('returns empty string when no plan', async () => {
    const result = await extractPlanOutput({
      session: null,
    });
    expect(result).toBe('');
  });
});

describe('extractLatestMessageText', () => {
  it('returns text from session output', async () => {
    const result = await extractLatestMessageText({
      session: { output: 'hello world' },
    });
    expect(result).toBe('hello world');
  });
});

describe('extractMigrationPlan', () => {
  it('falls back to session output when no sessionId', async () => {
    const result = await extractMigrationPlan({
      session: { output: 'plan content from output' },
    });
    expect(result.content).toBe('plan content from output');
    expect(result.source).toBe('message');
  });

  it('returns empty when no content at all', async () => {
    const result = await extractMigrationPlan({ session: null });
    expect(result.content).toBe('');
  });

  it('tries attachments first when sessionId is present', async () => {
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/attachments')) {
        return Promise.resolve({ data: [] });
      }
      if (url.includes('/messages')) {
        return Promise.resolve({
          data: { items: [{ content: 'plan from messages that is long enough to be valid and more than 80 chars to pass the length check here...' }] },
        });
      }
      return Promise.resolve({ data: {} });
    });
    const result = await extractMigrationPlan({
      sessionId: 'devin-abc',
      session: { session_id: 'devin-abc' },
    });
    expect(result.content).toBeTruthy();
  });

  it('loads plan from attachment with md file', async () => {
    const longPlan = 'x'.repeat(100);
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/sessions/') && url.includes('/attachments')) {
        return Promise.resolve({
          data: [{
            name: 'migration-plan.md',
            attachment_id: '12345678-1234-1234-1234-123456789abc',
            url: 'https://app.devin.ai/attachments/12345678-1234-1234-1234-123456789abc/migration-plan.md',
            source: 'devin',
            content_type: 'text/markdown',
          }],
        });
      }
      // org attachment download
      if (url.includes('/organizations/') && !url.includes('/sessions/')) {
        return Promise.resolve({ data: longPlan });
      }
      if (url.includes('/messages')) {
        return Promise.resolve({ data: { items: [] } });
      }
      return Promise.resolve({ data: {} });
    });
    const result = await extractMigrationPlan({
      sessionId: 'devin-abc',
      session: { session_id: 'devin-abc' },
    });
    expect(result.content).toBe(longPlan);
    expect(result.source).toBe('attachment');
    expect(result.filename).toBe('migration-plan.md');
  });

  it('falls back to message attachment refs when session attachments fail', async () => {
    const longPlan = 'x'.repeat(100);
    const uuid = '12345678-1234-1234-1234-123456789abc';
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/sessions/') && url.includes('/attachments')) {
        return Promise.resolve({ data: [] }); // no session attachments
      }
      if (url.includes('/messages')) {
        return Promise.resolve({
          data: {
            items: [{
              content: `Check the plan at https://app.devin.ai/attachments/${uuid}/plan.md for details`,
            }],
          },
        });
      }
      // org attachment download
      if (url.includes('/organizations/') && !url.includes('/sessions/')) {
        return Promise.resolve({ data: longPlan });
      }
      return Promise.resolve({ data: {} });
    });
    const result = await extractMigrationPlan({
      sessionId: 'devin-abc',
      session: { session_id: 'devin-abc' },
    });
    expect(result.content).toBe(longPlan);
    expect(result.source).toBe('attachment-api');
  });

  it('handles attachment with items wrapper', async () => {
    const longPlan = 'x'.repeat(100);
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/sessions/') && url.includes('/attachments')) {
        return Promise.resolve({
          data: {
            items: [{
              name: 'plan.md',
              attachment_id: '12345678-1234-1234-1234-123456789abc',
            }],
          },
        });
      }
      if (url.includes('/organizations/') && !url.includes('/sessions/')) {
        return Promise.resolve({ data: longPlan });
      }
      if (url.includes('/messages')) {
        return Promise.resolve({ data: { items: [] } });
      }
      return Promise.resolve({ data: {} });
    });
    const result = await extractMigrationPlan({
      sessionId: 'devin-abc',
      session: { session_id: 'devin-abc' },
    });
    expect(result.content).toBe(longPlan);
  });

  it('skips short attachment content (<80 chars)', async () => {
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/sessions/') && url.includes('/attachments')) {
        return Promise.resolve({
          data: [{ name: 'plan.md', attachment_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' }],
        });
      }
      if (url.includes('/organizations/') && !url.includes('/sessions/')) {
        return Promise.resolve({ data: 'short' }); // < 80 chars
      }
      if (url.includes('/messages')) {
        return Promise.resolve({ data: { items: [] } });
      }
      return Promise.resolve({ data: {} });
    });
    const result = await extractMigrationPlan({
      sessionId: 'devin-abc',
      session: { session_id: 'devin-abc' },
    });
    // Should fall back since attachment content is too short
    expect(result.content).toBe('');
  });

  it('handles attachment download error gracefully', async () => {
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/sessions/') && url.includes('/attachments')) {
        return Promise.resolve({
          data: [{ name: 'plan.md', attachment_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' }],
        });
      }
      if (url.includes('/organizations/') && !url.includes('/sessions/')) {
        return Promise.reject(new Error('download failed'));
      }
      if (url.includes('/messages')) {
        return Promise.resolve({ data: { items: [] } });
      }
      return Promise.resolve({ data: {} });
    });
    const result = await extractMigrationPlan({
      sessionId: 'devin-abc',
      session: { session_id: 'devin-abc' },
    });
    expect(result.content).toBe('');
  });

  it('falls to message text when message has no attachment refs but enough content', async () => {
    const longContent = 'This is a long enough migration plan ' + 'x'.repeat(100);
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/sessions/') && url.includes('/attachments')) {
        return Promise.resolve({ data: [] });
      }
      if (url.includes('/messages')) {
        return Promise.resolve({
          data: { items: [{ content: longContent }] },
        });
      }
      return Promise.resolve({ data: {} });
    });
    const result = await extractMigrationPlan({
      sessionId: 'devin-abc',
      session: { session_id: 'devin-abc' },
    });
    expect(result.content).toBe(longContent);
    expect(result.source).toBe('message');
  });

  it('detects summary-only message (short + has key findings)', async () => {
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/sessions/') && url.includes('/attachments')) {
        return Promise.resolve({ data: [] });
      }
      if (url.includes('/messages')) {
        return Promise.resolve({
          data: { items: [{ content: 'key findings: short summary' }] },
        });
      }
      return Promise.resolve({ data: {} });
    });
    const result = await extractMigrationPlan({
      sessionId: 'devin-abc',
      session: { session_id: 'devin-abc' },
    });
    expect(result.content).toBe('');
  });

  it('strips ephemeral attachment metadata from message', async () => {
    const planContent = 'Migration plan content ' + 'x'.repeat(100);
    const msgWithMetadata = `${planContent} {"url": "https://app.devin.ai/attachments/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/plan.md", "file_size_bytes": 500}`;
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/sessions/') && url.includes('/attachments')) {
        return Promise.resolve({ data: [] });
      }
      if (url.includes('/organizations/') && !url.includes('/sessions/')) {
        return Promise.reject(new Error('not found'));
      }
      if (url.includes('/messages')) {
        return Promise.resolve({
          data: { items: [{ content: msgWithMetadata }] },
        });
      }
      return Promise.resolve({ data: {} });
    });
    const result = await extractMigrationPlan({
      sessionId: 'devin-abc',
      session: { session_id: 'devin-abc' },
    });
    // Should strip the metadata and return the plan
    expect(result.content).not.toContain('file_size_bytes');
  });

  it('falls back to session output when sessionResult has output', async () => {
    const result = await extractMigrationPlan({
      session: { output: 'plan from session output field' },
    });
    expect(result.content).toBe('plan from session output field');
    expect(result.source).toBe('message');
  });

  it('handles expected bytes detection for summary-only filtering', async () => {
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/sessions/') && url.includes('/attachments')) {
        return Promise.resolve({ data: [] });
      }
      if (url.includes('/messages')) {
        return Promise.resolve({
          data: {
            items: [{
              content: 'short summary file_size_bytes: 50000',
            }],
          },
        });
      }
      return Promise.resolve({ data: {} });
    });
    const result = await extractMigrationPlan({
      sessionId: 'devin-abc',
      session: { session_id: 'devin-abc' },
    });
    // summary only detection: short text with large expected bytes
    expect(result.content).toBe('');
  });

  it('handles attachment with non-md file that has url', async () => {
    const longPlan = 'x'.repeat(100);
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/sessions/') && url.includes('/attachments')) {
        return Promise.resolve({
          data: [{
            name: 'output.txt',
            url: 'https://example.com/file.txt',
          }],
        });
      }
      if (url.includes('/messages')) {
        return Promise.resolve({ data: { items: [] } });
      }
      return Promise.resolve({ data: {} });
    });
    // Fall back since no md candidate and downloadAttachmentContent would need axios.get
    axios.get.mockResolvedValue({ data: longPlan });
    const result = await extractMigrationPlan({
      sessionId: 'devin-abc',
      session: { session_id: 'devin-abc' },
    });
    expect(result.content).toBe(longPlan);
  });

  it('handles fetchPlanFromAttachments error', async () => {
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/attachments')) {
        return Promise.reject(new Error('API error'));
      }
      if (url.includes('/messages')) {
        return Promise.resolve({ data: { items: [] } });
      }
      return Promise.resolve({ data: {} });
    });
    const result = await extractMigrationPlan({
      sessionId: 'devin-abc',
      session: { session_id: 'devin-abc' },
    });
    expect(result.content).toBe('');
  });

  it('uses sessionResult.sessionId when session has no id', async () => {
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/attachments')) {
        return Promise.resolve({ data: [] });
      }
      if (url.includes('/messages')) {
        return Promise.resolve({ data: { items: [] } });
      }
      return Promise.resolve({ data: {} });
    });
    const result = await extractMigrationPlan({
      sessionId: 'devin-fallback',
      session: {},
    });
    expect(result.content).toBe('');
  });

  it('handles duplicate attachment refs in messages (deduplication)', async () => {
    const longPlan = 'x'.repeat(100);
    const uuid = '12345678-1234-1234-1234-123456789abc';
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/sessions/') && url.includes('/attachments')) {
        return Promise.resolve({ data: [] });
      }
      if (url.includes('/messages')) {
        return Promise.resolve({
          data: {
            items: [{
              content: `See https://app.devin.ai/attachments/${uuid}/plan.md and also https://app.devin.ai/attachments/${uuid}/plan.md for the plan`,
            }],
          },
        });
      }
      if (url.includes('/organizations/') && !url.includes('/sessions/')) {
        return Promise.resolve({ data: longPlan });
      }
      return Promise.resolve({ data: {} });
    });
    const result = await extractMigrationPlan({
      sessionId: 'devin-abc',
      session: { session_id: 'devin-abc' },
    });
    expect(result.content).toBe(longPlan);
  });

  it('handles JSON url format in message text', async () => {
    const longPlan = 'x'.repeat(100);
    const uuid = '12345678-1234-1234-1234-123456789abc';
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/sessions/') && url.includes('/attachments')) {
        return Promise.resolve({ data: [] });
      }
      if (url.includes('/messages')) {
        return Promise.resolve({
          data: {
            items: [{
              content: `{"url": "https://app.devin.ai/attachments/${uuid}/plan.md"}`,
            }],
          },
        });
      }
      if (url.includes('/organizations/') && !url.includes('/sessions/')) {
        return Promise.resolve({ data: longPlan });
      }
      return Promise.resolve({ data: {} });
    });
    const result = await extractMigrationPlan({
      sessionId: 'devin-abc',
      session: { session_id: 'devin-abc' },
    });
    expect(result.content).toBe(longPlan);
  });

  it('handles attachment with url containing devin.ai domain for auth', async () => {
    const longPlan = 'x'.repeat(100);
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/sessions/') && url.includes('/attachments')) {
        return Promise.resolve({
          data: [{
            name: 'plan.md',
            url: 'https://files.devin.ai/download/plan.md',
          }],
        });
      }
      if (url.includes('/organizations/') && !url.includes('/sessions/')) {
        return Promise.reject(new Error('not via org api'));
      }
      if (url.includes('/messages')) {
        return Promise.resolve({ data: { items: [] } });
      }
      return Promise.resolve({ data: {} });
    });
    // downloadAttachmentText uses axios.get directly
    axios.get.mockResolvedValue({ data: longPlan });
    const result = await extractMigrationPlan({
      sessionId: 'devin-abc',
      session: { session_id: 'devin-abc' },
    });
    expect(result.content).toBe(longPlan);
  });

  it('handles downloadAttachmentText returning non-string data', async () => {
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/sessions/') && url.includes('/attachments')) {
        return Promise.resolve({
          data: [{
            name: 'plan.md',
            url: 'https://example.com/plan.md',
          }],
        });
      }
      if (url.includes('/organizations/') && !url.includes('/sessions/')) {
        return Promise.reject(new Error('fail'));
      }
      if (url.includes('/messages')) {
        return Promise.resolve({ data: { items: [] } });
      }
      return Promise.resolve({ data: {} });
    });
    axios.get.mockResolvedValue({ data: { toString: () => 'x'.repeat(100) } });
    const result = await extractMigrationPlan({
      sessionId: 'devin-abc',
      session: { session_id: 'devin-abc' },
    });
    expect(result.content).toBeTruthy();
  });

  it('handles downloadAttachmentText failure with fallback', async () => {
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/sessions/') && url.includes('/attachments')) {
        return Promise.resolve({
          data: [{
            name: 'plan.md',
            url: 'https://example.com/plan.md',
          }],
        });
      }
      if (url.includes('/organizations/') && !url.includes('/sessions/')) {
        return Promise.reject(new Error('fail'));
      }
      if (url.includes('/messages')) {
        return Promise.resolve({ data: { items: [] } });
      }
      return Promise.resolve({ data: {} });
    });
    axios.get.mockRejectedValue(new Error('download failed'));
    const result = await extractMigrationPlan({
      sessionId: 'devin-abc',
      session: { session_id: 'devin-abc' },
    });
    // Falls through to session output
    expect(result.content).toBe('');
  });

  it('skips attachment without url or attachment_id', async () => {
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/sessions/') && url.includes('/attachments')) {
        return Promise.resolve({
          data: [{ name: 'plan.md' }], // no url, no attachment_id
        });
      }
      if (url.includes('/messages')) {
        return Promise.resolve({ data: { items: [] } });
      }
      return Promise.resolve({ data: {} });
    });
    const result = await extractMigrationPlan({
      sessionId: 'devin-abc',
      session: { session_id: 'devin-abc' },
    });
    expect(result.content).toBe('');
  });

  it('handles attachment url with embedded devin.ai reference for parsing', async () => {
    const longPlan = 'x'.repeat(100);
    const uuid = '12345678-1234-1234-1234-123456789abc';
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/sessions/') && url.includes('/attachments')) {
        return Promise.resolve({
          data: [{
            name: 'plan.md',
            url: `https://app.devin.ai/attachments/${uuid}/plan.md`,
            attachment_id: uuid,
          }],
        });
      }
      if (url.includes('/organizations/') && !url.includes('/sessions/')) {
        return Promise.resolve({ data: longPlan });
      }
      if (url.includes('/messages')) {
        return Promise.resolve({ data: { items: [] } });
      }
      return Promise.resolve({ data: {} });
    });
    const result = await extractMigrationPlan({
      sessionId: 'devin-abc',
      session: { session_id: 'devin-abc' },
    });
    expect(result.content).toBe(longPlan);
    expect(result.source).toBe('attachment');
  });

  it('handles org attachment returning non-string data', async () => {
    mockClient.get.mockImplementation((url) => {
      if (url.includes('/sessions/') && url.includes('/attachments')) {
        return Promise.resolve({
          data: [{
            name: 'plan.md',
            attachment_id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
          }],
        });
      }
      if (url.includes('/organizations/') && !url.includes('/sessions/')) {
        return Promise.resolve({ data: 12345 }); // non-string, toString → "12345" (short)
      }
      if (url.includes('/messages')) {
        return Promise.resolve({ data: { items: [] } });
      }
      return Promise.resolve({ data: {} });
    });
    const result = await extractMigrationPlan({
      sessionId: 'devin-abc',
      session: { session_id: 'devin-abc' },
    });
    // "12345" is < 80 chars, so null from downloadAttachmentViaOrgApi
    expect(result.content).toBe('');
  });
});
