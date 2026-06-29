import { describe, it, expect, vi, beforeEach } from 'vitest';
import axios from 'axios';

vi.mock('axios', () => {
  const mockCreate = vi.fn(() => ({
    get: vi.fn(),
    post: vi.fn(),
  }));
  return {
    default: {
      create: mockCreate,
    },
  };
});

vi.mock('../../src/utils/logger.js', () => ({
  logger: { child: () => ({ info: vi.fn(), warn: vi.fn(), error: vi.fn() }) },
  logAxiosError: vi.fn(),
}));

vi.mock('../../src/config.js', () => ({
  config: {
    github: {
      owner: 'test-owner',
      name: 'test-repo',
      repo: 'test-owner/test-repo',
      branch: 'main',
      token: 'ghp_testtoken',
      progressCommentIntervalMs: 120000,
    },
    thresholds: {
      cvssCritical: 9.0,
      cvssHigh: 7.0,
      eolWarningDays: 90,
    },
  },
}));

import {
  verifyGithubAccess,
  createIssue,
  commentOutcome,
  commentNotAffected,
  commentProgress,
  commentMigrationPlan,
  commentFailure,
  createProgressReporter,
} from '../../src/services/github.js';

let mockClient;

beforeEach(() => {
  vi.clearAllMocks();
  mockClient = {
    get: vi.fn(),
    post: vi.fn(),
  };
  axios.create.mockReturnValue(mockClient);
});

describe('verifyGithubAccess', () => {
  it('succeeds when both /user and /repos calls pass', async () => {
    mockClient.get.mockResolvedValue({ data: {} });
    await expect(verifyGithubAccess()).resolves.toBeUndefined();
    expect(mockClient.get).toHaveBeenCalledTimes(2);
  });

  it('throws on auth failure', async () => {
    mockClient.get.mockRejectedValue(new Error('Unauthorized'));
    await expect(verifyGithubAccess()).rejects.toThrow('Unauthorized');
  });

  it('logs 403 hint for "Resource not accessible" error', async () => {
    const err = new Error('Forbidden');
    err.response = {
      status: 403,
      data: { message: 'Resource not accessible by personal access token' },
    };
    mockClient.get.mockRejectedValue(err);
    await expect(verifyGithubAccess()).rejects.toThrow('Forbidden');
  });

  it('logs 403 hint for "Must have admin rights" error', async () => {
    const err = new Error('Forbidden');
    err.response = {
      status: 403,
      data: { message: 'Must have admin rights to Repository.' },
    };
    mockClient.get.mockRejectedValue(err);
    await expect(verifyGithubAccess()).rejects.toThrow('Forbidden');
  });

  it('handles 403 with unknown message (no hint)', async () => {
    const err = new Error('Forbidden');
    err.response = {
      status: 403,
      data: { message: 'Some other 403 reason' },
    };
    mockClient.get.mockRejectedValue(err);
    await expect(verifyGithubAccess()).rejects.toThrow('Forbidden');
  });

  it('handles 403 with empty/no message', async () => {
    const err = new Error('Forbidden');
    err.response = { status: 403, data: {} };
    mockClient.get.mockRejectedValue(err);
    await expect(verifyGithubAccess()).rejects.toThrow('Forbidden');
  });

  it('handles non-403 errors without hint', async () => {
    const err = new Error('Not Found');
    err.response = { status: 404, data: {} };
    mockClient.get.mockRejectedValue(err);
    await expect(verifyGithubAccess()).rejects.toThrow('Not Found');
  });
});

describe('createIssue', () => {
  it('creates a CVE issue and returns number/url', async () => {
    mockClient.post.mockResolvedValue({
      data: { number: 42, html_url: 'https://github.com/owner/repo/issues/42' },
    });
    const payload = { type: 'CVE', package: 'django', cve_id: 'CVE-2024-1', cvss_score: 9.5 };
    const triageResult = { pinnedVersion: '3.2.1', decision: 'CRITICAL', reason: 'high' };
    const devinSession = { sessionId: 'devin-abc', sessionUrl: 'https://devin.ai/sessions/abc' };
    const issue = await createIssue(payload, triageResult, devinSession);
    expect(issue.number).toBe(42);
    expect(issue.url).toBe('https://github.com/owner/repo/issues/42');
  });

  it('creates an EOL issue', async () => {
    mockClient.post.mockResolvedValue({
      data: { number: 43, html_url: 'https://github.com/owner/repo/issues/43' },
    });
    const payload = { type: 'EOL', package: 'python', eol_date: '2025-10-01' };
    const triageResult = { pinnedVersion: '3.8.0', decision: 'EOL', reason: 'eol', daysUntilEol: 30 };
    const issue = await createIssue(payload, triageResult, null);
    expect(issue.number).toBe(43);
    const reqBody = mockClient.post.mock.calls[0][1];
    expect(reqBody.title).toContain('[EOL]');
    expect(reqBody.body).toContain('Days until EOL');
  });

  it('throws on API error', async () => {
    mockClient.post.mockRejectedValue(new Error('API error'));
    await expect(createIssue({ type: 'CVE', package: 'pkg' }, {}, null)).rejects.toThrow('API error');
  });

  it('handles missing session and pinnedVersion', async () => {
    mockClient.post.mockResolvedValue({
      data: { number: 44, html_url: 'https://github.com/owner/repo/issues/44' },
    });
    const issue = await createIssue(
      { type: 'CVE', package: 'pkg', cve_id: 'C', cvss_score: 8 },
      { decision: 'HIGH' },
      null
    );
    expect(issue.number).toBe(44);
    const body = mockClient.post.mock.calls[0][1].body;
    expect(body).toContain('unknown');
    expect(body).toContain('N/A');
  });
});

describe('commentMigrationPlan', () => {
  it('posts plan as a single comment when short', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    const result = await commentMigrationPlan(42, {
      content: 'Short plan content',
      filename: 'migration-plan.md',
      source: 'attachment',
      session: { sessionId: 'devin-abc', sessionUrl: 'url' },
    });
    expect(result).toBe(true);
    expect(mockClient.post).toHaveBeenCalledOnce();
  });

  it('splits oversized plan into multiple comments', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    const longContent = 'x\n\n'.repeat(25000);
    const result = await commentMigrationPlan(42, {
      content: longContent,
      filename: null,
      source: 'message',
      session: null,
    });
    expect(result).toBe(true);
    expect(mockClient.post.mock.calls.length).toBeGreaterThan(1);
  });

  it('posts fallback when content is empty but session is present', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    const result = await commentMigrationPlan(42, {
      content: '',
      filename: null,
      source: null,
      session: { sessionId: 'devin-abc' },
    });
    expect(result).toBe(false);
    expect(mockClient.post).toHaveBeenCalledOnce(); // fallback comment
  });

  it('returns false when content is empty and no session', async () => {
    const result = await commentMigrationPlan(42, {
      content: '',
      filename: null,
      source: null,
      session: null,
    });
    expect(result).toBe(false);
  });

  it('handles null content', async () => {
    const result = await commentMigrationPlan(42, {
      content: null,
      session: null,
    });
    expect(result).toBe(false);
  });

  it('returns false when all chunk posts fail', async () => {
    mockClient.post.mockRejectedValue(new Error('fail'));
    const result = await commentMigrationPlan(42, {
      content: 'valid plan content',
      session: null,
    });
    expect(result).toBe(false);
  });
});

describe('commentOutcome', () => {
  it('posts an outcome comment with all fields', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    await commentOutcome(42, {
      step1Result: { pinnedVersion: '1.0.0' },
      step2Result: { blocked: true },
      step3Result: { timedOut: true },
      plan: 'some plan',
      planFilename: 'plan.md',
      prUrl: 'https://github.com/owner/repo/pull/1',
      elapsedMs: 60000,
      devinSession: { sessionId: 'devin-abc', sessionUrl: 'https://devin.ai/sessions/abc' },
    });
    expect(mockClient.post).toHaveBeenCalledOnce();
    const body = mockClient.post.mock.calls[0][1].body;
    expect(body).toContain('Remediation outcome');
    expect(body).toContain('https://github.com/owner/repo/pull/1');
    expect(body).toContain('plan.md');
  });

  it('falls back to PR url from step3Result', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    await commentOutcome(42, {
      step1Result: {},
      step2Result: {},
      step3Result: { session: { pull_request: { url: 'https://github.com/x/y/pull/5' } } },
      plan: '',
      elapsedMs: null,
    });
    const body = mockClient.post.mock.calls[0][1].body;
    expect(body).toContain('https://github.com/x/y/pull/5');
  });

  it('shows "Not available" when no PR url', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    await commentOutcome(42, {
      step1Result: {},
      step2Result: {},
      step3Result: {},
    });
    const body = mockClient.post.mock.calls[0][1].body;
    expect(body).toContain('Not available');
  });

  it('throws and logs 403 hint', async () => {
    const err = new Error('Forbidden');
    err.response = {
      status: 403,
      data: { message: 'Resource not accessible by personal access token' },
    };
    mockClient.post.mockRejectedValue(err);
    await expect(commentOutcome(42, {})).rejects.toThrow('Forbidden');
  });

  it('throws on non-403 error', async () => {
    const err = new Error('Server error');
    err.response = { status: 500, data: {} };
    mockClient.post.mockRejectedValue(err);
    await expect(commentOutcome(42, {})).rejects.toThrow('Server error');
  });
});

describe('commentNotAffected', () => {
  it('posts a not-affected comment', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    await commentNotAffected(42, { pinnedVersion: '1.0.0', affected: false });
    expect(mockClient.post).toHaveBeenCalledOnce();
    const body = mockClient.post.mock.calls[0][1].body;
    expect(body).toContain('Not affected');
    expect(body).toContain('1.0.0');
  });

  it('handles missing pinnedVersion', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    await commentNotAffected(42, {});
    const body = mockClient.post.mock.calls[0][1].body;
    expect(body).toContain('Not affected');
  });

  it('handles 403 error gracefully (does not throw)', async () => {
    const err = new Error('Forbidden');
    err.response = {
      status: 403,
      data: { message: 'Must have admin rights to Repository.' },
    };
    mockClient.post.mockRejectedValue(err);
    await expect(commentNotAffected(42, {})).resolves.toBeUndefined();
  });
});

describe('commentFailure', () => {
  it('posts a failure comment with context', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    await commentFailure(42, 2, 'Devin session timed out', {
      sessionId: 'devin-abc',
      sessionUrl: 'https://devin.ai/sessions/abc',
    });
    expect(mockClient.post).toHaveBeenCalledOnce();
    const body = mockClient.post.mock.calls[0][1].body;
    expect(body).toContain('Remediation failed');
    expect(body).toContain('step 2');
    expect(body).toContain('timed out');
    expect(body).toContain('devin-abc');
  });

  it('posts without context', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    await commentFailure(42, 1, 'error');
    const body = mockClient.post.mock.calls[0][1].body;
    expect(body).toContain('step 1');
  });

  it('handles 403 error gracefully', async () => {
    const err = new Error('Forbidden');
    err.response = {
      status: 403,
      data: { message: 'Resource not accessible by personal access token' },
    };
    mockClient.post.mockRejectedValue(err);
    await expect(commentFailure(42, 1, 'error')).resolves.toBeUndefined();
  });

  it('handles non-403 error gracefully', async () => {
    mockClient.post.mockRejectedValue(new Error('fail'));
    await expect(commentFailure(42, 1, 'error')).resolves.toBeUndefined();
  });
});

describe('commentProgress', () => {
  it('posts a progress comment and returns true', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    const result = await commentProgress(42, {
      step: 1,
      phase: 'started',
      message: 'Working',
    });
    expect(result).toBe(true);
  });

  it('includes status and statusDetail in body', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    await commentProgress(42, {
      step: 2,
      phase: 'polling',
      status: 'running',
      statusDetail: 'working',
      elapsed: '30s',
      message: 'Processing',
    });
    const body = mockClient.post.mock.calls[0][1].body;
    expect(body).toContain('running');
    expect(body).toContain('working');
  });

  it('handles unknown phase heading', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    await commentProgress(42, {
      step: 1,
      phase: 'custom_phase',
      message: 'Custom update',
    });
    const body = mockClient.post.mock.calls[0][1].body;
    expect(body).toContain('Update');
  });

  it('handles unknown step label', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    await commentProgress(42, {
      step: 99,
      phase: 'started',
    });
    const body = mockClient.post.mock.calls[0][1].body;
    expect(body).toContain('Step 99');
  });

  it('returns false on API error', async () => {
    mockClient.post.mockRejectedValue(new Error('fail'));
    const result = await commentProgress(42, { step: 1, phase: 'started' });
    expect(result).toBe(false);
  });

  it('includes extras in progress body', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    await commentProgress(42, {
      step: 1,
      phase: 'complete',
      extras: ['- **Test**: passed'],
    });
    const body = mockClient.post.mock.calls[0][1].body;
    expect(body).toContain('Test');
  });

  it('includes session link', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    await commentProgress(42, {
      step: 1,
      phase: 'started',
      session: { sessionId: 'devin-abc', url: 'https://devin.ai/x' },
    });
    const body = mockClient.post.mock.calls[0][1].body;
    expect(body).toContain('devin-abc');
  });
});

describe('createProgressReporter', () => {
  it('stepStarted posts immediately', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    const reporter = createProgressReporter(42, { sessionId: 'devin-abc' });
    const result = await reporter.stepStarted(1, 'Starting');
    expect(result).toBe(true);
  });

  it('stepStarted uses default message when none provided', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    const reporter = createProgressReporter(42, { sessionId: 'devin-abc' });
    await reporter.stepStarted(1);
    const body = mockClient.post.mock.calls[0][1].body;
    expect(body).toContain('Devin is working on this step');
  });

  it('poll throttles repeated calls with same fingerprint', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    const reporter = createProgressReporter(42, { sessionId: 'devin-abc' });
    const r1 = await reporter.poll(1, { status: 'running', statusDetail: 'working', elapsed: '5s' });
    expect(r1).toBe(true);
    const r2 = await reporter.poll(1, { status: 'running', statusDetail: 'working', elapsed: '10s' });
    expect(r2).toBe(false);
  });

  it('poll allows when status changes', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    const reporter = createProgressReporter(42, { sessionId: 'devin-abc' });
    await reporter.poll(1, { status: 'running', statusDetail: 'working', elapsed: '5s' });
    const r2 = await reporter.poll(1, { status: 'running', statusDetail: 'finished', elapsed: '10s' });
    expect(r2).toBe(true);
  });

  it('messageSent posts with force', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    const reporter = createProgressReporter(42, { sessionId: 'devin-abc' });
    const result = await reporter.messageSent(2, 'Sent instruction');
    expect(result).toBe(true);
  });

  it('messageSent uses default message', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    const reporter = createProgressReporter(42, { sessionId: 'devin-abc' });
    await reporter.messageSent(2);
    const body = mockClient.post.mock.calls[0][1].body;
    expect(body).toContain('Follow-up instruction sent');
  });

  it('waiting posts with force and includes excerpt', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    const reporter = createProgressReporter(42, { sessionId: 'devin-abc' });
    const result = await reporter.waiting(1, {
      status: 'running',
      statusDetail: 'waiting_for_user',
      elapsed: '30s',
      excerpt: 'Please approve the changes.',
    });
    expect(result).toBe(true);
    const body = mockClient.post.mock.calls[0][1].body;
    expect(body).toContain('Please approve');
  });

  it('waiting handles empty excerpt', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    const reporter = createProgressReporter(42, { sessionId: 'devin-abc' });
    await reporter.waiting(1, {
      status: 'running',
      statusDetail: 'waiting_for_user',
      elapsed: '30s',
      excerpt: '',
    });
    const body = mockClient.post.mock.calls[0][1].body;
    expect(body).toContain('Devin paused');
  });

  it('stepComplete posts with extras and default message', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    const reporter = createProgressReporter(42, { sessionId: 'devin-abc' });
    const result = await reporter.stepComplete(1, {
      extras: ['- **Version**: 1.0.0'],
      elapsed: '60s',
    });
    expect(result).toBe(true);
    const body = mockClient.post.mock.calls[0][1].body;
    expect(body).toContain('finished successfully');
  });

  it('stepComplete with custom message', async () => {
    mockClient.post.mockResolvedValue({ data: {} });
    const reporter = createProgressReporter(42, { sessionId: 'devin-abc' });
    await reporter.stepComplete(1, { message: 'Done!', extras: [] });
    const body = mockClient.post.mock.calls[0][1].body;
    expect(body).toContain('Done!');
  });
});

describe('buildAuthHeader via axios.create call', () => {
  it('uses token prefix for classic PATs (ghp_)', async () => {
    mockClient.post.mockResolvedValue({
      data: { number: 1, html_url: 'https://github.com/x/y/issues/1' },
    });
    await createIssue({ type: 'CVE', package: 'p', cve_id: 'C', cvss_score: 8 }, { pinnedVersion: '1' }, null);
    const createCall = axios.create.mock.calls[axios.create.mock.calls.length - 1][0];
    expect(createCall.headers.Authorization).toMatch(/^token ghp_/);
  });
});
