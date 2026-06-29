import { describe, it, expect, vi, beforeEach } from 'vitest';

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
    devin: {
      apiKey: 'test-key',
      orgId: 'test-org',
      baseUrl: 'https://api.devin.ai/v3',
      pollIntervalMs: 100,
      sessionTimeoutMs: 60000,
      humanWaitMaxMs: 5000,
    },
    thresholds: {
      cvssCritical: 9.0,
      cvssHigh: 7.0,
      eolWarningDays: 90,
    },
  },
}));

vi.mock('../../src/services/inventory.js', () => ({
  fetch: vi.fn(),
}));

vi.mock('../../src/services/triage.js', () => ({
  assess: vi.fn(),
}));

vi.mock('../../src/services/github.js', () => ({
  createIssue: vi.fn(),
  createProgressReporter: vi.fn(),
  commentNotAffected: vi.fn(),
  commentOutcome: vi.fn(),
  commentFailure: vi.fn(),
  commentMigrationPlan: vi.fn(),
}));

vi.mock('../../src/services/devin.js', () => ({
  createSession: vi.fn(),
  sendMessage: vi.fn(),
  pollUntilDone: vi.fn(),
  extractStep1Assessment: vi.fn(),
  extractMigrationPlan: vi.fn(),
  getPullRequestUrl: vi.fn(),
}));

vi.mock('../../src/prompts/step1-assess.js', () => ({
  buildStep1Prompt: vi.fn(() => 'step1 prompt'),
}));
vi.mock('../../src/prompts/step2-plan.js', () => ({
  buildStep2Prompt: vi.fn(() => 'step2 prompt'),
}));
vi.mock('../../src/prompts/step3-execute.js', () => ({
  buildStep3Prompt: vi.fn(() => 'step3 prompt'),
}));

import { orchestrate } from '../../src/services/orchestrator.js';
import * as inventory from '../../src/services/inventory.js';
import * as triage from '../../src/services/triage.js';
import * as github from '../../src/services/github.js';
import * as devin from '../../src/services/devin.js';

const cvePayload = {
  type: 'CVE',
  package: 'django',
  cve_id: 'CVE-2024-1234',
  cvss_score: 9.5,
  affected_range: '>=3.0 <3.2.2',
  description: 'SQL injection',
  severity: 'critical',
  published: '2024-01-01',
  ecosystem: 'pip',
  source: 'nvd',
};

function setupMocksForFullRun() {
  const progressReporter = {
    stepStarted: vi.fn().mockResolvedValue(true),
    messageSent: vi.fn().mockResolvedValue(true),
    poll: vi.fn().mockResolvedValue(true),
    waiting: vi.fn().mockResolvedValue(true),
    stepComplete: vi.fn().mockResolvedValue(true),
  };

  inventory.fetch.mockResolvedValue(new Map());
  triage.assess.mockReturnValue({
    affected: true,
    decision: 'CRITICAL',
    reason: 'high CVSS',
    pinnedVersion: '3.2.0',
  });
  devin.createSession.mockResolvedValue({
    sessionId: 'devin-abc',
    sessionUrl: 'https://devin.ai/sessions/abc',
  });
  github.createIssue.mockResolvedValue({
    number: 42,
    url: 'https://github.com/owner/repo/issues/42',
  });
  github.createProgressReporter.mockReturnValue(progressReporter);
  devin.pollUntilDone.mockResolvedValue({
    session: { session_id: 'devin-abc' },
    sessionId: 'devin-abc',
    stepComplete: true,
  });
  devin.extractStep1Assessment.mockResolvedValue({
    affected: true,
    pinnedVersion: '3.2.0',
  });
  devin.sendMessage.mockResolvedValue({});
  devin.extractMigrationPlan.mockResolvedValue({
    content: 'migration plan content',
    filename: 'migration-plan.md',
    source: 'attachment',
  });
  github.commentMigrationPlan.mockResolvedValue(true);
  devin.getPullRequestUrl.mockReturnValue('https://github.com/owner/repo/pull/1');
  github.commentOutcome.mockResolvedValue();

  return progressReporter;
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe('orchestrate', () => {
  it('runs the full happy path', async () => {
    setupMocksForFullRun();

    await orchestrate(cvePayload);

    expect(inventory.fetch).toHaveBeenCalledOnce();
    expect(triage.assess).toHaveBeenCalledOnce();
    expect(devin.createSession).toHaveBeenCalledOnce();
    expect(github.createIssue).toHaveBeenCalledOnce();
    expect(devin.pollUntilDone).toHaveBeenCalledTimes(3);
    expect(devin.sendMessage).toHaveBeenCalledTimes(2);
    expect(github.commentOutcome).toHaveBeenCalledOnce();
  });

  it('returns early for LOG_ONLY (below threshold)', async () => {
    inventory.fetch.mockResolvedValue(null);
    triage.assess.mockReturnValue({
      affected: false,
      decision: 'LOG_ONLY',
      reason: 'CVSS below threshold',
    });

    await orchestrate(cvePayload);

    expect(devin.createSession).not.toHaveBeenCalled();
    expect(github.createIssue).not.toHaveBeenCalled();
  });

  it('returns early for not-affected after step 1', async () => {
    setupMocksForFullRun();
    devin.extractStep1Assessment.mockResolvedValue({
      affected: false,
      pinnedVersion: '4.0.0',
    });

    await orchestrate(cvePayload);

    expect(github.commentNotAffected).toHaveBeenCalledOnce();
    expect(devin.sendMessage).not.toHaveBeenCalled();
  });

  it('handles step 1 timedOut', async () => {
    setupMocksForFullRun();
    devin.pollUntilDone.mockResolvedValueOnce({ timedOut: true, sessionId: 'devin-abc' });

    await orchestrate(cvePayload);

    expect(github.commentFailure).toHaveBeenCalledWith(
      42,
      1,
      expect.stringContaining('timed out'),
      expect.any(Object)
    );
  });

  it('handles step 1 blocked', async () => {
    setupMocksForFullRun();
    devin.pollUntilDone.mockResolvedValueOnce({ blocked: true, sessionId: 'devin-abc' });

    await orchestrate(cvePayload);

    expect(github.commentFailure).toHaveBeenCalledWith(
      42,
      1,
      expect.stringContaining('blocked'),
      expect.any(Object)
    );
  });

  it('handles step 1 stopped', async () => {
    setupMocksForFullRun();
    devin.pollUntilDone.mockResolvedValueOnce({
      stopped: true,
      sessionId: 'devin-abc',
      status: 'error',
    });

    await orchestrate(cvePayload);

    expect(github.commentFailure).toHaveBeenCalledWith(
      42,
      1,
      expect.stringContaining('stopped'),
      expect.any(Object)
    );
  });

  it('handles step 2 failure', async () => {
    setupMocksForFullRun();
    devin.pollUntilDone
      .mockResolvedValueOnce({ session: {}, sessionId: 'devin-abc', stepComplete: true })
      .mockResolvedValueOnce({ timedOut: true, sessionId: 'devin-abc' });

    await orchestrate(cvePayload);

    expect(github.commentFailure).toHaveBeenCalledWith(
      42,
      2,
      expect.stringContaining('timed out'),
      expect.any(Object)
    );
  });

  it('handles step 3 failure', async () => {
    setupMocksForFullRun();
    devin.pollUntilDone
      .mockResolvedValueOnce({ session: {}, sessionId: 'devin-abc', stepComplete: true })
      .mockResolvedValueOnce({ session: {}, sessionId: 'devin-abc', stepComplete: true })
      .mockResolvedValueOnce({ blocked: true, sessionId: 'devin-abc' });

    await orchestrate(cvePayload);

    expect(github.commentFailure).toHaveBeenCalledWith(
      42,
      3,
      expect.stringContaining('blocked'),
      expect.any(Object)
    );
  });

  it('handles plan not available (empty plan)', async () => {
    setupMocksForFullRun();
    devin.extractMigrationPlan.mockResolvedValue({
      content: '',
      filename: null,
      source: null,
    });
    github.commentMigrationPlan.mockResolvedValue(false);

    await orchestrate(cvePayload);

    expect(github.commentFailure).toHaveBeenCalledWith(
      42,
      2,
      expect.stringContaining('migration plan'),
      expect.any(Object)
    );
    // Should not proceed to step 3
    expect(devin.pollUntilDone).toHaveBeenCalledTimes(2);
  });

  it('handles unexpected error gracefully', async () => {
    inventory.fetch.mockRejectedValue(new Error('Network down'));

    // Should not throw
    await orchestrate(cvePayload);
  });

  it('continues when step1 affected is null (ambiguous)', async () => {
    setupMocksForFullRun();
    devin.extractStep1Assessment.mockResolvedValue({
      affected: null,
      pinnedVersion: null,
      raw: 'unclear response',
    });

    await orchestrate(cvePayload);

    // Should still continue to step 2
    expect(devin.sendMessage).toHaveBeenCalled();
  });

  it('handles EOL triage not-affected path (outside window)', async () => {
    inventory.fetch.mockResolvedValue(null);
    triage.assess.mockReturnValue({
      affected: false,
      reason: 'Outside EOL window',
    });

    await orchestrate({
      ...cvePayload,
      type: 'EOL',
      eol_date: '2026-01-01',
    });

    expect(devin.createSession).not.toHaveBeenCalled();
  });
});
