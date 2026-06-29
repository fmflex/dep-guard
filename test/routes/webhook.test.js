import { describe, it, expect, vi, beforeEach } from 'vitest';
import express from 'express';
import request from 'supertest';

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
      apiKey: 'k',
      orgId: 'o',
      baseUrl: 'https://api.devin.ai/v3',
    },
    thresholds: {
      cvssCritical: 9.0,
      cvssHigh: 7.0,
      eolWarningDays: 90,
    },
  },
}));

vi.mock('../../src/services/orchestrator.js', () => ({
  orchestrate: vi.fn().mockResolvedValue(undefined),
}));

import webhookRouter from '../../src/routes/webhook.js';
import { orchestrate } from '../../src/services/orchestrator.js';

const app = express();
app.use(express.json());
app.use('/webhook', webhookRouter);

beforeEach(() => {
  vi.clearAllMocks();
});

const validCvePayload = {
  type: 'CVE',
  cve_id: 'CVE-2024-1234',
  package: 'django',
  ecosystem: 'pip',
  affected_range: '>=3.0 <3.2.2',
  cvss_score: 9.5,
  severity: 'critical',
  description: 'SQL injection vulnerability',
  published: '2024-01-01',
  source: 'nvd',
};

const validEolPayload = {
  type: 'EOL',
  package: 'python',
  ecosystem: 'pypi',
  eol_range: '>=3.8.0 <3.9.0',
  eol_date: '2025-10-01',
  successor_version: '3.12',
  source: 'endoflife.date',
};

describe('POST /webhook', () => {
  it('returns 400 for non-object body', async () => {
    const res = await request(app)
      .post('/webhook')
      .send('not json')
      .set('Content-Type', 'text/plain');
    expect(res.status).toBe(400);
  });

  it('returns 400 for unknown type', async () => {
    const res = await request(app)
      .post('/webhook')
      .send({ type: 'UNKNOWN', package: 'x' });
    expect(res.status).toBe(400);
    expect(res.body.error).toContain('Unknown event type');
  });

  it('returns 400 for missing CVE fields', async () => {
    const res = await request(app)
      .post('/webhook')
      .send({ type: 'CVE', package: 'django' });
    expect(res.status).toBe(400);
    expect(res.body.error).toContain('Missing required fields');
  });

  it('returns 400 for missing EOL fields', async () => {
    const res = await request(app)
      .post('/webhook')
      .send({ type: 'EOL', package: 'python' });
    expect(res.status).toBe(400);
    expect(res.body.error).toContain('Missing required fields');
  });

  it('returns 400 when cvss_score is not a number', async () => {
    const res = await request(app)
      .post('/webhook')
      .send({ ...validCvePayload, cvss_score: 'high' });
    expect(res.status).toBe(400);
    expect(res.body.error).toContain('cvss_score must be a number');
  });

  it('returns 202 and invokes orchestrate for valid CVE', async () => {
    const res = await request(app)
      .post('/webhook')
      .send(validCvePayload);
    expect(res.status).toBe(202);
    expect(res.body.accepted).toBe(true);
    expect(res.body.type).toBe('CVE');
    // Allow async orchestrate to be invoked
    await new Promise((r) => setTimeout(r, 10));
    expect(orchestrate).toHaveBeenCalledWith(validCvePayload);
  });

  it('returns 202 for valid EOL payload', async () => {
    const res = await request(app)
      .post('/webhook')
      .send(validEolPayload);
    expect(res.status).toBe(202);
    expect(res.body.accepted).toBe(true);
    expect(res.body.type).toBe('EOL');
  });

  it('handles orchestration error in background without affecting response', async () => {
    orchestrate.mockRejectedValueOnce(new Error('orchestration boom'));
    const res = await request(app)
      .post('/webhook')
      .send(validCvePayload);
    expect(res.status).toBe(202);
    // Let the catch handler run
    await new Promise((r) => setTimeout(r, 50));
  });

  it('returns 400 for null body', async () => {
    const res = await request(app)
      .post('/webhook')
      .send(null)
      .set('Content-Type', 'application/json');
    expect(res.status).toBe(400);
  });
});
