import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

describe('parseNumber', () => {
  beforeEach(() => {
    vi.resetModules();
    // Provide minimum required env vars so the module loads without crashing
    process.env.DEVIN_API_KEY = 'test-key';
    process.env.DEVIN_ORG_ID = 'test-org';
    process.env.GITHUB_TOKEN = 'ghp_testtoken';
    process.env.GITHUB_REPO = 'owner/repo';
  });

  afterEach(() => {
    delete process.env.DEVIN_API_KEY;
    delete process.env.DEVIN_ORG_ID;
    delete process.env.GITHUB_TOKEN;
    delete process.env.GITHUB_REPO;
    delete process.env.PORT;
    delete process.env.CVSS_CRITICAL_THRESHOLD;
    delete process.env.NODE_ENV;
  });

  it('uses default when env var is missing', async () => {
    delete process.env.PORT;
    const { config } = await import('../../src/config.js');
    expect(config.app.port).toBe(3000);
  });

  it('parses valid numeric env var', async () => {
    process.env.PORT = '8080';
    const { config } = await import('../../src/config.js');
    expect(config.app.port).toBe(8080);
  });

  it('throws on invalid numeric env var', async () => {
    process.env.PORT = 'not-a-number';
    await expect(import('../../src/config.js')).rejects.toThrow('Invalid numeric value');
  });
});

describe('validateConfig', () => {
  beforeEach(() => {
    vi.resetModules();
  });

  afterEach(() => {
    delete process.env.DEVIN_API_KEY;
    delete process.env.DEVIN_ORG_ID;
    delete process.env.GITHUB_TOKEN;
    delete process.env.GITHUB_REPO;
    delete process.env.NODE_ENV;
  });

  it('reports missing required vars', async () => {
    delete process.env.DEVIN_API_KEY;
    delete process.env.DEVIN_ORG_ID;
    delete process.env.GITHUB_TOKEN;
    delete process.env.GITHUB_REPO;
    const { config } = await import('../../src/config.js');
    expect(config.validation.valid).toBe(false);
    expect(config.validation.missing).toContain('DEVIN_API_KEY');
  });

  it('reports bad GITHUB_REPO format', async () => {
    process.env.DEVIN_API_KEY = 'test-key';
    process.env.DEVIN_ORG_ID = 'test-org';
    process.env.GITHUB_TOKEN = 'ghp_testtoken';
    process.env.GITHUB_REPO = 'no-slash';
    const { config } = await import('../../src/config.js');
    expect(config.validation.valid).toBe(false);
    expect(config.validation.error).toContain('owner/repo');
  });

  it('returns valid for correct config', async () => {
    process.env.DEVIN_API_KEY = 'test-key';
    process.env.DEVIN_ORG_ID = 'test-org';
    process.env.GITHUB_TOKEN = 'ghp_testtoken';
    process.env.GITHUB_REPO = 'owner/repo';
    const { config } = await import('../../src/config.js');
    expect(config.validation.valid).toBe(true);
  });
});

describe('assertConfig', () => {
  beforeEach(() => {
    vi.resetModules();
  });

  afterEach(() => {
    delete process.env.DEVIN_API_KEY;
    delete process.env.DEVIN_ORG_ID;
    delete process.env.GITHUB_TOKEN;
    delete process.env.GITHUB_REPO;
    delete process.env.NODE_ENV;
    vi.restoreAllMocks();
  });

  it('calls process.exit(1) when config is invalid (missing vars)', async () => {
    delete process.env.DEVIN_API_KEY;
    delete process.env.DEVIN_ORG_ID;
    delete process.env.GITHUB_TOKEN;
    delete process.env.GITHUB_REPO;
    const exitSpy = vi.spyOn(process, 'exit').mockImplementation(() => {});
    const { assertConfig } = await import('../../src/config.js');
    const fakeLogger = { error: vi.fn() };
    assertConfig(fakeLogger);
    expect(exitSpy).toHaveBeenCalledWith(1);
    expect(fakeLogger.error).toHaveBeenCalled();
  });

  it('calls process.exit(1) when GITHUB_REPO is invalid', async () => {
    process.env.DEVIN_API_KEY = 'test-key';
    process.env.DEVIN_ORG_ID = 'test-org';
    process.env.GITHUB_TOKEN = 'ghp_testtoken';
    process.env.GITHUB_REPO = 'no-slash';
    const exitSpy = vi.spyOn(process, 'exit').mockImplementation(() => {});
    const { assertConfig } = await import('../../src/config.js');
    const fakeLogger = { error: vi.fn() };
    assertConfig(fakeLogger);
    expect(exitSpy).toHaveBeenCalledWith(1);
    expect(fakeLogger.error).toHaveBeenCalled();
  });

  it('does not call process.exit when config is valid', async () => {
    process.env.DEVIN_API_KEY = 'test-key';
    process.env.DEVIN_ORG_ID = 'test-org';
    process.env.GITHUB_TOKEN = 'ghp_testtoken';
    process.env.GITHUB_REPO = 'owner/repo';
    const exitSpy = vi.spyOn(process, 'exit').mockImplementation(() => {});
    const { assertConfig } = await import('../../src/config.js');
    const fakeLogger = { error: vi.fn() };
    assertConfig(fakeLogger);
    expect(exitSpy).not.toHaveBeenCalled();
  });
});
