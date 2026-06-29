import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';

vi.mock('../../src/utils/logger.js', () => ({
  logger: { child: () => ({ info: vi.fn(), warn: vi.fn(), error: vi.fn() }) },
  logAxiosError: vi.fn(),
}));

vi.mock('../../src/config.js', () => ({
  config: {
    thresholds: {
      cvssCritical: 9.0,
      cvssHigh: 7.0,
      eolWarningDays: 90,
    },
  },
}));

vi.mock('../../src/services/inventory.js', () => ({
  lookupPackage: vi.fn(),
}));

import { assess } from '../../src/services/triage.js';
import { lookupPackage } from '../../src/services/inventory.js';

beforeEach(() => {
  vi.useFakeTimers();
  vi.setSystemTime(new Date('2025-01-01T00:00:00Z'));
  lookupPackage.mockReset();
});

afterEach(() => {
  vi.useRealTimers();
});

describe('assess — CVE', () => {
  const baseCve = {
    type: 'CVE',
    package: 'some-pkg',
    cvss_score: 8.0,
  };

  it('returns LOG_ONLY when cvss_score is below high threshold', () => {
    const result = assess({ ...baseCve, cvss_score: 5.0 }, null);
    expect(result.affected).toBe(false);
    expect(result.decision).toBe('LOG_ONLY');
  });

  it('returns HIGH when cvss_score meets high but not critical', () => {
    const result = assess({ ...baseCve, cvss_score: 7.5 }, null);
    expect(result.affected).toBe(true);
    expect(result.decision).toBe('HIGH');
  });

  it('returns CRITICAL when cvss_score meets critical threshold', () => {
    const result = assess({ ...baseCve, cvss_score: 9.5 }, null);
    expect(result.affected).toBe(true);
    expect(result.decision).toBe('CRITICAL');
  });

  it('includes pinned version from inventory', () => {
    const inventory = new Map();
    lookupPackage.mockReturnValue({ version: '1.2.3' });
    const result = assess(baseCve, inventory);
    expect(result.pinnedVersion).toBe('1.2.3');
  });

  it('returns null pinnedVersion when no inventory', () => {
    const result = assess(baseCve, null);
    expect(result.pinnedVersion).toBeNull();
  });
});

describe('assess — EOL', () => {
  const baseEol = {
    type: 'EOL',
    package: 'eol-pkg',
    eol_date: '2025-02-01',
  };

  it('returns affected=false when EOL is outside warning window', () => {
    const result = assess({ ...baseEol, eol_date: '2025-07-01' }, null);
    expect(result.affected).toBe(false);
  });

  it('returns affected=true when EOL is within warning window', () => {
    const result = assess({ ...baseEol, eol_date: '2025-02-15' }, null);
    expect(result.affected).toBe(true);
    expect(result.decision).toBe('EOL');
    expect(result.reason).toContain('warning window');
  });

  it('returns affected=true when EOL date has passed', () => {
    const result = assess({ ...baseEol, eol_date: '2024-12-01' }, null);
    expect(result.affected).toBe(true);
    expect(result.reason).toBe('EOL date has passed');
  });
});

describe('assess — unknown type', () => {
  it('returns affected=false with unknown event type', () => {
    const result = assess({ type: 'UNKNOWN', package: 'x' }, null);
    expect(result.affected).toBe(false);
    expect(result.reason).toBe('unknown event type');
  });
});
