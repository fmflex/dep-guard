import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { isVersionInRange, isBelowSuccessor, daysUntil, isWithinEolWarning } from '../../src/utils/version.js';

describe('isVersionInRange', () => {
  it('returns true when pinned version satisfies the range', () => {
    expect(isVersionInRange('1.2.3', '>=1.0.0 <2.0.0')).toBe(true);
  });

  it('returns false when pinned version is outside the range', () => {
    expect(isVersionInRange('2.0.0', '>=1.0.0 <2.0.0')).toBe(false);
  });

  it('coerces loose version strings', () => {
    expect(isVersionInRange('v1.2', '>=1.0.0 <2.0.0')).toBe(true);
  });

  it('returns false when version cannot be coerced', () => {
    expect(isVersionInRange('not-a-version', '>=1.0.0')).toBe(false);
  });
});

describe('isBelowSuccessor', () => {
  it('returns true when pinned is below successor', () => {
    expect(isBelowSuccessor('1.2.3', '2.0.0')).toBe(true);
  });

  it('returns false when pinned equals or exceeds successor', () => {
    expect(isBelowSuccessor('2.0.0', '2.0.0')).toBe(false);
    expect(isBelowSuccessor('3.0.0', '2.0.0')).toBe(false);
  });

  it('returns false when pinned cannot be coerced', () => {
    expect(isBelowSuccessor('garbage', '2.0.0')).toBe(false);
  });

  it('normalizes .x successor versions', () => {
    expect(isBelowSuccessor('1.9.9', '2.x')).toBe(true);
    expect(isBelowSuccessor('2.0.0', '2.x')).toBe(false);
  });

  it('handles coerce-fallback when successor cannot be coerced initially', () => {
    // successor that can't be coerced at all but the `.x` normalization helps
    expect(isBelowSuccessor('1.0.0', '2.X')).toBe(true);
  });

  it('falls back to appending .0 when both coerce attempts fail', () => {
    // A successor string that semver.coerce can still handle after appending .0
    expect(isBelowSuccessor('0.9.0', '1')).toBe(true);
    expect(isBelowSuccessor('1.0.0', '1')).toBe(false);
  });

  it('normalizes .x successor when initial coerce fails', () => {
    // coerce('next.x') returns null, but coerce('next.0.0') returns 0.0.0
    expect(isBelowSuccessor('0.0.1', 'next.x')).toBe(false);
  });

  it('handles the coerce-fallback path for non-numeric successors', () => {
    // coerce('abc') → null, replace('.x') is no-op → coerce('abc') → null
    // then coerce('abc.0') → 0.0.0, so lt(pinned, 0.0.0) evaluated
    expect(isBelowSuccessor('1.0.0', 'abc')).toBe(false);
  });

  it('handles successor that coerces directly', () => {
    // No fallback needed — semver.coerce('3.0.0') works immediately
    expect(isBelowSuccessor('2.0.0', '3.0.0')).toBe(true);
    expect(isBelowSuccessor('3.0.0', '3.0.0')).toBe(false);
  });
});

describe('daysUntil', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2025-01-01T00:00:00Z'));
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('returns positive days for a future date', () => {
    expect(daysUntil('2025-01-11')).toBe(10);
  });

  it('returns negative days for a past date', () => {
    expect(daysUntil('2024-12-25')).toBe(-7);
  });

  it('returns 0 for today', () => {
    expect(daysUntil('2025-01-01')).toBe(0);
  });
});

describe('isWithinEolWarning', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2025-01-01T00:00:00Z'));
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('returns true when EOL is within warning window', () => {
    expect(isWithinEolWarning('2025-03-01', 90)).toBe(true);
  });

  it('returns false when EOL is outside warning window', () => {
    expect(isWithinEolWarning('2025-07-01', 90)).toBe(false);
  });

  it('returns true when EOL date has passed', () => {
    expect(isWithinEolWarning('2024-12-01', 90)).toBe(true);
  });
});
