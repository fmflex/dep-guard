import semver from 'semver';

export function isVersionInRange(pinnedVersion, range) {
  const coerced = semver.coerce(pinnedVersion);
  if (!coerced) {
    return false;
  }
  return semver.satisfies(coerced, range, { includePrerelease: true });
}

export function isBelowSuccessor(pinnedVersion, successorVersion) {
  const pinned = semver.coerce(pinnedVersion);
  if (!pinned) {
    return false;
  }

  let successor = semver.coerce(successorVersion);
  if (!successor) {
    const normalized = successorVersion.replace(/\.x$/i, '.0.0');
    successor = semver.coerce(normalized);
  }
  if (!successor) {
    return semver.lt(pinned, semver.coerce(`${successorVersion}.0`) ?? pinned);
  }

  return semver.lt(pinned, successor);
}

export function daysUntil(dateStr) {
  const target = new Date(dateStr);
  const now = new Date();
  const diffMs = target.getTime() - now.getTime();
  return Math.ceil(diffMs / (1000 * 60 * 60 * 24));
}

export function isWithinEolWarning(eolDate, warningDays) {
  const days = daysUntil(eolDate);
  return days <= warningDays;
}
