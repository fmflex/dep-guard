export function buildStep1Prompt(
  {
    package: pkg,
    affected_range,
    eol_range,
    successor_version,
    cve_id,
    type,
    eol_date,
  },
  inventoryVersion
) {
  const inventoryHint = inventoryVersion
    ? `\nHint from requirements/base.txt (verify in repo): ${inventoryVersion}`
    : '\nThe package was not listed in requirements/base.txt — search the full repository.';

  return `
Security alert received.

Type: ${type}
Package: ${pkg}
${inventoryHint}
${
  type === 'CVE'
    ? `CVE: ${cve_id}\nAffected version range: ${affected_range}`
    : `EOL date: ${eol_date}\nEOL version range: ${eol_range}\nSuccessor version: ${successor_version}`
}

This is a fully automated pipeline — do not ask the user questions or wait for approval.

Search this repository for how ${pkg} is actually pinned (requirements files, constraints, pyproject.toml, setup.cfg, lockfiles, and direct imports). Do not rely only on a single file unless that is the sole source of truth.

Determine whether the pinned version used by this project is within the affected range above.

Return exactly these two lines and nothing else:
Affected: yes|no
Pinned version: <exact version you found>
Do not make any changes.
  `.trim();
}
