export function buildStep2Prompt(
  { package: pkg, type, cve_id, description, affected_range, eol_range, successor_version },
  pinnedVersion
) {
  return `
${pkg} ${pinnedVersion} is confirmed affected.

${
  type === 'CVE'
    ? `CVE: ${cve_id}\nDescription: ${description}`
    : 'This version has reached end of life.'
}

Produce a detailed migration plan to safely upgrade ${pkg} to a 
secure, supported version. The plan must cover:

1. Target version — identify the minimum safe version that resolves 
   this issue
2. All files in this repository that reference ${pkg} directly 
   or use its API
3. Every breaking API change between the current pinned version and 
   the target version that applies to code in this repository
4. Any dependent packages that must also be upgraded as a result
5. Existing tests that will fail after the upgrade and what changes 
   they need
6. New tests that should be written to cover any changed behaviour
7. Risk areas — parts of the codebase where the migration is 
   uncertain or may have unintended side effects

This is a fully automated pipeline — do not ask the user questions or wait for approval.

Do not make any code changes.

Deliver the **complete** migration plan in your reply as markdown (all sections above in full).
You may also attach \`migration-plan.md\`, but the chat message must contain the full plan text —
not only a summary and not only a link to an attachment.
  `.trim();
}
