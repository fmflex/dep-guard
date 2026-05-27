export function buildStep3Prompt({ package: pkg }, plan) {
  return `
Execute the following migration plan for ${pkg}:

${plan}

This is a fully automated pipeline — do not ask the user questions or wait for approval.

Follow this sequence strictly:
1. Implement all code changes described in the plan
2. Update all existing tests that are broken by the migration
3. Write all new tests identified in the plan
4. Run the full test suite
5. If any tests fail, fix the failures before continuing — 
   do not open a PR with a failing test suite
6. Once the test suite is fully green, open a pull request

The PR description must include:
- A summary of why this change was made (the security alert context)
- A list of every file changed and the reason for each change
- Confirmation that the full test suite passed
  `.trim();
}
