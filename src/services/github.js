import axios from 'axios';
import { config } from '../config.js';
import { logger, logAxiosError } from '../utils/logger.js';

const GITHUB_API = 'https://api.github.com';

function buildAuthHeader(token) {
  // GitHub accepts both `token` (classic PAT) and `Bearer` (fine-grained PAT / GitHub App).
  // The "Resource not accessible by personal access token" 403 is typically permissions/SSO,
  // but using `token` for classic PATs avoids edge cases and matches GitHub examples.
  const trimmed = (token ?? '').trim();
  if (!trimmed) return '';
  const isClassicPat = trimmed.startsWith('ghp_') || trimmed.startsWith('gho_') || trimmed.startsWith('ghu_');
  return isClassicPat ? `token ${trimmed}` : `Bearer ${trimmed}`;
}

function createClient() {
  return axios.create({
    baseURL: GITHUB_API,
    headers: {
      Authorization: buildAuthHeader(config.github.token),
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
    },
  });
}

function describe403Hint(data) {
  const message = data?.message ? String(data.message) : '';
  if (!message) return null;

  if (message.includes('Resource not accessible by personal access token')) {
    return [
      'GitHub rejected the token for this repo/action.',
      '',
      'Common fixes:',
      '- If using a **fine-grained PAT** (`github_pat_...`): grant **Repository access** to this repo and permissions: **Issues: Read and write** (for comments) and **Contents: Read-only** (for reading `requirements/base.txt`).',
      '- If the repo is in an org with **SSO**, authorize the token for that org.',
      '- Ensure the token owner has access to the repo, and the repo name in `GITHUB_REPO` is correct.',
    ].join('\n');
  }

  if (message.includes('Must have admin rights to Repository.')) {
    return 'Token user must have sufficient repo rights (or use a different token).';
  }

  return null;
}

export async function verifyGithubAccess() {
  const log = logger.child({ step: 'github' });
  const client = createClient();
  const { owner, name } = config.github;

  try {
    // Basic auth validation + repo existence/access check.
    await client.get('/user');
    await client.get(`/repos/${owner}/${name}`);
    log.info({ repo: `${owner}/${name}` }, 'GitHub token validated');
  } catch (err) {
    const status = err?.response?.status;
    const data = err?.response?.data;
    const hint = status === 403 ? describe403Hint(data) : null;
    logAxiosError(log, err, { repo: `${owner}/${name}` });
    if (hint) {
      log.error({ repo: `${owner}/${name}` }, hint);
    }
    throw err;
  }
}

function formatPayloadMarkdown(payload) {
  const lines = Object.entries(payload).map(([key, value]) => `- **${key}**: ${value}`);
  return lines.join('\n');
}

function buildIssueTitle(payload, triageResult) {
  const { package: pkg, pinnedVersion } = triageResult;

  if (payload.type === 'CVE') {
    return `[Security] ${pkg} ${pinnedVersion} — ${payload.cve_id} (CVSS ${payload.cvss_score})`;
  }
  return `[EOL] ${pkg} ${pinnedVersion} — End of Life ${payload.eol_date}`;
}

function formatSessionLink(label, session) {
  if (!session) {
    return `- **${label}**: N/A`;
  }
  const url = session.sessionUrl ?? session.url ?? 'N/A';
  const id = session.sessionId ?? session.session_id ?? 'N/A';
  return `- **${label}**: [${id}](${url})`;
}

function buildIssueBody(payload, triageResult, devinSession) {
  return [
    '## Security alert',
    '',
    'Automated remediation has been initiated by **dep-guard**.',
    '',
    '### Devin session',
    formatSessionLink('Remediation session', devinSession),
    '',
    '### Webhook payload',
    formatPayloadMarkdown(payload),
    '',
    '### Triage result',
    `- **Pinned version (inventory hint)**: ${triageResult.pinnedVersion ?? 'unknown — Devin will confirm'}`,
    `- **Decision**: ${triageResult.decision}`,
    triageResult.reason ? `- **Reason**: ${triageResult.reason}` : '',
    triageResult.daysUntilEol !== undefined
      ? `- **Days until EOL**: ${triageResult.daysUntilEol}`
      : '',
    '',
    '### Status',
    'Devin remediation is in progress. Updates will be posted here.',
  ]
    .filter(Boolean)
    .join('\n');
}

export async function createIssue(payload, triageResult, devinSession) {
  const log = logger.child({ package: payload.package, step: 'github' });
  const client = createClient();
  const { owner, name } = config.github;

  try {
    const response = await client.post(`/repos/${owner}/${name}/issues`, {
      title: buildIssueTitle(payload, triageResult),
      body: buildIssueBody(payload, triageResult, devinSession),
    });

    const issue = {
      number: response.data.number,
      url: response.data.html_url,
    };

    log.info({ issueUrl: issue.url, issueNumber: issue.number }, 'GitHub issue created');
    return issue;
  } catch (err) {
    logAxiosError(log, err, { package: payload.package });
    throw err;
  }
}

const GITHUB_COMMENT_MAX_CHARS = 62_000;

function splitPlanForComments(header, content) {
  const full = `${header}\n\n${content}`;
  if (full.length <= GITHUB_COMMENT_MAX_CHARS) {
    return [full];
  }

  const parts = [];
  let offset = 0;
  let index = 0;

  while (offset < content.length) {
    const partHeader =
      index === 0
        ? header
        : `## 📋 Migration plan (continued ${index + 1})`;
    const budget = GITHUB_COMMENT_MAX_CHARS - partHeader.length - 16;
    let slice = content.slice(offset, offset + budget);

    if (offset + slice.length < content.length) {
      const breakAt = slice.lastIndexOf('\n\n');
      if (breakAt > budget * 0.4) {
        slice = slice.slice(0, breakAt);
      }
    }

    parts.push(`${partHeader}\n\n${slice}`);
    offset += slice.length;
    index += 1;
  }

  return parts;
}

export async function commentMigrationPlan(issueNumber, { content, filename, source, session }) {
  const log = logger.child({ step: 'github', issueNumber });
  const trimmed = content?.trim() ?? '';

  if (!trimmed) {
    log.warn('No migration plan content to post');
    if (session) {
      await postIssueComment(
        issueNumber,
        [
          '## 📋 Migration plan',
          '',
          '> Could not retrieve the full migration plan for this issue (Devin may have attached it only as a short-lived file).',
          '> Open the Devin session below for the complete `migration-plan.md`.',
          '',
          formatSessionLink('Devin session', session),
        ].join('\n'),
        { type: 'migration-plan-missing' }
      );
    }
    return false;
  }

  const header = [
    '## 📋 Migration plan',
    '',
    filename ? `- **File**: \`${filename}\`` : '',
    source ? `- **Source**: ${source}` : '',
    formatSessionLink('Devin session', session),
  ]
    .filter(Boolean)
    .join('\n');

  const chunks = splitPlanForComments(header, trimmed);
  let posted = 0;

  for (const body of chunks) {
    const ok = await postIssueComment(issueNumber, body, { type: 'migration-plan' });
    if (ok) posted += 1;
  }

  if (posted > 0) {
    log.info(
      { issueNumber, filename, source, parts: posted, chars: trimmed.length },
      'Posted migration plan to GitHub issue'
    );
  }

  return posted > 0;
}

export async function commentOutcome(issueNumber, outcome) {
  const log = logger.child({ step: 'github', issueNumber });
  const client = createClient();
  const { owner, name } = config.github;

  const {
    step1Result,
    step2Result,
    step3Result,
    plan = '',
    planFilename,
    prUrl,
    elapsedMs,
    devinSession,
  } = outcome;

  const planExcerpt = plan.slice(0, 500);
  const planNote = planFilename
    ? `Full plan was posted above from \`${planFilename}\`.`
    : 'See the migration plan comment above for the full document.';
  const resolvedPrUrl =
    prUrl ??
    step3Result?.session?.pull_request?.url ??
    step3Result?.pull_request?.url ??
    'Not available';

  const body = [
    '## Remediation outcome',
    '',
    '### Step 1 — Impact assessment',
    `- **Status**: ${step1Result?.blocked ? 'blocked' : step1Result?.timedOut ? 'timed out' : 'complete'}`,
    `- **Pinned version**: ${step1Result?.pinnedVersion ?? 'confirmed by Devin'}`,
    formatSessionLink('Session', devinSession ?? step1Result),
    '',
    '### Step 2 — Migration plan',
    `- **Status**: ${step2Result?.blocked ? 'blocked' : step2Result?.timedOut ? 'timed out' : 'complete'}`,
    planNote,
    '**Plan summary (first 500 chars):**',
    '```',
    planExcerpt || 'No plan output captured',
    '```',
    '',
    '### Step 3 — Execution',
    `- **Status**: ${step3Result?.blocked ? 'blocked' : step3Result?.timedOut ? 'timed out' : 'complete'}`,
    `- **Pull request**: ${resolvedPrUrl}`,
    formatSessionLink('Devin session (all steps)', devinSession ?? step3Result),
    '',
    '### Summary',
    `- **Total elapsed**: ${elapsedMs ? `${Math.round(elapsedMs / 1000)}s` : 'N/A'}`,
  ].join('\n');

  try {
    await client.post(`/repos/${owner}/${name}/issues/${issueNumber}/comments`, { body });
    log.info({ issueNumber, prUrl: resolvedPrUrl }, 'Posted remediation outcome to GitHub issue');
  } catch (err) {
    const status = err?.response?.status;
    const data = err?.response?.data;
    const hint = status === 403 ? describe403Hint(data) : null;
    logAxiosError(log, err, { issueNumber });
    if (hint) log.error({ issueNumber }, hint);
    throw err;
  }
}

export async function commentNotAffected(issueNumber, assessment) {
  const log = logger.child({ step: 'github', issueNumber });
  const client = createClient();
  const { owner, name } = config.github;

  const body = [
    '## Not affected',
    '',
    'Devin reviewed the repository and determined this alert does not apply.',
    '',
    assessment.pinnedVersion ? `- **Pinned version (confirmed)**: ${assessment.pinnedVersion}` : '',
    assessment.affected === false ? '- **Affected**: no' : '',
    '',
    'No further remediation steps will run.',
  ]
    .filter(Boolean)
    .join('\n');

  try {
    await client.post(`/repos/${owner}/${name}/issues/${issueNumber}/comments`, { body });
    log.info({ issueNumber }, 'Posted not-affected comment to GitHub issue');
  } catch (err) {
    const status = err?.response?.status;
    const data = err?.response?.data;
    const hint = status === 403 ? describe403Hint(data) : null;
    logAxiosError(log, err, { issueNumber });
    if (hint) log.error({ issueNumber }, hint);
  }
}

const STEP_LABELS = {
  1: 'Step 1 — Impact assessment',
  2: 'Step 2 — Migration plan',
  3: 'Step 3 — Execute remediation',
};

const PHASE_HEADINGS = {
  started: '🚀 Started',
  polling: '⏳ In progress',
  waiting: '⏸️ Waiting for input',
  message_sent: '📤 Next instruction sent',
  complete: '✅ Complete',
};

function buildProgressBody({ step, phase, status, statusDetail, elapsed, message, session, extras = [] }) {
  const heading = PHASE_HEADINGS[phase] ?? 'ℹ️ Update';
  const stepLabel = STEP_LABELS[step] ?? `Step ${step}`;

  const statusLine =
    status || statusDetail
      ? `- **Devin status**: \`${[status, statusDetail].filter(Boolean).join(' / ')}\``
      : '';

  return [
    `## ${heading}: ${stepLabel}`,
    '',
    message ?? '',
    statusLine,
    elapsed ? `- **Elapsed**: ${elapsed}` : '',
    ...extras,
    session ? formatSessionLink('Session', session) : '',
  ]
    .filter((line) => line !== '')
    .join('\n');
}

async function postIssueComment(issueNumber, body, logContext = {}) {
  const log = logger.child({ step: 'github', issueNumber, ...logContext });
  const client = createClient();
  const { owner, name } = config.github;

  try {
    await client.post(`/repos/${owner}/${name}/issues/${issueNumber}/comments`, { body });
    return true;
  } catch (err) {
    const status = err?.response?.status;
    const data = err?.response?.data;
    const hint = status === 403 ? describe403Hint(data) : null;
    logAxiosError(log, err, { issueNumber });
    if (hint) log.error({ issueNumber }, hint);
    return false;
  }
}

export async function commentProgress(issueNumber, update) {
  const body = buildProgressBody(update);
  const ok = await postIssueComment(issueNumber, body, { phase: update.phase, step: update.step });
  if (ok) {
    logger.child({ step: 'github', issueNumber, devinStep: update.step }).info(
      { phase: update.phase, status: update.status, statusDetail: update.statusDetail },
      'Posted progress update to GitHub issue'
    );
  }
  return ok;
}

/**
 * Throttled progress comments — posts on step transitions immediately,
 * during polling at most once per GITHUB_PROGRESS_INTERVAL_MS (or on status change).
 */
export function createProgressReporter(issueNumber, devinSession) {
  const intervalMs = config.github.progressCommentIntervalMs;
  let lastPostMs = 0;
  let lastFingerprint = '';

  async function post(update, { force = false } = {}) {
    const fingerprint = `${update.step}:${update.phase}:${update.status ?? ''}:${update.statusDetail ?? ''}`;
    const now = Date.now();

    if (!force && update.phase === 'polling') {
      const statusChanged = fingerprint !== lastFingerprint;
      const tooSoon = now - lastPostMs < intervalMs;
      if (tooSoon && !statusChanged) {
        return false;
      }
    }

    lastFingerprint = fingerprint;
    lastPostMs = now;
    return commentProgress(issueNumber, { ...update, session: devinSession });
  }

  return {
    stepStarted(step, message) {
      return post(
        {
          step,
          phase: 'started',
          message: message ?? 'Devin is working on this step.',
        },
        { force: true }
      );
    },
    messageSent(step, message) {
      return post(
        {
          step,
          phase: 'message_sent',
          message: message ?? 'Follow-up instruction sent to the Devin session.',
        },
        { force: true }
      );
    },
    poll(step, { status, statusDetail, elapsed }) {
      return post({
        step,
        phase: 'polling',
        status,
        statusDetail,
        elapsed,
        message: 'Devin is still working…',
      });
    },
    waiting(step, { status, statusDetail, elapsed, excerpt }) {
      const trimmed = excerpt?.trim();
      const preview = trimmed
        ? `\n**Latest from Devin:**\n> ${trimmed.slice(0, 400).replace(/\n/g, '\n> ')}`
        : '';
      return post(
        {
          step,
          phase: 'waiting',
          status,
          statusDetail,
          elapsed,
          message: `Devin paused and may need approval in the session UI.${preview}`,
        },
        { force: true }
      );
    },
    stepComplete(step, { elapsed, message, extras = [] }) {
      return post(
        {
          step,
          phase: 'complete',
          elapsed,
          message: message ?? 'This step finished successfully.',
          extras,
        },
        { force: true }
      );
    },
  };
}

export async function commentFailure(issueNumber, step, errorMessage, context = {}) {
  const log = logger.child({ step: 'github', issueNumber, failedStep: step });
  const client = createClient();
  const { owner, name } = config.github;

  const body = [
    '## Remediation failed',
    '',
    `Orchestration stopped at **step ${step}**.`,
    '',
    `**Error**: ${errorMessage}`,
    '',
    context.sessionId ? `- **Session ID**: ${context.sessionId}` : '',
    context.sessionUrl ? `- **Session URL**: ${context.sessionUrl}` : '',
    '',
    'Manual intervention may be required.',
  ]
    .filter(Boolean)
    .join('\n');

  try {
    await client.post(`/repos/${owner}/${name}/issues/${issueNumber}/comments`, { body });
    log.info({ issueNumber, step }, 'Posted failure comment to GitHub issue');
  } catch (err) {
    const status = err?.response?.status;
    const data = err?.response?.data;
    const hint = status === 403 ? describe403Hint(data) : null;
    logAxiosError(log, err, { issueNumber, step });
    if (hint) log.error({ issueNumber, step }, hint);
  }
}
