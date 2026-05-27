import dotenv from 'dotenv';

if (process.env.NODE_ENV !== 'production') {
  dotenv.config();
}

const REQUIRED_VARS = [
  'DEVIN_API_KEY',
  'DEVIN_ORG_ID',
  'GITHUB_TOKEN',
  'GITHUB_REPO',
];

function parseNumber(name, defaultValue) {
  const raw = process.env[name];
  if (raw === undefined || raw === '') {
    return defaultValue;
  }
  const value = Number(raw);
  if (Number.isNaN(value)) {
    throw new Error(`Invalid numeric value for ${name}: ${raw}`);
  }
  return value;
}

function validateConfig() {
  const missing = REQUIRED_VARS.filter((key) => !process.env[key]?.trim());
  if (missing.length > 0) {
    return { valid: false, missing };
  }

  const repo = process.env.GITHUB_REPO.trim();
  if (!repo.includes('/')) {
    return { valid: false, error: 'GITHUB_REPO must be in owner/repo format' };
  }

  return { valid: true };
}

const validation = validateConfig();

export const config = {
  devin: {
    apiKey: process.env.DEVIN_API_KEY?.trim() ?? '',
    orgId: process.env.DEVIN_ORG_ID?.trim() ?? '',
    baseUrl: (process.env.DEVIN_BASE_URL ?? 'https://api.devin.ai/v3').replace(/\/$/, ''),
    maxAcuPerSession: parseNumber('DEVIN_MAX_ACU_PER_SESSION', 50),
    pollIntervalMs: parseNumber('DEVIN_POLL_INTERVAL_MS', 30000),
    sessionTimeoutMs: parseNumber('DEVIN_SESSION_TIMEOUT_MS', 7200000),
    // When Devin pauses with human input (status_detail like `waiting_for_user`),
    // keep polling for a short window so a demo operator can approve/unblock
    // in the Devin session UI, instead of stopping immediately.
    humanWaitMaxMs: parseNumber('DEVIN_HUMAN_WAIT_MAX_MS', 300000),
  },
  github: {
    token: process.env.GITHUB_TOKEN?.trim() ?? '',
    repo: process.env.GITHUB_REPO?.trim() ?? '',
    branch: process.env.GITHUB_BRANCH?.trim() || 'master',
    progressCommentIntervalMs: parseNumber('GITHUB_PROGRESS_INTERVAL_MS', 120000),
    owner: '',
    name: '',
  },
  thresholds: {
    cvssCritical: parseNumber('CVSS_CRITICAL_THRESHOLD', 9.0),
    cvssHigh: parseNumber('CVSS_HIGH_THRESHOLD', 7.0),
    eolWarningDays: parseNumber('EOL_WARNING_DAYS', 90),
  },
  app: {
    port: parseNumber('PORT', 3000),
    nodeEnv: process.env.NODE_ENV ?? 'production',
  },
  validation,
};

const [owner, name] = config.github.repo.split('/');
config.github.owner = owner ?? '';
config.github.name = name ?? '';

export function assertConfig(logger) {
  if (!validation.valid) {
    if (validation.missing) {
      logger.error(
        { missing: validation.missing },
        `Missing required environment variables: ${validation.missing.join(', ')}`
      );
    } else {
      logger.error({ error: validation.error }, validation.error);
    }
    process.exit(1);
  }
}
