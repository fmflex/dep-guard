import express from 'express';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import { config, assertConfig } from './config.js';
import { logger } from './utils/logger.js';
import { verifyCredentials } from './services/devin.js';
import { verifyGithubAccess } from './services/github.js';
import webhookRouter from './routes/webhook.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const packageJson = JSON.parse(
  readFileSync(join(__dirname, '..', 'package.json'), 'utf-8')
);

assertConfig(logger);

process.on('unhandledRejection', (reason) => {
  logger.error({ reason }, 'Unhandled promise rejection');
});

process.on('uncaughtException', (err) => {
  logger.error({ err: err.message, stack: err.stack }, 'Uncaught exception');
});

const app = express();
app.use(express.json());

app.get('/health', (_req, res) => {
  res.status(200).json({
    status: 'ok',
    uptime: `${Math.floor(process.uptime())}s`,
  });
});

app.get('/', (_req, res) => {
  res.status(200).json({
    name: packageJson.name,
    version: packageJson.version,
    description: packageJson.description,
    monitoredRepo: config.github.repo,
  });
});

app.use('/webhook', webhookRouter);

async function start() {
  try {
    await verifyCredentials();
  } catch {
    logger.error('Devin API credential check failed — fix DEVIN_API_KEY and DEVIN_ORG_ID');
    process.exit(1);
  }

  try {
    await verifyGithubAccess();
  } catch {
    logger.error('GitHub token check failed — fix GITHUB_TOKEN / repo access and restart');
    process.exit(1);
  }

  app.listen(config.app.port, () => {
    logger.info({ name: packageJson.name, version: packageJson.version }, 'dep-guard starting');
    logger.info({ repo: config.github.repo }, 'Monitoring GitHub repository');
    logger.info(
      {
        cvssCritical: config.thresholds.cvssCritical,
        cvssHigh: config.thresholds.cvssHigh,
      },
      'CVSS thresholds configured'
    );
    logger.info(
      { eolWarningDays: config.thresholds.eolWarningDays },
      'EOL warning window configured'
    );
    logger.info(
      { devinBaseUrl: config.devin.baseUrl, devinOrgId: config.devin.orgId },
      'Devin API v3 configured'
    );
    logger.info({ port: config.app.port }, 'Server listening');
  });
}

start();
