import { Router } from 'express';
import { orchestrate } from '../services/orchestrator.js';
import { logger } from '../utils/logger.js';

const router = Router();

const CVE_REQUIRED = [
  'type',
  'cve_id',
  'package',
  'ecosystem',
  'affected_range',
  'cvss_score',
  'severity',
  'description',
  'published',
  'source',
];

const EOL_REQUIRED = [
  'type',
  'package',
  'ecosystem',
  'eol_range',
  'eol_date',
  'successor_version',
  'source',
];

function validatePayload(body) {
  if (!body || typeof body !== 'object') {
    return { valid: false, error: 'Request body must be a JSON object' };
  }

  const { type } = body;

  if (type !== 'CVE' && type !== 'EOL') {
    return {
      valid: false,
      error: `Unknown event type "${type}". Must be "CVE" or "EOL"`,
    };
  }

  const required = type === 'CVE' ? CVE_REQUIRED : EOL_REQUIRED;
  const missing = required.filter(
    (field) => body[field] === undefined || body[field] === null || body[field] === ''
  );

  if (missing.length > 0) {
    return {
      valid: false,
      error: `Missing required fields for ${type}: ${missing.join(', ')}`,
    };
  }

  if (type === 'CVE' && typeof body.cvss_score !== 'number') {
    return { valid: false, error: 'cvss_score must be a number' };
  }

  return { valid: true };
}

router.post('/', (req, res) => {
  const validation = validatePayload(req.body);

  if (!validation.valid) {
    return res.status(400).json({ error: validation.error });
  }

  const payload = req.body;
  const log = logger.child({ package: payload.package });

  log.info(`Webhook received — ${payload.type} event`);

  res.status(202).json({
    accepted: true,
    type: payload.type,
    package: payload.package,
  });

  orchestrate(payload).catch((err) => {
    log.error({ err: err.message, stack: err.stack }, 'Unhandled orchestration error');
  });
});

export default router;
