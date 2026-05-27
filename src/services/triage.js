import { config } from '../config.js';
import { logger } from '../utils/logger.js';
import { daysUntil, isWithinEolWarning } from '../utils/version.js';
import { lookupPackage } from './inventory.js';

function inventoryHint(inventory, packageName) {
  if (!inventory) {
    return null;
  }
  const entry = lookupPackage(inventory, packageName);
  return entry?.version ?? null;
}

function assessCve(payload, inventory) {
  const log = logger.child({ package: payload.package, step: 'triage' });
  const pinnedVersion = inventoryHint(inventory, payload.package);
  const { cvssCritical, cvssHigh } = config.thresholds;

  if (payload.cvss_score < cvssHigh) {
    const reason = `CVSS ${payload.cvss_score} below action threshold (${cvssHigh})`;
    log.info({ decision: 'LOG_ONLY', cvss_score: payload.cvss_score }, reason);
    return { affected: false, decision: 'LOG_ONLY', reason, pinnedVersion };
  }

  let decision;
  let reason;

  if (payload.cvss_score >= cvssCritical) {
    decision = 'CRITICAL';
    reason = `CVSS ${payload.cvss_score} clears critical threshold (${cvssCritical})`;
  } else {
    decision = 'HIGH';
    reason = `CVSS ${payload.cvss_score} clears high threshold (${cvssHigh})`;
  }

  log.info({ decision, cvss_score: payload.cvss_score, pinnedVersion }, reason);
  return { affected: true, pinnedVersion, decision, reason };
}

function assessEol(payload, inventory) {
  const log = logger.child({ package: payload.package, step: 'triage' });
  const pinnedVersion = inventoryHint(inventory, payload.package);
  const daysUntilEol = daysUntil(payload.eol_date);
  const { eolWarningDays } = config.thresholds;

  if (!isWithinEolWarning(payload.eol_date, eolWarningDays) && daysUntilEol > 0) {
    const reason = `EOL date is more than ${eolWarningDays} days away`;
    log.info({ daysUntilEol, eolWarningDays }, reason);
    return { affected: false, reason, pinnedVersion, daysUntilEol };
  }

  const reason =
    daysUntilEol <= 0
      ? 'EOL date has passed'
      : `EOL within ${eolWarningDays}-day warning window`;

  log.info({ daysUntilEol, decision: 'EOL', pinnedVersion }, reason);
  return {
    affected: true,
    pinnedVersion,
    decision: 'EOL',
    daysUntilEol,
    reason,
  };
}

export function assess(webhookPayload, inventory) {
  if (webhookPayload.type === 'CVE') {
    return assessCve(webhookPayload, inventory);
  }
  if (webhookPayload.type === 'EOL') {
    return assessEol(webhookPayload, inventory);
  }
  return { affected: false, reason: 'unknown event type' };
}
