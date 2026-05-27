import * as inventory from './inventory.js';
import * as triage from './triage.js';
import * as github from './github.js';
import * as devin from './devin.js';
import { buildStep1Prompt } from '../prompts/step1-assess.js';
import { buildStep2Prompt } from '../prompts/step2-plan.js';
import { buildStep3Prompt } from '../prompts/step3-execute.js';
import { logger } from '../utils/logger.js';
import { config } from '../config.js';

function buildTags(payload) {
  const tag = payload.type === 'CVE' ? payload.cve_id : 'EOL';
  return ['dep-guard', payload.package, tag];
}

function buildPollContext(pkg, step, progress) {
  let waitingPosted = false;

  return {
    package: pkg,
    step,
    async onProgress({ event, status, statusDetail, elapsed, excerpt }) {
      if (!progress) return;

      if (event === 'poll') {
        await progress.poll(step, { status, statusDetail, elapsed });
        return;
      }

      if (event === 'waiting') {
        if (!waitingPosted) {
          waitingPosted = true;
          await progress.waiting(step, { status, statusDetail, elapsed, excerpt });
        }
        return;
      }

      if (event === 'complete') {
        waitingPosted = false;
      }
    },
  };
}

async function handleStepFailure(issueNumber, step, result, stepSession, packageName) {
  const log = logger.child({ package: packageName, step });

  if (result.timedOut) {
    await github.commentFailure(issueNumber, step, 'Devin session timed out', {
      sessionId: stepSession?.sessionId,
      sessionUrl: stepSession?.sessionUrl,
    });
    log.error({ step }, 'Orchestration stopped — session timed out');
    return;
  }

  if (result.blocked) {
    await github.commentFailure(issueNumber, step, 'Devin session blocked — human input required', {
      sessionId: stepSession?.sessionId ?? result.sessionId,
      sessionUrl: stepSession?.sessionUrl,
    });
    log.warn({ step }, 'Orchestration stopped — session blocked');
    return;
  }

  if (result.stopped) {
    await github.commentFailure(issueNumber, step, `Devin session stopped (status: ${result.status})`, {
      sessionId: stepSession?.sessionId ?? result.sessionId,
      sessionUrl: stepSession?.sessionUrl,
    });
    log.warn({ step, status: result.status }, 'Orchestration stopped — session stopped');
  }
}

export async function orchestrate(webhookPayload) {
  const startMs = Date.now();
  const pkg = webhookPayload.package;
  const log = logger.child({ package: pkg });

  try {
    log.info('Starting orchestration');

    const inventoryMap = await inventory.fetch();
    if (!inventoryMap) {
      log.warn('Failed to fetch inventory — continuing without base.txt hint');
    }

    const triageResult = triage.assess(webhookPayload, inventoryMap);

    if (!triageResult.affected) {
      const msg =
        triageResult.decision === 'LOG_ONLY'
          ? 'Below CVSS threshold — logged only, no Devin session'
          : 'Outside EOL window — no action required';
      log.info(
        { reason: triageResult.reason, decision: triageResult.decision },
        msg
      );
      return;
    }

    log.info({ decision: triageResult.decision }, 'Package affected — initiating remediation');

    const tags = buildTags(webhookPayload);
    const step1Prompt = buildStep1Prompt(webhookPayload, triageResult.pinnedVersion);
    const devinSession = await devin.createSession(step1Prompt, tags, {
      package: pkg,
      step: 1,
    });
    log.info(
      { sessionId: devinSession.sessionId, sessionUrl: devinSession.sessionUrl },
      'Devin session created — step 1 (assess)'
    );

    const issue = await github.createIssue(webhookPayload, triageResult, devinSession);
    const progress = github.createProgressReporter(issue.number, devinSession);

    await progress.stepStarted(
      1,
      'Searching the repository for the pinned version and whether this alert applies.'
    );

    const step1Result = await devin.pollUntilDone(devinSession.sessionId, {
      package: pkg,
      step: 1,
      completeOnWaitingForUser: true,
      ...buildPollContext(pkg, 1, progress),
    });

    if (step1Result.timedOut || step1Result.blocked || step1Result.stopped) {
      await handleStepFailure(issue.number, 1, step1Result, devinSession, pkg);
      return;
    }

    const step1Assessment = await devin.extractStep1Assessment(step1Result);
    if (step1Assessment.affected === false) {
      await github.commentNotAffected(issue.number, step1Assessment);
      log.info(
        {
          pinnedVersion: step1Assessment.pinnedVersion,
          inventoryHint: triageResult.pinnedVersion,
        },
        'Not affected — Devin confirmed from codebase'
      );
      return;
    }

    if (step1Assessment.affected === null) {
      log.warn(
        { raw: step1Assessment.raw?.slice(0, 300) },
        'Could not parse Step 1 affected yes/no — continuing remediation'
      );
    }

    const confirmedPinnedVersion =
      step1Assessment.pinnedVersion ?? triageResult.pinnedVersion ?? 'unknown';

    await progress.stepComplete(1, {
      message: 'Impact confirmed — proceeding to migration plan.',
      extras: [`- **Pinned version**: ${confirmedPinnedVersion}`],
    });
    log.info(
      { step: 1, sessionId: devinSession.sessionId, pinnedVersion: confirmedPinnedVersion },
      'step 1 complete — impact confirmed'
    );

    const step2Prompt = buildStep2Prompt(webhookPayload, confirmedPinnedVersion);
    await devin.sendMessage(devinSession.sessionId, step2Prompt, { package: pkg, step: 2 });
    await progress.messageSent(2, 'Requested a detailed migration plan (no code changes).');
    log.info({ step: 2, sessionId: devinSession.sessionId }, 'step 2 message sent — polling');

    const step2Result = await devin.pollUntilDone(devinSession.sessionId, {
      package: pkg,
      step: 2,
      completeOnWaitingForUser: true,
      mustSeeWorkingFirst: true,
      ...buildPollContext(pkg, 2, progress),
    });

    if (step2Result.timedOut || step2Result.blocked || step2Result.stopped) {
      await handleStepFailure(issue.number, 2, step2Result, devinSession, pkg);
      return;
    }

    const migrationPlan = await devin.extractMigrationPlan(step2Result);
    const plan = migrationPlan.content?.trim() ?? '';

    const planPosted = await github.commentMigrationPlan(issue.number, {
      content: plan,
      filename: migrationPlan.filename,
      source: migrationPlan.source,
      session: devinSession,
    });

    if (!plan || !planPosted) {
      await github.commentFailure(issue.number, 2, 'Could not retrieve the full migration plan from Devin', {
        sessionId: devinSession.sessionId,
        sessionUrl: devinSession.sessionUrl,
      });
      log.error(
        { planLength: plan.length, source: migrationPlan.source },
        'Orchestration stopped — migration plan not available for GitHub or step 3'
      );
      return;
    }

    await progress.stepComplete(2, {
      message: 'Migration plan posted to this issue — starting execution.',
      extras: [
        migrationPlan.filename
          ? `- **Plan file**: \`${migrationPlan.filename}\``
          : '',
        `- **Plan length**: ${plan.length} characters`,
        migrationPlan.source ? `- **Source**: ${migrationPlan.source}` : '',
      ].filter(Boolean),
    });
    log.info(
      {
        step: 2,
        planLength: plan.length,
        filename: migrationPlan.filename,
        source: migrationPlan.source,
      },
      'step 2 complete — migration plan extracted'
    );

    const step3Prompt = buildStep3Prompt(webhookPayload, plan);
    await devin.sendMessage(devinSession.sessionId, step3Prompt, { package: pkg, step: 3 });
    await progress.messageSent(3, 'Instructed Devin to execute the plan and open a pull request.');
    log.info({ step: 3, sessionId: devinSession.sessionId }, 'step 3 message sent — polling');

    const step3Result = await devin.pollUntilDone(devinSession.sessionId, {
      package: pkg,
      step: 3,
      completeOnWaitingForUser: false,
      mustSeeWorkingFirst: true,
      ...buildPollContext(pkg, 3, progress),
    });

    if (step3Result.timedOut || step3Result.blocked || step3Result.stopped) {
      await handleStepFailure(issue.number, 3, step3Result, devinSession, pkg);
      return;
    }

    const prUrl = devin.getPullRequestUrl(step3Result);
    const elapsedMs = Date.now() - startMs;
    const totalElapsed = `${Math.round(elapsedMs / 1000)}s`;

    await progress.stepComplete(3, {
      message: 'Remediation finished.',
      extras: [`- **Pull request**: ${prUrl ?? 'pending'}`],
      elapsed: totalElapsed,
    });

    await github.commentOutcome(issue.number, {
      step1Result: { ...step1Result, pinnedVersion: confirmedPinnedVersion },
      step2Result,
      step3Result,
      plan,
      planFilename: migrationPlan.filename,
      prUrl,
      elapsedMs,
      devinSession,
    });

    log.info(
      {
        step: 3,
        prUrl,
        issueUrl: issue.url,
        elapsedMs,
        sessionUrl: devinSession.sessionUrl,
      },
      'PR opened — remediation complete'
    );
  } catch (err) {
    log.error({ err: err.message, stack: err.stack }, 'Orchestration failed with unexpected error');
  }
}
