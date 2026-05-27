import axios from 'axios';
import { config } from '../config.js';
import { logger, logAxiosError } from '../utils/logger.js';

const TERMINAL_STATUSES = new Set(['exit', 'error', 'suspended']);
const HUMAN_INPUT_DETAILS = new Set(['waiting_for_user', 'waiting_for_approval']);

function createClient() {
  return axios.create({
    baseURL: config.devin.baseUrl,
    headers: {
      Authorization: `Bearer ${config.devin.apiKey}`,
      'Content-Type': 'application/json',
    },
  });
}

function sessionsPath(devinId = '') {
  const base = `/organizations/${config.devin.orgId}/sessions`;
  return devinId ? `${base}/${normalizeDevinId(devinId)}` : base;
}

function normalizeDevinId(sessionId) {
  if (!sessionId) {
    return sessionId;
  }
  return sessionId.startsWith('devin-') ? sessionId : `devin-${sessionId}`;
}

function getSessionStatus(session) {
  return session?.status ?? session?.status_enum ?? 'unknown';
}

function isWaitingForHuman(session) {
  const detail = session?.status_detail ?? '';
  return HUMAN_INPUT_DETAILS.has(detail);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function formatElapsed(startMs) {
  const seconds = Math.floor((Date.now() - startMs) / 1000);
  if (seconds < 60) {
    return `${seconds}s`;
  }
  const minutes = Math.floor(seconds / 60);
  const rem = seconds % 60;
  return `${minutes}m ${rem}s`;
}

export async function verifyCredentials() {
  const log = logger.child({ step: 'devin' });
  const client = createClient();

  try {
    const { data } = await client.get('/self');
    const name = data.service_user_name ?? data.user_name ?? 'unknown';
    log.info(
      {
        principalType: data.principal_type,
        serviceUser: name,
        orgId: config.devin.orgId,
      },
      'Devin API credentials verified'
    );
    return data;
  } catch (err) {
    logAxiosError(log, err, { endpoint: '/self' });
    throw err;
  }
}

export async function createSession(prompt, _tags = [], logContext = {}) {
  const log = logger.child({ ...logContext, step: logContext.step });
  const client = createClient();

  try {
    const repos = config.github.repo ? [config.github.repo] : null;
    // Pass GitHub credentials to the Devin session so it can clone/fetch/private assets
    // without prompting for user approval.
    // NOTE: Do not log this value.
    const sessionSecrets = config.github.token
      ? [{ key: 'GITHUB_TOKEN', sensitive: true, value: config.github.token }]
      : null;

    const body = {
      prompt,
      ...(repos ? { repos } : {}),
      ...(sessionSecrets ? { session_secrets: sessionSecrets } : {}),
      // Avoid requiring an explicit approval step when the org is configured to allow it.
      ...(sessionSecrets ? { bypass_approval: true } : {}),
    };
    const response = await client.post(sessionsPath(), body);
    const data = response.data;
    const sessionId = normalizeDevinId(data.session_id ?? data.sessionId);
    const sessionUrl = data.url ?? data.session_url ?? data.sessionUrl;

    log.info({ sessionId, sessionUrl }, 'Devin session created');

    return { sessionId, sessionUrl };
  } catch (err) {
    logAxiosError(log, err, logContext);
    throw err;
  }
}

export async function sendMessage(sessionId, message, logContext = {}) {
  const devinId = normalizeDevinId(sessionId);
  const log = logger.child({ ...logContext, sessionId: devinId, step: logContext.step });
  const client = createClient();

  try {
    const { data } = await client.post(`${sessionsPath(devinId)}/messages`, { message });
    log.info({ sessionId: devinId }, `Follow-up message sent for step ${logContext.step}`);
    return data;
  } catch (err) {
    logAxiosError(log, err, logContext);
    throw err;
  }
}

export async function pollUntilDone(sessionId, logContext = {}) {
  const devinId = normalizeDevinId(sessionId);
  const log = logger.child({ ...logContext, sessionId: devinId });
  const client = createClient();
  const startMs = Date.now();
  const { pollIntervalMs, sessionTimeoutMs, humanWaitMaxMs } = config.devin;
  const { completeOnWaitingForUser = false, mustSeeWorkingFirst = false } = logContext;
  let waitingForHumanSinceMs = null;
  let sawWorking = false;

  while (true) {
    const elapsed = formatElapsed(startMs);

    if (Date.now() - startMs > sessionTimeoutMs) {
      log.error({ sessionId: devinId, elapsed }, 'Devin session timed out');
      return { timedOut: true, sessionId: devinId };
    }

    let session;
    try {
      const response = await client.get(sessionsPath(devinId));
      session = response.data;
    } catch (err) {
      logAxiosError(log, err, { sessionId: devinId, step: logContext.step });
      throw err;
    }

    const status = getSessionStatus(session);
    const statusDetail = session?.status_detail ?? null;
    const statusLabel = statusDetail ? `${status}/${statusDetail}` : status;

    log.info(
      { status, statusDetail, elapsed },
      `polling · ${statusLabel} · ${elapsed}`
    );

    if (typeof logContext.onProgress === 'function') {
      await logContext.onProgress({
        event: 'poll',
        status,
        statusDetail,
        elapsed,
        session,
      });
    }

    if (status === 'running' && statusDetail === 'working') {
      sawWorking = true;
    }

    if (status === 'running' && statusDetail === 'finished') {
      log.info({ elapsed, statusDetail }, `step complete · finished · ${elapsed}`);
      if (typeof logContext.onProgress === 'function') {
        await logContext.onProgress({
          event: 'complete',
          status,
          statusDetail,
          elapsed,
          session,
        });
      }
      return { session, sessionId: devinId, status, statusDetail, stepComplete: true };
    }

    // waiting_for_user means Devin finished a turn and awaits the next instruction in this session.
    if (isWaitingForHuman(session)) {
      if (completeOnWaitingForUser && (!mustSeeWorkingFirst || sawWorking)) {
        log.info(
          { status, statusDetail, elapsed },
          `step complete · ready for next message · ${elapsed}`
        );
        if (typeof logContext.onProgress === 'function') {
          await logContext.onProgress({
            event: 'complete',
            status,
            statusDetail,
            elapsed,
            session,
          });
        }
        return { session, sessionId: devinId, status, statusDetail, stepComplete: true };
      }

      if (waitingForHumanSinceMs === null) {
        waitingForHumanSinceMs = Date.now();
      }

      const waitElapsedMs = Date.now() - waitingForHumanSinceMs;
      const latestMessage = await fetchLatestAssistantMessage(client, devinId);

      log.warn(
        {
          status,
          statusDetail,
          elapsed,
          waitingForHumanElapsedMs: waitElapsedMs,
          latestMessage: latestMessage.slice(0, 500),
        },
        `needs human input · ${statusLabel} · ${elapsed}`
      );

      if (typeof logContext.onProgress === 'function') {
        await logContext.onProgress({
          event: 'waiting',
          status,
          statusDetail,
          elapsed,
          excerpt: latestMessage,
          session,
        });
      }

      if (waitElapsedMs > humanWaitMaxMs) {
        return { blocked: true, session, sessionId: devinId, status, statusDetail };
      }
    } else {
      waitingForHumanSinceMs = null;
    }

    if (!TERMINAL_STATUSES.has(status)) {
      await sleep(pollIntervalMs);
      continue;
    }

    if (status === 'exit') {
      log.info({ elapsed, statusDetail }, `step complete · exit · ${elapsed}`);
      if (typeof logContext.onProgress === 'function') {
        await logContext.onProgress({
          event: 'complete',
          status,
          statusDetail,
          elapsed,
          session,
        });
      }
      return { session, sessionId: devinId, status };
    }

    if (status === 'suspended') {
      log.warn({ status, statusDetail, elapsed }, `blocked · suspended · ${elapsed}`);
      return { blocked: true, session, sessionId: devinId, status, statusDetail };
    }

    log.warn({ status, statusDetail, elapsed }, `stopped · ${status} · ${elapsed}`);
    return { stopped: true, session, sessionId: devinId, status, statusDetail };
  }
}

async function fetchLatestAssistantMessage(client, devinId) {
  try {
    const { data } = await client.get(`${sessionsPath(devinId)}/messages`);
    const items = data.items ?? data.messages ?? [];
    const messageToText = (m) => {
      if (!m) return '';
      if (typeof m === 'string') return m;
      if (typeof m.content === 'string') return m.content;
      if (typeof m.text === 'string') return m.text;
      if (typeof m.message === 'string') return m.message;
      if (Array.isArray(m.content)) {
        return m.content
          .map((p) => (typeof p === 'string' ? p : p?.text ?? p?.value ?? p?.message ?? p?.content))
          .filter(Boolean)
          .join('\n');
      }
      if (Array.isArray(m.parts)) {
        return m.parts
          .map((p) => (typeof p === 'string' ? p : p?.text ?? p?.value ?? p?.content))
          .filter(Boolean)
          .join('\n');
      }
      if (typeof m.content === 'object' && m.content) {
        return m.content?.text ?? m.content?.value ?? m.content?.message ?? '';
      }
      return '';
    };

    // Devin message objects can vary; to avoid missing the answer due to schema/role mismatches,
    // return the last non-empty message text across all items.
    const messageTexts = items
      .map(messageToText)
      .filter((s) => typeof s === 'string' && s.trim().length > 0);

    return messageTexts[messageTexts.length - 1] ?? '';
  } catch {
    return '';
  }
}

function attachmentsPath(devinId) {
  return `${sessionsPath(devinId)}/attachments`;
}

function orgAttachmentPath(uuid, name) {
  return `/organizations/${config.devin.orgId}/attachments/${uuid}/${encodeURIComponent(name)}`;
}

function normalizeAttachmentList(data) {
  if (Array.isArray(data)) {
    return data;
  }
  if (Array.isArray(data?.items)) {
    return data.items;
  }
  return [];
}

const APP_ATTACHMENT_URL =
  /https:\/\/app\.devin\.ai\/attachments\/([0-9a-f-]{36})\/([^"\s)\]]+)/gi;

function parseAttachmentRefsFromText(text) {
  const refs = [];
  const seen = new Set();
  if (!text) {
    return refs;
  }

  for (const match of text.matchAll(APP_ATTACHMENT_URL)) {
    const uuid = match[1];
    const name = decodeURIComponent(match[2].replace(/[.,;:]+$/, ''));
    const key = `${uuid}:${name}`;
    if (!seen.has(key)) {
      seen.add(key);
      refs.push({ uuid, name });
    }
  }

  const jsonUrl = /"url"\s*:\s*"(https:\/\/app\.devin\.ai\/attachments\/[^"]+)"/gi;
  for (const match of text.matchAll(jsonUrl)) {
    const parts = match[1].match(/attachments\/([0-9a-f-]{36})\/(.+)$/i);
    if (!parts) {
      continue;
    }
    const uuid = parts[1];
    const name = decodeURIComponent(parts[2]);
    const key = `${uuid}:${name}`;
    if (!seen.has(key)) {
      seen.add(key);
      refs.push({ uuid, name });
    }
  }

  return refs;
}

function extractExpectedBytes(text) {
  const match = text?.match(/file_size_bytes["']?\s*:\s*(\d+)/i);
  return match ? Number(match[1]) : null;
}

function stripEphemeralAttachmentMetadata(text) {
  if (!text) {
    return '';
  }
  let out = text;
  out = out.replace(
    /\{[^{}]*"url"\s*:\s*"https:\/\/app\.devin\.ai\/attachments\/[^"]+"[^{}]*\}/gi,
    ''
  );
  out = out.replace(/\{[^{}]*"file_size_bytes"\s*:\s*\d+[^{}]*\}/gi, '');
  out = out.replace(/https:\/\/app\.devin\.ai\/attachments\/[^\s)\]]+/gi, '');
  return out.replace(/\n{3,}/g, '\n\n').trim();
}

function isLikelyPlanSummaryOnly(text, expectedBytes) {
  const len = text?.trim().length ?? 0;
  if (expectedBytes && expectedBytes > 2000 && len < expectedBytes * 0.15) {
    return true;
  }
  return (
    len < 1500 &&
    /key findings|file_size_bytes|app\.devin\.ai\/attachments/i.test(text ?? '')
  );
}

function scorePlanAttachment(att) {
  const name = (att?.name ?? '').toLowerCase();
  let score = 0;
  if (name.endsWith('.md')) score += 10;
  if (/migration|plan/.test(name)) score += 20;
  if (att?.source === 'devin') score += 5;
  if (String(att?.content_type ?? '').includes('markdown')) score += 5;
  return score;
}

async function downloadAttachmentViaOrgApi(uuid, name) {
  const client = createClient();
  try {
    const { data } = await client.get(orgAttachmentPath(uuid, name), {
      maxRedirects: 5,
      responseType: 'text',
      timeout: 60_000,
      maxContentLength: 10 * 1024 * 1024,
    });
    const text = typeof data === 'string' ? data : String(data);
    return text.trim().length >= 80 ? text : null;
  } catch {
    return null;
  }
}

async function downloadAttachmentText(url) {
  const headers = {};
  if (/devin\.ai/i.test(url)) {
    headers.Authorization = `Bearer ${config.devin.apiKey}`;
  }
  const { data } = await axios.get(url, {
    headers,
    responseType: 'text',
    timeout: 60_000,
    maxRedirects: 5,
    maxContentLength: 10 * 1024 * 1024,
  });
  return typeof data === 'string' ? data : String(data);
}

async function downloadAttachmentContent(att) {
  const fromUrl = att?.url ? parseAttachmentRefsFromText(att.url)[0] : null;
  const uuid = fromUrl?.uuid ?? att?.attachment_id;
  const name = fromUrl?.name ?? att?.name;

  if (uuid && name) {
    const viaApi = await downloadAttachmentViaOrgApi(uuid, name);
    if (viaApi) {
      return viaApi;
    }
  }

  if (!att?.url) {
    return null;
  }

  try {
    const text = await downloadAttachmentText(att.url);
    return text.trim().length >= 80 ? text : null;
  } catch {
    return null;
  }
}

async function fetchPlanFromAttachments(sessionId, { retries = 3, retryDelayMs = 2000 } = {}) {
  const log = logger.child({ step: 'devin', sessionId: normalizeDevinId(sessionId) });
  const client = createClient();
  const devinId = normalizeDevinId(sessionId);

  try {
    for (let attempt = 0; attempt < retries; attempt += 1) {
      const { data } = await client.get(attachmentsPath(devinId));
      const items = normalizeAttachmentList(data);

      if (items.length === 0) {
        if (attempt < retries - 1) {
          log.info({ attempt: attempt + 1 }, 'No session attachments yet — retrying');
          await sleep(retryDelayMs);
          continue;
        }
        log.info('No session attachments found');
        return { content: '', filename: null, source: null };
      }

      const ranked = [...items].sort((a, b) => scorePlanAttachment(b) - scorePlanAttachment(a));
      const candidates = ranked.filter(
        (att) =>
          (att?.url || att?.attachment_id) &&
          (scorePlanAttachment(att) >= 10 || att.name?.toLowerCase().endsWith('.md'))
      );

      for (const att of candidates.length > 0 ? candidates : ranked) {
        const text = await downloadAttachmentContent(att);
        if (!text) {
          continue;
        }

        log.info(
          { name: att.name, bytes: text.length, attachmentId: att.attachment_id },
          'Migration plan loaded from Devin attachment'
        );
        return {
          content: text,
          filename: att.name ?? 'migration-plan.md',
          source: 'attachment',
        };
      }

      if (attempt < retries - 1) {
        await sleep(retryDelayMs);
      }
    }
  } catch (err) {
    logAxiosError(log, err, { sessionId: devinId });
  }

  return { content: '', filename: null, source: null };
}

async function fetchPlanFromMessageAttachments(sessionId) {
  const log = logger.child({ step: 'devin', sessionId: normalizeDevinId(sessionId) });
  const client = createClient();
  const devinId = normalizeDevinId(sessionId);
  const message = await fetchLatestAssistantMessage(client, devinId);
  const refs = parseAttachmentRefsFromText(message);
  const expectedBytes = extractExpectedBytes(message);

  for (const { uuid, name } of refs) {
    const text = await downloadAttachmentViaOrgApi(uuid, name);
    if (!text) {
      log.warn({ uuid, name }, 'Could not download attachment referenced in Devin message');
      continue;
    }

    log.info({ name, bytes: text.length, uuid }, 'Migration plan loaded via attachments API');
    return {
      content: text,
      filename: name,
      source: 'attachment-api',
    };
  }

  const sanitized = stripEphemeralAttachmentMetadata(message);
  if (isLikelyPlanSummaryOnly(sanitized, expectedBytes)) {
    log.warn(
      { chars: sanitized.length, expectedBytes },
      'Devin message looks like a summary only — not posting ephemeral attachment links'
    );
    return { content: '', filename: null, source: null };
  }

  if (sanitized.length >= 80) {
    return { content: sanitized, filename: null, source: 'message' };
  }

  return { content: '', filename: null, source: null };
}

/**
 * Prefer the Step 2 markdown attachment; fall back to session output / messages.
 */
export async function extractMigrationPlan(sessionResult) {
  const session = sessionResult?.session ?? sessionResult;
  const sessionId = sessionResult?.sessionId ?? session?.session_id ?? session?.sessionId;

  if (sessionId) {
    const fromAttachment = await fetchPlanFromAttachments(sessionId);
    if (fromAttachment.content?.trim()) {
      return fromAttachment;
    }

    const fromMessageAttachment = await fetchPlanFromMessageAttachments(sessionId);
    if (fromMessageAttachment.content?.trim()) {
      return fromMessageAttachment;
    }
  }

  const fallback = stripEphemeralAttachmentMetadata(
    await extractPlanFromSessionOutput(sessionResult)
  );
  if (isLikelyPlanSummaryOnly(fallback, extractExpectedBytes(fallback))) {
    return { content: '', filename: null, source: null };
  }

  return {
    content: fallback,
    filename: null,
    source: fallback ? 'message' : null,
  };
}

async function extractPlanFromSessionOutput(sessionResult) {
  const log = logger.child({ step: 'devin' });
  const session = sessionResult?.session ?? sessionResult;

  if (!session) {
    log.warn('No session object provided for plan extraction');
    return '';
  }

  const fromStructured = extractFromStructuredOutput(session.structured_output);
  if (fromStructured) {
    return fromStructured;
  }

  if (typeof session.output === 'string' && session.output.trim()) {
    return session.output;
  }

  const sessionId = session.session_id ?? sessionResult?.sessionId;
  if (sessionId) {
    const client = createClient();
    const fromMessages = await fetchLatestAssistantMessage(client, sessionId);
    if (fromMessages) {
      return fromMessages;
    }
  }

  log.warn({ sessionId: session.session_id }, 'Could not extract plan from session output');
  return '';
}

function extractFromStructuredOutput(structured) {
  if (!structured) {
    return '';
  }
  if (typeof structured === 'string') {
    return structured;
  }
  if (typeof structured === 'object') {
    return (
      structured.plan ??
      structured.migration_plan ??
      structured.output ??
      structured.text ??
      JSON.stringify(structured, null, 2)
    );
  }
  return '';
}

export async function extractStep1Assessment(sessionResult) {
  const text = await extractLatestMessageText(sessionResult);
  const normalized = text.trim();

  const affectedLine = normalized.match(/^Affected:\s*(yes|no)\b/im);
  const versionLine = normalized.match(/^Pinned version:\s*(.+)$/im);

  let affected = null;
  if (affectedLine) {
    affected = affectedLine[1].toLowerCase() === 'yes';
  } else if (/\bnot affected\b/i.test(normalized) || /\boutside (the )?affected range\b/i.test(normalized)) {
    affected = false;
  } else if (/\byes\b/i.test(normalized) && !/\bno\b/i.test(normalized.split('\n')[0] ?? '')) {
    affected = true;
  } else if (/\bno\b/i.test(normalized)) {
    affected = false;
  }

  const pinnedVersion =
    versionLine?.[1]?.trim() ??
    normalized.match(/\bpinned version[:\s]+([0-9][^\s,;)]*)/i)?.[1]?.trim() ??
    null;

  return { affected, pinnedVersion, raw: text };
}

export async function extractPlanOutput(sessionResult) {
  const { content } = await extractMigrationPlan(sessionResult);
  return content ?? '';
}

// Used by extractStep1Assessment — messages only, not attachments.
export async function extractLatestMessageText(sessionResult) {
  return extractPlanFromSessionOutput(sessionResult);
}

export function getPullRequestUrl(sessionResult) {
  const session = sessionResult?.session ?? sessionResult;
  const fromList = session?.pull_requests;
  if (Array.isArray(fromList) && fromList.length > 0) {
    const last = fromList[fromList.length - 1];
    return last.pr_url ?? last.url ?? null;
  }
  return (
    session?.pull_request?.url ??
    session?.links?.pull_request?.url ??
    session?.pull_request_url ??
    session?.pr_url ??
    null
  );
}
