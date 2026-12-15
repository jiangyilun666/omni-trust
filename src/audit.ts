/**
 * Append-only audit log with a hash chain — §7.7.
 *
 * Invariants enforced here (and tested):
 *  1. parameter masking happens *before* the record is written, so plaintext
 *     secrets never reach storage, not just the UI (§7.7 "写入前脱敏"),
 *  2. `hash` covers the previous hash, so deleting or editing a record breaks
 *     verification at a known sequence number,
 *  3. sequence numbers are monotonic — a replay/reorder is detectable.
 */
import type { AuditEvent } from './types.ts';
import { canonicalJson, sha256Hex } from './hash.ts';

export const GENESIS_HASH = '0'.repeat(64);

const SECRET_KEY_PATTERN =
  /(token|secret|password|passwd|pwd|api[-_]?key|private[-_]?key|authorization|cookie|credential|bearer|session[-_]?id|refresh)/i;

export function isSecretKey(key: string): boolean {
  return SECRET_KEY_PATTERN.test(key);
}

/** Correlation-friendly redaction: stable digest prefix, no recoverable material. */
export function redactValue(value: unknown): string {
  return `redacted:${sha256Hex(canonicalJson(value)).slice(0, 8)}`;
}

export function maskParams(params: Record<string, unknown> | undefined): Record<string, unknown> {
  if (!params) return {};
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(params)) {
    // A key can look like a secret while holding a count (`inputTokens: 120`).
    // Numbers are never credentials, so they are kept as data.
    if (isSecretKey(key) && typeof value !== 'number' && typeof value !== 'boolean') {
      out[key] = redactValue(value);
      continue;
    }
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      out[key] = maskParams(value as Record<string, unknown>);
      continue;
    }
    if (Array.isArray(value)) {
      out[key] = value.map((item) =>
        item && typeof item === 'object' ? maskParams(item as Record<string, unknown>) : item,
      );
      continue;
    }
    if (typeof value === 'string' && value.length > 220) {
      out[key] = `${value.slice(0, 220)}…`;
      continue;
    }
    out[key] = value;
  }
  return out;
}

export interface AuditInput {
  actor: string;
  agent: string;
  action: string;
  resource: string;
  params?: Record<string, unknown>;
  result: AuditEvent['result'];
  ts?: number;
  taskId?: string;
  stepId?: string;
  errorCode?: string;
}

export function chainHash(
  seq: number,
  prevHash: string,
  payload: Omit<AuditEvent, 'id' | 'seq' | 'prevHash' | 'hash'>,
): string {
  return sha256Hex(
    canonicalJson({
      seq,
      prevHash,
      actor: payload.actor,
      agent: payload.agent,
      action: payload.action,
      resource: payload.resource,
      paramsMasked: payload.paramsMasked,
      result: payload.result,
      ts: payload.ts,
      taskId: payload.taskId ?? '',
      stepId: payload.stepId ?? '',
      errorCode: payload.errorCode ?? '',
    }),
  );
}

export function appendAuditEvent(chain: readonly AuditEvent[], input: AuditInput): AuditEvent {
  const last = chain.length > 0 ? chain[chain.length - 1] : undefined;
  const seq = (last?.seq ?? 0) + 1;
  const prevHash = last?.hash ?? GENESIS_HASH;
  const payload: Omit<AuditEvent, 'id' | 'seq' | 'prevHash' | 'hash'> = {
    actor: input.actor,
    agent: input.agent,
    action: input.action,
    resource: input.resource,
    paramsMasked: maskParams(input.params),
    result: input.result,
    ts: input.ts ?? Date.now(),
    taskId: input.taskId,
    stepId: input.stepId,
    errorCode: input.errorCode,
  };
  return {
    id: `aud-${seq.toString().padStart(6, '0')}`,
    seq,
    prevHash,
    hash: chainHash(seq, prevHash, payload),
    ...payload,
  };
}

export interface ChainVerdict {
  ok: boolean;
  checked: number;
  brokenAtSeq?: number;
  reason?: 'hash-mismatch' | 'prev-mismatch' | 'sequence-gap';
}

export function verifyAuditChain(events: readonly AuditEvent[]): ChainVerdict {
  if (events.length === 0) return { ok: true, checked: 0 };
  let expectedPrev = GENESIS_HASH;
  let expectedSeq = 1;
  for (const event of events) {
    if (event.seq !== expectedSeq) {
      return { ok: false, checked: expectedSeq - 1, brokenAtSeq: event.seq, reason: 'sequence-gap' };
    }
    if (event.prevHash !== expectedPrev) {
      return { ok: false, checked: expectedSeq - 1, brokenAtSeq: event.seq, reason: 'prev-mismatch' };
    }
    const expectedHash = chainHash(event.seq, event.prevHash, {
      actor: event.actor,
      agent: event.agent,
      action: event.action,
      resource: event.resource,
      paramsMasked: event.paramsMasked,
      result: event.result,
      ts: event.ts,
      taskId: event.taskId,
      stepId: event.stepId,
      errorCode: event.errorCode,
    });
    if (expectedHash !== event.hash) {
      return { ok: false, checked: expectedSeq - 1, brokenAtSeq: event.seq, reason: 'hash-mismatch' };
    }
    expectedPrev = event.hash;
    expectedSeq += 1;
  }
  return { ok: true, checked: events.length };
}

/**
 * §7.7 external anchoring. V1 ships local anchoring only; the returned root can
 * be pushed to a SIEM once that connector exists. Showing it now keeps the
 * claim honest instead of implying anchoring already happens.
 */
export function computeAnchor(events: readonly AuditEvent[]): { root: string; count: number; anchoredExternally: false } {
  return {
    root: events.length ? (events[events.length - 1] as AuditEvent).hash : GENESIS_HASH,
    count: events.length,
    anchoredExternally: false,
  };
}
