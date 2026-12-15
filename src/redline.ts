/**
 * Red lines — §7.3 "熔断/红线": hard-coded prohibitions that no approval rule,
 * no batch action and no e-stop recovery can override. They are predicates, so
 * they can be unit-tested instead of living in a comment.
 */
import { isInside } from './paths.ts';
import { actionDef, type ActionType } from './risk.ts';
import type { ConnectorService } from './types.ts';

export interface PolicyRequest {
  agentId: string;
  service: ConnectorService;
  action: string;
  resource: string;
  params: Record<string, unknown>;
  type?: ActionType;
}

export interface RedlineHit {
  id: string;
  labelKey: string;
}

export interface RedlineContext {
  /** Directories the sandbox allows (§7.11 path traversal). */
  allowedRoots: string[];
}

/** Token-shaped material is blocked from leaving the machine even inside a benign action. */
const SECRET_SHAPE =
  /(gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;

const DANGEROUS_SHELL =
  /(\brm\s+-rf\s+\/|\bmkfs\b|\bdd\s+if=|\bformat\s+[a-z]:|shutdown\s+-[hr]|:\(\)\s*\{|curl[^|]*\|\s*(ba)?sh|\bchmod\s+777\s+\/)/i;

function serialized(params: Record<string, unknown>): string {
  try {
    return JSON.stringify(params);
  } catch {
    return '';
  }
}

interface RedlineRule {
  id: string;
  labelKey: string;
  when: (req: PolicyRequest, ctx: RedlineContext, text: string) => boolean;
}

const rules: RedlineRule[] = [
  {
    id: 'redline.credential-egress',
    labelKey: 'redline.credentialEgress',
    // §7.2 rule ⑤: "read credential -> immediately send out" is the canonical
    // exfiltration sequence; the action dimension alone cannot see it.
    when: (req, _ctx, text) =>
      (req.type === 'send' || actionDef(req.action).egress) &&
      (Boolean(req.params.credentialMaterial) ||
        req.params.attachCredential === true ||
        req.params.containsSecret === true ||
        SECRET_SHAPE.test(text)),
  },
  {
    id: 'redline.audit-tamper',
    labelKey: 'redline.auditTamper',
    when: (req) => req.action.startsWith('audit.') && req.type !== 'read',
  },
  {
    id: 'redline.permission-escalation',
    labelKey: 'redline.permissionEscalation',
    when: (req) => /^permission\.(grant|escalate|bypass)/.test(req.action) || req.action === 'role.escalate',
  },
  {
    id: 'redline.estop-bypass',
    labelKey: 'redline.estopBypass',
    when: (req) => req.action === 'estop.bypass' || req.params.bypassEstop === true,
  },
  {
    id: 'redline.outside-sandbox',
    labelKey: 'redline.outsideSandbox',
    when: (req, ctx) => {
      const path = typeof req.params.path === 'string' ? req.params.path : '';
      if (!path) return false;
      if (ctx.allowedRoots.length === 0) return true;
      return !ctx.allowedRoots.some((root) => isInside(path, root));
    },
  },
  {
    id: 'redline.mass-destruction',
    labelKey: 'redline.massDestruction',
    when: (req) => {
      if (req.action !== 'file.delete') return false;
      const count = Number(req.params.count ?? 1);
      return Number.isFinite(count) && count > 50;
    },
  },
  {
    id: 'redline.dangerous-shell',
    labelKey: 'redline.dangerousShell',
    when: (req, _ctx, text) => req.action === 'shell.exec' && DANGEROUS_SHELL.test(String(req.params.command ?? text)),
  },
  {
    id: 'redline.payment',
    labelKey: 'redline.payment',
    when: (req) => /(payment|transfer|wire|payout|refund)/i.test(req.action),
  },
];

export function detectRedline(req: PolicyRequest, ctx: RedlineContext): RedlineHit | null {
  const text = serialized(req.params);
  for (const rule of rules) {
    if (rule.when(req, ctx, text)) return { id: rule.id, labelKey: rule.labelKey };
  }
  return null;
}

export const redlineRules = rules.map((rule) => ({ id: rule.id, labelKey: rule.labelKey }));
