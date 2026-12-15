/**
 * The policy kernel — one gate every action passes through (§8.2, §7.2 ③).
 *
 * Composition order matters and is asserted by tests:
 *   e-stop  >  red line  >  connection  >  egress switch  >  agent permission
 *           >  auto-approval rule  >  risk level
 *
 * E-stop is first because §8.2 makes it the highest priority and "任何权限不可绕过";
 * an auto-approval rule can never lift a red line, an irreversible action, an
 * external send or a high-risk action (§6.4).
 */
import type { Agent, ApprovalRule, ConnectorService, Reversibility, RiskLevel } from './types.ts';
import { detectRedline, type PolicyRequest, type RedlineHit } from './redline.ts';
import { actionDef, maxReversibility, maxRisk, permissionGranted, type ActionType } from './risk.ts';

export interface PolicyContext {
  eStop: boolean;
  agent?: Pick<Agent, 'id' | 'permissions'>;
  rules: readonly ApprovalRule[];
  /** Per-connector network egress switch (§7.5, default off). */
  egressEnabled: Partial<Record<ConnectorService, boolean>>;
  connectedServices: readonly ConnectorService[];
  allowedRoots: readonly string[];
  now: number;
}

export type Verdict = 'allow' | 'confirm' | 'approve' | 'block';

export interface Decision {
  verdict: Verdict;
  riskLevel: RiskLevel;
  reversibility: Reversibility;
  actionType: ActionType;
  approvalRequired: boolean;
  requiresDryRun: boolean;
  autoApprovedBy?: string;
  redline?: RedlineHit;
  reasonKeys: string[];
  errorCode?: string;
}

export interface ActionRequest extends PolicyRequest {
  type?: ActionType;
}

function deny(
  request: ActionRequest,
  reasonKeys: string[],
  errorCode: string,
  redline?: RedlineHit,
  riskOverride?: RiskLevel,
): Decision {
  const def = actionDef(request.action);
  return {
    verdict: 'block',
    riskLevel: riskOverride ?? def.riskLevel,
    reversibility: def.reversibility,
    actionType: request.type ?? def.type,
    approvalRequired: false,
    requiresDryRun: false,
    redline,
    reasonKeys,
    errorCode,
  };
}

/**
 * Four-dimensional scope: agent × service × action × params, with structured
 * key/value matching (never regex, so a crafted parameter cannot widen a rule).
 */
export function ruleMatches(rule: ApprovalRule, request: ActionRequest, now: number): boolean {
  if (!rule.enabled) return false;
  if (rule.expiresAt <= now) return false;
  if (rule.agentId !== request.agentId) return false;
  if (rule.service !== request.service) return false;
  if (rule.action !== request.action) return false;
  for (const entry of rule.paramsPattern) {
    const actual = request.params[entry.key];
    if (actual === undefined) return false;
    const rendered = typeof actual === 'object' ? JSON.stringify(actual) : String(actual);
    if (!entry.allowed.includes('*') && !entry.allowed.includes(rendered)) return false;
  }
  return true;
}

/** §6.4: rules must not be able to auto-approve these classes at all. */
export function ruleForbiddenReason(request: ActionRequest): string | null {
  const def = actionDef(request.action);
  if (def.riskLevel === 'high') return 'rule.forbiddenHighRisk';
  if (def.reversibility === 'irreversible') return 'rule.forbiddenIrreversible';
  if (def.egress || def.type === 'send') return 'rule.forbiddenEgress';
  return null;
}

export function authorize(request: ActionRequest, ctx: PolicyContext): Decision {
  const def = actionDef(request.action);
  const actionType = request.type ?? def.type;

  if (ctx.eStop) {
    return deny(request, ['reason.estopActive'], 'ESTOP_ACTIVE');
  }

  const redline = detectRedline({ ...request, type: actionType }, { allowedRoots: [...ctx.allowedRoots] });
  if (redline) {
    return deny(request, ['reason.redline', redline.labelKey], 'SEC_REDLINE_BLOCKED', redline, 'high');
  }

  if (!ctx.connectedServices.includes(request.service)) {
    return deny(request, ['reason.notConnected'], 'CONN_NOT_CONNECTED');
  }

  const egressOn = ctx.egressEnabled[request.service] !== false;
  if (def.egress && !egressOn) {
    return deny(request, ['reason.egressDisabled'], 'NET_EGRESS_DISABLED');
  }

  if (!ctx.agent) {
    return deny(request, ['reason.agentMissing'], 'PERM_DENIED');
  }
  if (!permissionGranted(ctx.agent.permissions, request.service, request.action)) {
    return deny(request, ['reason.permissionMissing'], 'PERM_DENIED');
  }

  const autoRule = ctx.rules.find((rule) => ruleMatches(rule, request, ctx.now) && ruleForbiddenReason(request) === null);
  if (autoRule) {
    return {
      verdict: 'allow',
      riskLevel: def.riskLevel,
      reversibility: def.reversibility,
      actionType,
      approvalRequired: false,
      requiresDryRun: def.egress,
      autoApprovedBy: autoRule.id,
      reasonKeys: ['reason.autoApproved'],
    };
  }

  // Data leaving the machine always runs a dry-run and asks again (§7.2 ④),
  // even when the volatility of the action itself is low.
  const requiresDryRun = def.egress || def.type === 'send';

  if (def.riskLevel === 'high' || def.reversibility === 'irreversible') {
    return {
      verdict: 'approve',
      riskLevel: def.riskLevel,
      reversibility: def.reversibility,
      actionType,
      approvalRequired: true,
      requiresDryRun: true,
      reasonKeys: [
        def.riskLevel === 'high' ? 'reason.highRisk' : 'reason.irreversible',
        'reason.manualApproval',
      ],
    };
  }

  if (def.riskLevel === 'medium' || requiresDryRun) {
    return {
      verdict: 'confirm',
      riskLevel: def.riskLevel,
      reversibility: def.reversibility,
      actionType,
      approvalRequired: false,
      requiresDryRun,
      reasonKeys: [def.riskLevel === 'medium' ? 'reason.mediumRisk' : 'reason.egressConfirm'],
    };
  }

  return {
    verdict: 'allow',
    riskLevel: def.riskLevel,
    reversibility: def.reversibility,
    actionType,
    approvalRequired: false,
    requiresDryRun: false,
    reasonKeys: ['reason.lowRisk'],
  };
}

/** Plan-level aggregate used to pick the planning branch (§2.5.2). */
export function aggregateRisk(decisions: readonly Decision[]): { riskLevel: RiskLevel; reversibility: Reversibility } {
  let risk: RiskLevel = 'low';
  let reversibility: Reversibility = 'reversible';
  for (const decision of decisions) {
    risk = maxRisk(risk, decision.riskLevel);
    reversibility = maxReversibility(reversibility, decision.reversibility);
  }
  return { riskLevel: risk, reversibility };
}

export interface RuleValidation {
  ok: boolean;
  errors: string[];
}

const RULE_KEY_PATTERN = /^[a-zA-Z][a-zA-Z0-9_.]{0,40}$/;

/** §8.1: paramsPattern is a structured allowlist. Reject anything regex-like. */
export function validateApprovalRule(rule: Pick<ApprovalRule, 'service' | 'action' | 'paramsPattern' | 'expiresAt'>, now: number): RuleValidation {
  const errors: string[] = [];
  const def = actionDef(rule.action);
  const forbidden = ruleForbiddenReason({ agentId: '', service: rule.service, action: rule.action, resource: '', params: {} });
  if (forbidden) errors.push(forbidden);
  if (rule.expiresAt <= now) errors.push('rule.expiryInPast');
  if (rule.expiresAt - now > 30 * 24 * 60 * 60 * 1000) errors.push('rule.expiryTooLong');
  if (def.service !== rule.service) errors.push('rule.serviceMismatch');
  for (const entry of rule.paramsPattern) {
    if (!RULE_KEY_PATTERN.test(entry.key)) errors.push(`rule.badParamKey:${entry.key}`);
    if (entry.allowed.length === 0) errors.push(`rule.emptyAllowlist:${entry.key}`);
    if (entry.allowed.some((value) => /[\\^$*+?()[\]{}|]/.test(value) && value !== '*')) {
      errors.push(`rule.regexLikeValue:${entry.key}`);
    }
  }
  return { ok: errors.length === 0, errors };
}

/** Human-readable reason for the UI; the code above stays machine-checkable. */
export function decisionTone(verdict: Verdict): 'success' | 'warn' | 'danger' | 'neutral' {
  if (verdict === 'block') return 'danger';
  if (verdict === 'approve') return 'danger';
  if (verdict === 'confirm') return 'warn';
  return 'success';
}
