/**
 * Action catalogue and risk classification — §7.3 / D1.
 *
 * The catalogue is the *only* place that decides a risk level. Anything not in
 * it is treated as high risk + irreversible, because an unknown action must
 * never inherit the trust of a known one.
 */
import type { ConnectorService, Reversibility, RiskLevel } from './types.ts';

export type ActionType = 'read' | 'write' | 'execute' | 'send';

/**
 * `egress` deliberately means "carries user content or an artifact off the
 * machine", not "performs a remote write". A label or archive operation is a
 * remote write with no payload, so it can be covered by an auto-approval rule;
 * a comment, an upload or a mail send cannot. Reading it the other way makes
 * auto-approval useless (every write would be ineligible) — documented in
 * docs/DECISIONS.md.
 */
export interface ActionDef {
  id: string;
  service: ConnectorService;
  type: ActionType;
  riskLevel: RiskLevel;
  reversibility: Reversibility;
  labelKey: string;
  /** True for anything that leaves the machine (§7.2 rule ④). */
  egress: boolean;
  /** Destructive even locally; always needs the "cannot be undone" treatment. */
  destructive?: boolean;
}

const A = (def: ActionDef): ActionDef => def;

export const ACTION_CATALOG: Record<string, ActionDef> = {
  'repo.read': A({ id: 'repo.read', service: 'github', type: 'read', riskLevel: 'low', reversibility: 'reversible', labelKey: 'action.repoRead', egress: false }),
  'pr.list': A({ id: 'pr.list', service: 'github', type: 'read', riskLevel: 'low', reversibility: 'reversible', labelKey: 'action.prList', egress: false }),
  'pr.diff': A({ id: 'pr.diff', service: 'github', type: 'read', riskLevel: 'low', reversibility: 'reversible', labelKey: 'action.prDiff', egress: false }),
  'pr.review': A({ id: 'pr.review', service: 'github', type: 'write', riskLevel: 'medium', reversibility: 'compensable', labelKey: 'action.prReview', egress: true }),
  'pr.comment': A({ id: 'pr.comment', service: 'github', type: 'write', riskLevel: 'medium', reversibility: 'compensable', labelKey: 'action.prComment', egress: true }),
  'pr.merge': A({ id: 'pr.merge', service: 'github', type: 'write', riskLevel: 'high', reversibility: 'compensable', labelKey: 'action.prMerge', egress: false }),
  'issue.list': A({ id: 'issue.list', service: 'github', type: 'read', riskLevel: 'low', reversibility: 'reversible', labelKey: 'action.issueList', egress: false }),
  'issue.create': A({ id: 'issue.create', service: 'github', type: 'write', riskLevel: 'medium', reversibility: 'compensable', labelKey: 'action.issueCreate', egress: true }),
  'issue.comment': A({ id: 'issue.comment', service: 'github', type: 'write', riskLevel: 'medium', reversibility: 'compensable', labelKey: 'action.issueComment', egress: true }),
  'issue.close': A({ id: 'issue.close', service: 'github', type: 'write', riskLevel: 'medium', reversibility: 'reversible', labelKey: 'action.issueClose', egress: false }),
  'issue.label': A({ id: 'issue.label', service: 'github', type: 'write', riskLevel: 'low', reversibility: 'reversible', labelKey: 'action.issueLabel', egress: false }),
  'mail.list': A({ id: 'mail.list', service: 'gmail', type: 'read', riskLevel: 'low', reversibility: 'reversible', labelKey: 'action.mailList', egress: false }),
  'mail.draft': A({ id: 'mail.draft', service: 'gmail', type: 'write', riskLevel: 'low', reversibility: 'reversible', labelKey: 'action.mailDraft', egress: false }),
  'mail.archive': A({ id: 'mail.archive', service: 'gmail', type: 'write', riskLevel: 'low', reversibility: 'reversible', labelKey: 'action.mailArchive', egress: false }),
  'mail.label': A({ id: 'mail.label', service: 'gmail', type: 'write', riskLevel: 'low', reversibility: 'reversible', labelKey: 'action.mailLabel', egress: false }),
  'mail.send': A({ id: 'mail.send', service: 'gmail', type: 'send', riskLevel: 'high', reversibility: 'irreversible', labelKey: 'action.mailSend', egress: true }),
  'friend.find': A({ id: 'friend.find', service: 'qq', type: 'read', riskLevel: 'low', reversibility: 'reversible', labelKey: 'action.qqFriendFind', egress: false }),
  'message.send': A({ id: 'message.send', service: 'qq', type: 'send', riskLevel: 'high', reversibility: 'irreversible', labelKey: 'action.qqMessageSend', egress: true }),
  'notion.read': A({ id: 'notion.read', service: 'notion', type: 'read', riskLevel: 'low', reversibility: 'reversible', labelKey: 'action.notionRead', egress: false }),
  'notion.search': A({ id: 'notion.search', service: 'notion', type: 'read', riskLevel: 'low', reversibility: 'reversible', labelKey: 'action.notionSearch', egress: false }),
  'notion.query': A({ id: 'notion.query', service: 'notion', type: 'read', riskLevel: 'low', reversibility: 'reversible', labelKey: 'action.notionQuery', egress: false }),
  'notion.create': A({ id: 'notion.create', service: 'notion', type: 'write', riskLevel: 'low', reversibility: 'reversible', labelKey: 'action.notionCreate', egress: true }),
  'notion.update': A({ id: 'notion.update', service: 'notion', type: 'write', riskLevel: 'medium', reversibility: 'reversible', labelKey: 'action.notionUpdate', egress: true }),
  'file.read': A({ id: 'file.read', service: 'filesystem', type: 'read', riskLevel: 'low', reversibility: 'reversible', labelKey: 'action.fileRead', egress: false }),
  'file.write': A({ id: 'file.write', service: 'filesystem', type: 'write', riskLevel: 'medium', reversibility: 'reversible', labelKey: 'action.fileWrite', egress: false }),
  'file.delete': A({ id: 'file.delete', service: 'filesystem', type: 'write', riskLevel: 'high', reversibility: 'irreversible', labelKey: 'action.fileDelete', egress: false, destructive: true }),
  'wechat.draft': A({ id: 'wechat.draft', service: 'local', type: 'write', riskLevel: 'low', reversibility: 'reversible', labelKey: 'action.wechatDraft', egress: false }),
  'wechat.open': A({ id: 'wechat.open', service: 'local', type: 'execute', riskLevel: 'low', reversibility: 'reversible', labelKey: 'action.wechatOpen', egress: false }),
  'calendar.create': A({ id: 'calendar.create', service: 'local', type: 'write', riskLevel: 'low', reversibility: 'reversible', labelKey: 'action.calendarCreate', egress: false }),
  'memory.write': A({ id: 'memory.write', service: 'local', type: 'write', riskLevel: 'low', reversibility: 'reversible', labelKey: 'action.memoryWrite', egress: false }),
  'backup.create': A({ id: 'backup.create', service: 'local', type: 'execute', riskLevel: 'low', reversibility: 'reversible', labelKey: 'action.backupCreate', egress: false }),
  'screen.capture': A({ id: 'screen.capture', service: 'local', type: 'read', riskLevel: 'medium', reversibility: 'reversible', labelKey: 'action.screenCapture', egress: false }),
  'shell.exec': A({ id: 'shell.exec', service: 'local', type: 'execute', riskLevel: 'high', reversibility: 'irreversible', labelKey: 'action.shellExec', egress: false, destructive: true }),
  'deploy.run': A({ id: 'deploy.run', service: 'local', type: 'execute', riskLevel: 'high', reversibility: 'irreversible', labelKey: 'action.deployRun', egress: true, destructive: true }),
};

const UNKNOWN: ActionDef = {
  id: 'unknown',
  service: 'local',
  type: 'execute',
  riskLevel: 'high',
  reversibility: 'irreversible',
  labelKey: 'action.unknown',
  egress: true,
  destructive: true,
};

export function actionDef(action: string): ActionDef {
  return ACTION_CATALOG[action] ?? UNKNOWN;
}

const RISK_ORDER: Record<RiskLevel, number> = { low: 0, medium: 1, high: 2 };

export function maxRisk(a: RiskLevel, b: RiskLevel): RiskLevel {
  return RISK_ORDER[a] >= RISK_ORDER[b] ? a : b;
}

const REVERSIBILITY_ORDER: Record<Reversibility, number> = { reversible: 0, compensable: 1, irreversible: 2 };

export function maxReversibility(a: Reversibility, b: Reversibility): Reversibility {
  return REVERSIBILITY_ORDER[a] >= REVERSIBILITY_ORDER[b] ? a : b;
}

/**
 * §8.2 五维权限: the agent's granted permission strings are `service.action`
 * pairs. A wildcard form `service.*` is honoured, never a global `*`.
 */
/**
 * Actions that are pure local cognition: planning, answering, narrating. They touch no
 * external system, produce no side effect and can be undone by doing nothing, so they are
 * **implicitly allowed** for every employee. Without this, asking an employee a question
 * returned a red "this employee lacks permission" card — which is nonsense for the two
 * capabilities the product exists to demonstrate.
 *
 * Everything that reaches a connector, writes a file or sends something still goes
 * through the permission matrix and the approval path.
 */
export const isLocalCognition = (service: ConnectorService, action: string): boolean =>
  service === 'local' && (action === 'plan' || action === 'answer' || action === 'narrate' || action === 'summarise');

export function permissionGranted(permissions: readonly string[], service: ConnectorService, action: string): boolean {
  if (isLocalCognition(service, action)) return true;
  if (permissions.includes(`${service}.${action}`)) return true;
  if (permissions.includes(`${service}.*`)) return true;
  const domain = action.split('.')[0] ?? '';
  return permissions.includes(`${service}.${domain}.*`);
}

/** Register (or replace) an action's risk definition at runtime. */
export function registerAction(def: ActionDef): void {
  ACTION_CATALOG[def.id] = def;
}

/** Identity helper for defining actions with full type inference. */
export function defineAction(def: ActionDef): ActionDef {
  return def;
}
