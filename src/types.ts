/**
 * Shared types for the standalone Trust OS kernel.
 *
 * `ConnectorService` is an open string type here: applications define their own
 * services and action catalogue entries (see `registerAction`).
 */
export type RiskLevel = 'low' | 'medium' | 'high';
export type Reversibility = 'reversible' | 'compensable' | 'irreversible';
export type ConnectorService = string;

export interface Agent {
  id: string;
  permissions: string[];
}

export interface ApprovalRule {
  id: string;
  agentId: string;
  service: ConnectorService;
  action: string;
  paramsPattern: Array<{ key: string; allowed: string[] }>;
  enabled: boolean;
  expiresAt: number;
}

export type AuditResult = 'success' | 'failure' | 'blocked' | 'pending';

export interface AuditEvent {
  id: string;
  seq: number;
  prevHash: string;
  hash: string;
  actor: string;
  agent: string;
  action: string;
  resource: string;
  paramsMasked: Record<string, unknown>;
  result: AuditResult;
  ts: number;
  taskId?: string;
  stepId?: string;
  errorCode?: string;
}
