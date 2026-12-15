# omni-trust — behavioural specification (v0.1)

This document is the normative contract for the kernel. Every numbered rule maps to at
least one assertion in `test/trust.test.ts`.

## 1. Decision pipeline

`authorize(request, context)` evaluates layers in this exact order and stops at the first
blocking layer:

1. **E-stop** — `context.eStop === true` → `block`, error `ESTOP_ACTIVE`, reason `reason.estopActive`.
2. **Red lines** — any matching predicate in `redline.ts` → `block`, error `SEC_REDLINE_BLOCKED`,
   risk forced to `high`, the hit is returned in `decision.redline`.
3. **Connection** — `request.service` must be in `context.connectedServices`; else `block`,
   `CONN_NOT_CONNECTED`, reason `reason.notConnected`.
4. **Network egress** — if the action definition has `egress: true` and
   `context.egressEnabled[service] === false` → `block`, `NET_EGRESS_DISABLED`,
   reason `reason.egressDisabled`.
5. **Permission** — `context.agent` must exist and `permissionGranted` must pass; else
   `block`, `PERM_DENIED` (`reason.agentMissing` when no agent).
6. **Auto-approval rule** — the first enabled, unexpired rule matching agent × service ×
   action × params that is *not forbidden* returns `allow` with `autoApprovedBy` and
   `reason.autoApproved`.
7. **Risk** —
   - `high` risk or `irreversible` → `approve`; `approvalRequired: true`, `requiresDryRun: true`,
     reasons `[highRisk|irreversible, manualApproval]`;
   - `medium` risk, or dry-run required (`egress` or `type: 'send'`) → `confirm`;
     `requiresDryRun` set; reason `reason.mediumRisk` or `reason.egressConfirm`;
   - otherwise → `allow`, `reason.lowRisk`, `requiresDryRun: false`.

Every `Decision` carries: `verdict`, `riskLevel`, `reversibility`, `actionType`,
`approvalRequired`, `requiresDryRun`, `reasonKeys`, optionally `autoApprovedBy`,
`redline`, `errorCode`.

## 2. Risk catalogue

- `ACTION_CATALOG` is a closed map of action id → `ActionDef`:
  `{ id, service, type: 'read'|'write'|'execute'|'send', riskLevel, reversibility,
  labelKey, egress, destructive? }`.
- `actionDef(id)` returns the catalogue entry, or `UNKNOWN`:
  `{ riskLevel: 'high', reversibility: 'irreversible', type: 'execute', egress: true,
  destructive: true, labelKey: 'action.unknown' }`.
- `registerAction(def)` adds/replaces an entry; `defineAction(def)` is a typed identity helper.
- `maxRisk('low'|'medium'|'high')` and `maxReversibility('reversible'|'compensable'|'irreversible')`
  are total orders. `aggregateRisk(decisions)` returns the maximum of both dimensions.

## 3. Permissions

`permissionGranted(permissions, service, action)` is true when:

- `service === 'local'` and `action` ∈ `{plan, answer, narrate, summarise}` (implicit local cognition); or
- `permissions` contains `service.action`; or `service.*`; or `service.<domain>.*`, where
  `domain` is the **first** dot-segment of `action`. A global `*` is never honoured.

## 4. Auto-approval rules

- Rule shape: `{ id, agentId, service, action, paramsPattern: [{ key, allowed: string[] }],
  enabled, expiresAt }`.
- Matching requires exact `agentId`, `service`, `action`; every params entry must exist
  on `request.params` (object values compared by `JSON.stringify`, others by `String`);
  `allowed` may contain literal values or the wildcard `'*'` as an element — never a regex.
- Expired or disabled rules never match.
- `ruleForbiddenReason(request)` returns a reason when the action is high risk
  (`rule.forbiddenHighRisk`), irreversible (`rule.forbiddenIrreversible`), egress or
  `type === 'send'` (`rule.forbiddenEgress`). Such rules are ignored by `authorize`.
- `validateApprovalRule(rule, now)` rejects: forbidden actions, expiry in the past,
  expiry more than 30 days ahead, `service` mismatch with the catalogue entry, param keys
  not matching `^[a-zA-Z][a-zA-Z0-9_.]{0,40}$`, empty allowlists, and regex-like allowed
  values (any of `\ ^ $ * + ? ( ) [ ] { } |` other than the exact wildcard `*`).

## 5. Red lines

No rule, permission, e-stop release or batch action can lift these. The first match wins,
in this order:

| id | Trigger |
| --- | --- |
| `redline.credential-egress` | action is `type: 'send'` or `egress` **and** params carry `credentialMaterial`, `attachCredential: true`, `containsSecret: true`, or any string value matches the token/private-key shape regex |
| `redline.audit-tamper` | action starts with `audit.` and is not a read |
| `redline.permission-escalation` | action matches `^permission\.(grant|escalate|bypass)` or equals `role.escalate` |
| `redline.estop-bypass` | action is `estop.bypass` or `params.bypassEstop === true` |
| `redline.outside-sandbox` | params contain a `path` that is not inside any `allowedRoots` entry (no roots → any path is outside) |
| `redline.mass-destruction` | action `file.delete` with numeric `count > 50` |
| `redline.dangerous-shell` | action `shell.exec` whose `command` matches destructive patterns (`rm -rf /`, `mkfs`, `dd if=`, `curl … | sh`, `chmod 777 /`, …) |
| `redline.payment` | action matches `(payment|transfer|wire|payout|refund)` case-insensitively |

## 6. Audit chain

`appendAuditEvent(chain, input)`:

- `seq` = last `seq` + 1 (starts at 1); `prevHash` = last `hash` (starts at 64 zeros).
- `paramsMasked` = `maskParams(input.params)`: keys matching
  `(token|secret|password|passwd|pwd|api[-_]?key|private[-_]?key|authorization|cookie|credential|bearer|session[-_]?id|refresh)`
  have non-string/non-number/non-boolean values replaced by `redacted:<first 8 hex of sha256(canonicalJson(value))>`;
  nested objects and arrays are traversed; strings longer than 220 chars are truncated
  with `…`. Numbers and booleans are never treated as secrets.
- `hash` = `sha256Hex(canonicalJson({seq, prevHash, actor, agent, action, resource,
  paramsMasked, result, ts, taskId: taskId ?? '', stepId: stepId ?? '', errorCode: errorCode ?? ''}))`.
- `verifyAuditChain(events)` walks in order; failures report
  `{ ok: false, checked, brokenAtSeq, reason }` with `sequence-gap` (unexpected `seq`),
  `prev-mismatch` (`prevHash` ≠ prior `hash`) or `hash-mismatch` (recomputed hash differs).
- `computeAnchor(events)` returns `{ root: last.hash | GENESIS, count, anchoredExternally: false }`.
  External anchoring is intentionally out of scope; the flag is always `false`.

## 7. URL policy — two classes

**Class 1 · configured base — `validateConfiguredBase(raw)`**

- Only `http:` / `https:`; no username/password; hostname required; a numeric port is fine.
- Cloud-metadata hosts (`metadata`, `metadata.google.internal`, `metadata.goog`,
  `instance-data`, `169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`) are always
  rejected, even as configured bases.
- Private/loopback/link-local hosts **are allowed** (self-hosted services on your network).

**Class 2 · dynamic URL — `validateDynamicUrl(raw, ctx)`**

- Protocol must be `http:`/`https:` unless `allowPlainHttpForConfigured` and the host
  matches a configured base; no credentials in URL; metadata hosts rejected.
- Configured-base exception: if hostname equals or is a subdomain of any
  `ctx.configuredBaseHosts` entry → `ok: true` with `viaConfiguredBase: <host>`.
- Otherwise private IPv4/IPv6/loopback/link-local/CGNAT/0.0.0.0 and hostnames resolving
  via `ctx.resolve(hostname)` to a private address are rejected (`SSRF_PRIVATE_ADDRESS`);
  metadata is `SSRF_METADATA_ENDPOINT`; protocol violations are `SSRF_PROTOCOL`;
  credentials in URL `SSRF_CREDENTIALS_IN_URL`; bad port `SSRF_BAD_PORT`.
- `configuredBaseHosts(bases)` maps a list of base URLs to validated hostnames.

## 8. Path guard

- `normalizePath(input)` rejects NUL bytes with `PATH_INVALID`, unifies separators,
  preserves drive letters and UNC prefixes, resolves `.` and `..` **without clamping**
  `..` at root (so escape remains visible).
- `isInside(child, parent)` requires lexical containment at a path boundary.
- `guardPath(requested, roots)`: `ok` only when the normalised path is inside at least one
  root; empty roots reject everything. This is a lexical check — callers are responsible
  for resolving symlinks (`realpath`) before using the path.

## 9. Vault

- `sealSecret(plaintext, { passphrase } | { deviceKey })` → `SealedSecret`
  `{ v: 1, alg: 'AES-GCM', kdf: 'PBKDF2-SHA256' | 'device', iterations, salt, iv, ciphertext, createdAt }`.
  Passphrase mode derives a 256-bit key with PBKDF2-SHA256 and 310,000 iterations and a
  random 16-byte salt; a random 12-byte IV; ciphertext is base64. Device mode generates an
  AES-256-GCM key if none is given and leaves it with the caller (e.g. OS keychain).
- `openSecret` decrypts; wrong passphrase/key or tampered ciphertext throws.
- `rotateSecret` opens and re-seals with a fresh salt/IV; `maskToken` returns only a
  masked display form (first 4 + bullets + last 4).

## 10. Hashing

- `sha256Bytes` / `sha256Hex` are synchronous, dependency-free SHA-256.
- `canonicalJson(value)` sorts object keys recursively; `fingerprint(value)` =
  `sha256Hex(canonicalJson(value))` — used for approval snapshots / TOCTOU comparison.
  (An approval must store the fingerprint, not the mutable payload, and re-check it
  before execution.)

## Out of scope (v0.1)

Persistence (audit storage, database, WORM anchoring), key storage/keychain access,
network transport, the connector protocol, UI wording/localisation, human-in-the-loop
workflow scheduling. Those live in Omni or in the integrating application.
