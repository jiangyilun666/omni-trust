# omni-trust

[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/jiangyilun666/omni-trust/badge)](https://scorecard.dev/viewer/?uri=github.com/jiangyilun666/omni-trust)


**中文说明：[README.zh-CN.md](README.zh-CN.md)**

**A small, embeddable Trust OS for AI agents.** One gate every agent action passes through, before anything touches the outside world:

> **e-stop → red lines → connection → network egress → permission → auto-approval rule → risk**

`omni-trust` is the safety kernel extracted from **[Omni](https://github.com/jiangyilun666/omni)** — a self-hosted desktop fleet of digital employees. It is published separately so other agent runtimes can reuse the same policy, approval, audit, URL-safety and secret-sealing primitives.

- **Zero runtime dependencies** · TypeScript source · Apache-2.0
- **Runs natively on Node ≥ 22.18 / 24** (Node's built-in TypeScript type stripping) — no build step, no bundler, no `node_modules`
- **11 test cases (119 assertion calls)** via `node --test`
- **Preview (`0.1.x`)**: extracted from a working product, still an early API; your review and issues are welcome.

---

## Why this exists

Agent demos stop at "the model called a tool". Real delegation needs answers to harder questions:

- Which actions are even allowed to touch external services, and how risky is each one?
- What may run without asking, what needs a dry-run confirmation, and what needs explicit approval?
- Can an auto-approval rule silently cover something irreversible, external or forbidden?
- If a parameter changes after approval, can the old approval be replayed? (TOCTOU)
- After the fact, is there tamper-evident evidence of what happened — without leaking secrets into it?
- Can a self-hosted service on a private network be reached while a URL constructed from untrusted content cannot?
- How are credentials sealed so callers only ever hold a reference?

`omni-trust` gives each of those a small, tested, framework-free implementation.

## What is inside

| Module | What it does |
| --- | --- |
| `src/risk.ts` | Closed action catalogue (34 example actions + unknown-action fallback: **high risk, irreversible, external, destructive**), `registerAction` / `defineAction`, `permissionGranted` (`service.action`, `service.*`, `service.domain.*`; implicit local cognition), `maxRisk` / `maxReversibility` |
| `src/kernel.ts` | `authorize(request, context)` in the fixed order above; `ruleMatches` / `ruleForbiddenReason` / `validateApprovalRule`; `aggregateRisk`; every decision carries risk, reversibility, action type, dry-run requirement, reason keys and an error code |
| `src/redline.ts` | Eight hard-coded prohibitions that no rule, batch or e-stop recovery can lift: credential egress, audit tampering, permission escalation, e-stop bypass, outside-sandbox paths, mass deletion (>50), dangerous shell commands, payment/transfer actions |
| `src/paths.ts` | Lexical path normalisation and containment inside allowed roots (refuses to guess, refuses to clamp `..` to root) |
| `src/ssrf.ts` | **Two URL classes**: user-configured bases (private/intranet allowed, metadata endpoints still forbidden) vs dynamic URLs (private, loopback, link-local, metadata blocked; DNS-rebinding resolver seam; configured-base exception) |
| `src/audit.ts` | Append-only hash-chained audit: masking **before** the write, `seq`/`prevHash` chaining, SHA-256 over canonical JSON, `verifyAuditChain` (edit / delete / reorder detection), `computeAnchor` |
| `src/vault.ts` | AES-256-GCM secret sealing with PBKDF2-SHA256 (310k iterations, passphrase) or a device key; rotate; token masking |
| `src/hash.ts` | Dependency-free synchronous SHA-256, canonical JSON, `fingerprint` (for approval snapshots / TOCTOU checks) |

## Quick start

```ts
import {
  authorize,
  aggregateRisk,
  appendAuditEvent,
  verifyAuditChain,
  sealSecret,
  openSecret,
} from 'omni-trust'; // or a relative import of src/index.ts in this repo

const decision = authorize(
  {
    agentId: 'agent-ada',
    service: 'github',
    action: 'pr.merge',            // high risk, compensable → needs approval
    resource: 'acme/omni-web',
    params: { repo: 'acme/omni-web', number: 73 },
  },
  {
    eStop: false,
    agent: { id: 'agent-ada', permissions: ['github.*'] },
    rules: [],                     // auto-approval rules can never cover high risk / irreversible / egress / send
    egressEnabled: { github: true },
    connectedServices: ['github'],
    allowedRoots: ['/work'],
    now: Date.now(),
  },
);
// decision.verdict === 'approve', decision.approvalRequired === true, decision.requiresDryRun === true

let chain = [];
chain = [...chain, appendAuditEvent(chain, {
  actor: 'you', agent: 'agent-ada', action: 'pr.merge', resource: 'acme/omni-web#73',
  params: { token: 'ghp_this_will_be_masked', number: 73 }, result: 'success',
})];
verifyAuditChain(chain); // { ok: true, checked: 1 }
// chain[0].paramsMasked.token === 'redacted:<8 hex>' — the plaintext never reaches the record

const sealed = await sealSecret('my-service-token', { passphrase: 'correct horse battery staple' });
await openSecret(sealed, { passphrase: 'correct horse battery staple' }); // 'my-service-token'
```

Define your own catalogue instead of the built-in example:

```ts
import { registerAction } from 'omni-trust';

registerAction({
  id: 'deploy.prod', service: 'local', type: 'execute',
  riskLevel: 'high', reversibility: 'irreversible',
  labelKey: 'action.deployProd', egress: false, destructive: true,
});
```

The full behavioural contract and test map is in [`SPEC.md`](SPEC.md).

## Design rules (the short version)

1. **Deny by default.** Unknown actions are high-risk, irreversible, external and destructive.
2. **Order is the spec.** `e-stop → red line → connection → egress → permission → auto-approval rule → risk`; each layer's tests sit in `test/trust.test.ts`.
3. **Auto-approval is a structured allowlist.** `service × action × agent × key/value params` with expiry, max 30 days; never regex; never high-risk, irreversible, egress or send actions.
4. **The decision carries its reason.** Every allow/confirm/approve/block includes risk, reversibility, action type, dry-run requirement, reason keys and error codes — the UI/audit never has to re-derive them.
5. **Secrets are masked before storage.** `maskParams` runs inside `appendAuditEvent`; numbers under secret-looking keys are kept as data.
6. **Two URL classes, not one check.** A self-hosted intranet base may be reachable; a URL built from untrusted content may not reach that same host unless it is a configured base.
7. **The chain proves edits.** Editing, deleting or reordering events breaks verification at a known `seq` with a reason (`hash-mismatch` / `prev-mismatch` / `sequence-gap`).

## Honest scope & limits

- **In-process guard, not an OS sandbox.** It cannot contain a hostile process running as the same user; pair it with OS-level isolation for untrusted code.
- **The audit chain is tamper-evident, not tamper-proof.** `computeAnchor` returns a local root; external anchoring (SIEM/WORM) is left to the integrator — the API says `anchoredExternally: false` instead of pretending.
- **No storage layer.** You decide how to persist events; `appendAuditEvent` is pure and returns the new record.
- **Example catalogue is Omni's catalogue** (GitHub/Notion/Gitea/QQ/WeChat/Gmail/filesystem/local plus local actions). Replace or extend it for your product.
- **Crypto:** vault and hashing use platform WebCrypto and a dependency-free SHA-256 so the library runs in browsers and Node. PBKDF2 at 310k iterations is deliberate; tests take under a second.
- **Not audited.** No third-party security audit has been performed. Treat `0.1.x` as early and review it for your threat model. Security reports: see [`SECURITY.md`](SECURITY.md).
- **Not affiliated with The Omni Group.** "Omni" is used independently; no trademark claim is made.

## Tests

```bash
node --test test/*.test.ts
```

11 test cases covering: policy order and permissions, risk levels and unknown-action fallback, approval-rule matching and validation, all eight red lines, two-class SSRF (private/metadata/rebinding/configured-base exception), path containment, audit masking + hash chain + tamper/reorder detection + anchoring, canonical hashing/fingerprints, vault seal/open/wrong-passphrase/rotation/device-key, and catalogue extension.

## Origin & license

Extracted from **[Omni](https://github.com/jiangyilun666/omni)** (self-hosted digital employees on your machine; Apache-2.0), where this kernel guards every real action across GitHub, Gitea, Notion, QQ and local tools. In Omni the same rules drive dry-runs, approval snapshots bound to parameter fingerprints, e-stop, audit and the two-class URL policy — see that repository's `docs/ARCHITECTURE.md` and `docs/CONTRACTS.md`.

Related demo: **[omni-evidence-demo](https://github.com/jiangyilun666/omni-evidence-demo)** — an end-to-end evidence-chain demo of the sibling projects (omni-guard, omni-receipt, agent-supply); it does not depend on this package.

Apache-2.0. Copyright 2026 Omni contributors.