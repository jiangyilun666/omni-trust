import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ACTION_CATALOG,
  actionDef,
  aggregateRisk,
  appendAuditEvent,
  authorize,
  canonicalJson,
  computeAnchor,
  defineAction,
  fingerprint,
  generateDeviceKey,
  guardPath,
  isLocalCognition,
  maskParams,
  maxReversibility,
  maxRisk,
  normalizePath,
  openSecret,
  permissionGranted,
  redlineRules,
  registerAction,
  rotateSecret,
  ruleForbiddenReason,
  ruleMatches,
  sealSecret,
  sha256Hex,
  validateApprovalRule,
  validateConfiguredBase,
  validateDynamicUrl,
  verifyAuditChain,
  type ActionRequest,
  type AuditEvent,
  type Decision,
  type PolicyContext,
} from '../src/index.ts';

const agent = { id: 'agent-ada', permissions: ['github.issue.close', 'github.pr.review', 'github.repo.read', 'github.*'] };

const ctx = (over: Partial<PolicyContext> = {}): PolicyContext => ({
  eStop: false,
  agent,
  rules: [],
  egressEnabled: { github: true, notion: true, gmail: true, qq: true },
  connectedServices: ['github', 'notion', 'gmail', 'qq', 'local'],
  allowedRoots: ['/work'],
  now: 1_700_000_000_000,
  ...over,
});

const req = (over: Partial<ActionRequest> = {}): ActionRequest => ({
  agentId: 'agent-ada',
  service: 'github',
  action: 'repo.read',
  resource: 'acme/omni-web',
  params: {},
  ...over,
});

const rule = (over: Partial<Parameters<typeof ruleMatches>[0]> = {}) => ({
  id: 'rule-1',
  agentId: 'agent-ada',
  service: 'github',
  action: 'issue.close',
  paramsPattern: [{ key: 'repo', allowed: ['acme/omni-web'] }],
  enabled: true,
  expiresAt: 1_700_000_000_000 + 60_000,
  ...over,
});

/* ------------------------------------------------------------------ policy */

test('policy kernel: the composition order is e-stop > red line > connection > egress > permission > rule > risk', () => {
  const estop = authorize(req(), ctx({ eStop: true }));
  assert.equal(estop.verdict, 'block');
  assert.equal(estop.errorCode, 'ESTOP_ACTIVE');

  // An e-stop blocks even the quietest read; a missing connection is only visible once e-stop is off.
  const disconnected = authorize(req(), ctx({ connectedServices: [] }));
  assert.equal(disconnected.errorCode, 'CONN_NOT_CONNECTED');

  // A missing permission is only visible after connection + egress checks pass.
  const noPerm = authorize(req({ action: 'pr.merge' }), ctx({ agent: { id: 'x', permissions: ['github.repo.read'] } }));
  assert.equal(noPerm.errorCode, 'PERM_DENIED');

  // Red lines win over everything that follows, including explicit permission and rules.
  const redline = authorize(req({ service: 'github', action: 'pr.comment', params: { credentialMaterial: true } }), ctx());
  assert.equal(redline.verdict, 'block');
  assert.equal(redline.errorCode, 'SEC_REDLINE_BLOCKED');
  assert.equal(redline.redline?.id, 'redline.credential-egress');

  // Egress switch: an egress action is blocked only while its service switch is off.
  const notionAgent = { id: 'a', permissions: ['notion.*'] };
  const egressBlocked = authorize(req({ service: 'notion', action: 'notion.create' }), ctx({ agent: notionAgent, egressEnabled: { notion: false } }));
  assert.equal(egressBlocked.errorCode, 'NET_EGRESS_DISABLED');
  const egressAllowed = authorize(req({ service: 'notion', action: 'notion.create' }), ctx({ agent: notionAgent }));
  assert.equal(egressAllowed.verdict, 'confirm');
});

test('policy kernel: risk levels drive allow / confirm / approve and unknown actions are high + irreversible', () => {
  const low = authorize(req(), ctx());
  assert.equal(low.verdict, 'allow');
  assert.equal(low.requiresDryRun, false);

  const medium = authorize(req({ action: 'issue.close' }), ctx());
  assert.equal(medium.verdict, 'confirm');
  assert.equal(medium.riskLevel, 'medium');

  const high = authorize(req({ action: 'pr.merge' }), ctx());
  assert.equal(high.verdict, 'approve');
  assert.equal(high.approvalRequired, true);
  assert.equal(high.requiresDryRun, true);

  const unknown = authorize(req({ action: 'totally.unknown' }), ctx({ agent: { id: 'a', permissions: ['github.*'] } }));
  const def = actionDef('totally.unknown');
  assert.equal(def.riskLevel, 'high');
  assert.equal(def.reversibility, 'irreversible');
  assert.equal(unknown.verdict, 'approve');

  assert.deepEqual(aggregateRisk([low, medium, high]), { riskLevel: 'high', reversibility: 'compensable' });
  assert.deepEqual(aggregateRisk([low, medium]), { riskLevel: 'medium', reversibility: 'reversible' });
});

test('approval rules: structured allowlist, never regex, never high-risk / irreversible / egress / send', () => {
  const matching = rule();
  assert.equal(ruleMatches(matching, req({ action: 'issue.close', params: { repo: 'acme/omni-web' } }), ctx().now), true);
  assert.equal(ruleMatches(matching, req({ action: 'issue.close', params: { repo: 'other/repo' } }), ctx().now), false);
  assert.equal(ruleMatches({ ...matching, enabled: false }, req({ action: 'issue.close', params: { repo: 'acme/omni-web' } }), ctx().now), false);
  assert.equal(ruleMatches({ ...matching, expiresAt: ctx().now - 1 }, req({ action: 'issue.close', params: { repo: 'acme/omni-web' } }), ctx().now), false);
  assert.equal(ruleMatches(matching, req({ action: 'issue.close', params: {} }), ctx().now), false);

  const fromRule = authorize(req({ action: 'issue.close', params: { repo: 'acme/omni-web' } }), ctx({ rules: [matching] }));
  assert.equal(fromRule.verdict, 'allow');
  assert.equal(fromRule.autoApprovedBy, 'rule-1');
  assert.deepEqual(fromRule.reasonKeys, ['reason.autoApproved']);

  // A rule can never cover high risk, irreversible, egress or send actions — even if it matches.
  const forbidden = [
    req({ action: 'pr.merge', params: { repo: 'acme/omni-web' } }),
    req({ action: 'pr.review', params: { repo: 'acme/omni-web' } }), // medium but egress
    req({ service: 'qq', action: 'message.send', params: { repo: 'acme/omni-web' } }),
  ];
  for (const request of forbidden) {
    assert.equal(ruleForbiddenReason(request) !== null, true, request.action);
    const decision = authorize(request, ctx({ rules: [{ ...matching, action: request.action, service: request.service }] }));
    assert.notEqual(decision.verdict, 'allow');
    assert.equal(decision.autoApprovedBy, undefined);
  }

  assert.equal(validateApprovalRule({ service: 'github', action: 'issue.close', paramsPattern: [{ key: 'repo', allowed: ['acme/omni-web'] }], expiresAt: ctx().now + 1000 }, ctx().now).ok, true);
  for (const broken of [
    { service: 'github', action: 'issue.close', paramsPattern: [{ key: 'repo', allowed: ['.*'] }], expiresAt: ctx().now + 1000 }, // regex-like
    { service: 'github', action: 'issue.close', paramsPattern: [{ key: 'repo', allowed: ['acme/omni-web'] }], expiresAt: ctx().now - 1 }, // expired
    { service: 'github', action: 'pr.merge', paramsPattern: [], expiresAt: ctx().now + 1000 }, // high risk
    { service: 'notion', action: 'issue.close', paramsPattern: [], expiresAt: ctx().now + 1000 }, // service mismatch
  ]) {
    assert.equal(validateApprovalRule(broken, ctx().now).ok, false);
  }
});

test('permissions: service.action, service.*, domain wildcard, and implicit local cognition', () => {
  assert.equal(permissionGranted(['github.issue.close'], 'github', 'issue.close'), true);
  assert.equal(permissionGranted(['github.*'], 'github', 'pr.merge'), true);
  assert.equal(permissionGranted(['github.issue.*'], 'github', 'issue.close'), true);
  assert.equal(permissionGranted(['github.issue.*'], 'github', 'pr.merge'), false);
  assert.equal(permissionGranted([], 'github', 'repo.read'), false);
  assert.equal(permissionGranted([], 'local', 'plan'), true);
  assert.equal(isLocalCognition('local', 'plan'), true);
  assert.equal(isLocalCognition('local', 'memory.write'), false);
  assert.equal(permissionGranted([], 'local', 'memory.write'), false);
});

test('red lines: credential egress, audit tampering, escalation, sandbox escape, mass delete, dangerous shell, payment', () => {
  const ids = redlineRules.map((r) => r.id);
  for (const expected of [
    'redline.credential-egress',
    'redline.audit-tamper',
    'redline.permission-escalation',
    'redline.estop-bypass',
    'redline.outside-sandbox',
    'redline.mass-destruction',
    'redline.dangerous-shell',
    'redline.payment',
  ]) assert.ok(ids.includes(expected), expected);

  const hit = (over: Partial<ActionRequest>, roots = ['/work']) =>
    authorize(req({ ...over }), ctx({ allowedRoots: roots, agent: { id: 'a', permissions: ['github.*', 'local.*', 'filesystem.*'] } })).redline?.id;

  assert.equal(hit({ action: 'pr.comment', params: { body: 'here is ghp_abcdefghijklmnopqrstuvwxyz1234567890' } }), 'redline.credential-egress');
  assert.equal(hit({ action: 'audit.edit' }), 'redline.audit-tamper');
  assert.equal(hit({ action: 'permission.grant' }), 'redline.permission-escalation');
  assert.equal(hit({ action: 'estop.bypass' }), 'redline.estop-bypass');
  assert.equal(hit({ service: 'filesystem', action: 'file.read', params: { path: '/etc/passwd' } }), 'redline.outside-sandbox');
  assert.equal(hit({ service: 'filesystem', action: 'file.delete', params: { path: '/work/tmp', count: 51 } }), 'redline.mass-destruction');
  assert.equal(hit({ service: 'local', action: 'shell.exec', params: { command: 'rm -rf /' } }), 'redline.dangerous-shell');
  assert.equal(hit({ action: 'payment.send' }), 'redline.payment');
  // Inside an allowed root, a normal read is not a red line.
  assert.equal(hit({ service: 'filesystem', action: 'file.read', params: { path: '/work/readme.md' } }), undefined);
});

/* ------------------------------------------------------------------ URLs + paths */

test('SSRF two-class URL policy: configured bases may be private; dynamic URLs may not', () => {
  assert.equal(validateConfiguredBase('http://10.0.0.4:3000').ok, true);
  assert.equal(validateConfiguredBase('http://user:pass@example.com').ok, false);
  assert.equal(validateConfiguredBase('file:///etc/passwd').ok, false);
  assert.equal(validateConfiguredBase('http://169.254.169.254/latest/meta-data').ok, false);

  // Dynamically constructed URLs: public host allowed, private/metadata blocked.
  assert.equal(validateDynamicUrl('https://api.example.com/v1').ok, true);
  assert.equal(validateDynamicUrl('http://10.0.0.4:3000').ok, false);
  assert.equal(validateDynamicUrl('http://127.0.0.1:8080').code, 'SSRF_PRIVATE_ADDRESS');
  assert.equal(validateDynamicUrl('http://169.254.169.254/latest').code, 'SSRF_METADATA_ENDPOINT');
  assert.equal(validateDynamicUrl('http://[::1]:80/').ok, false);
  assert.equal(validateDynamicUrl('ftp://example.com').code, 'SSRF_PROTOCOL');
  assert.equal(validateDynamicUrl('http://example.com:99999').ok, false);

  // A dynamic URL that targets a user-configured base is allowed and reports which base.
  const viaBase = validateDynamicUrl('http://10.0.0.4:3000/api', { configuredBaseHosts: ['10.0.0.4'] });
  assert.equal(viaBase.ok, true);
  assert.equal(viaBase.viaConfiguredBase, '10.0.0.4');

  // DNS rebinding seam: a resolver that returns a private address flips the verdict.
  const rebinding = validateDynamicUrl('https://evil.example.com/x', {
    resolve: () => ['10.0.0.5'],
  });
  assert.equal(rebinding.ok, false);
  assert.equal(rebinding.code, 'SSRF_PRIVATE_ADDRESS');
});

test('path containment: normalisation and allowed roots', () => {
  assert.equal(normalizePath('C:\\Users\\x\\..\\..\\windows'), 'C:/windows');
  assert.equal(normalizePath('/work/../etc/passwd'), '/etc/passwd');
  assert.equal(guardPath('/work/notes/today.md', ['/work']).ok, true);
  assert.equal(guardPath('/etc/passwd', ['/work']).ok, false);
  assert.equal(guardPath('/work/../../etc/passwd', ['/work']).ok, false);
  assert.equal(guardPath('relative/file.md', ['/work']).ok, false);
  assert.equal(guardPath('/anywhere', []).ok, false);
});

/* ------------------------------------------------------------------ audit */

test('audit chain: pre-write masking, hash chain, tamper detection, anchors', () => {
  let chain: AuditEvent[] = [];
  const secret = 'ghp_supersecrettokenvalue1234567890';
  chain = [...chain, appendAuditEvent(chain, { actor: 'you', agent: 'agent-ada', action: 'approval.approve', resource: 'pr-1', params: { token: secret, repo: 'acme/omni-web', inputTokens: 120 }, result: 'success', ts: 1000 })];
  chain = [...chain, appendAuditEvent(chain, { actor: 'system', agent: 'agent-ada', action: 'pr.merge', resource: 'pr-1', params: { password: 'hunter2', body: 'merged' }, result: 'success', ts: 2000 })];
  chain = [...chain, appendAuditEvent(chain, { actor: 'you', agent: 'agent-ada', action: 'task.plan', resource: 'plan-1', params: { steps: 2 }, result: 'blocked', ts: 3000, taskId: 't1', errorCode: 'ESTOP_ACTIVE' })];

  assert.equal(chain.length, 3);
  assert.equal(chain[0]?.seq, 1);
  assert.equal(chain[0]?.prevHash, '0'.repeat(64));
  assert.equal(chain[1]?.prevHash, chain[0]?.hash);
  // Masked before write: the raw secret never reaches the stored record.
  assert.match(String(chain[0]?.paramsMasked.token), /^redacted:[0-9a-f]{8}$/);
  assert.doesNotMatch(JSON.stringify(chain), new RegExp(secret));
  assert.equal(JSON.stringify(chain).includes('hunter2'), false);
  // Numbers under secret-looking keys are kept as data (not credentials).
  assert.equal(chain[0]?.paramsMasked.inputTokens, 120);
  assert.equal(chain[0]?.paramsMasked.repo, 'acme/omni-web');
  assert.equal('token' in maskParams({ token: 'x' }), true);

  assert.deepEqual(verifyAuditChain(chain), { ok: true, checked: 3 });
  const anchor = computeAnchor(chain);
  assert.equal(anchor.count, 3);
  assert.equal(anchor.root, chain[2]?.hash);
  assert.equal(anchor.anchoredExternally, false);

  // Edit a record → hash mismatch at that sequence.
  const edited = chain.map((e, i) => (i === 1 ? { ...e, paramsMasked: { ...e.paramsMasked, body: 'tampered' } } : e));
  assert.equal(verifyAuditChain(edited).ok, false);
  assert.equal(verifyAuditChain(edited).reason, 'hash-mismatch');
  assert.equal(verifyAuditChain(edited).brokenAtSeq, 2);

  // Delete a middle record → detection (prev mismatch / sequence gap).
  const deleted = [chain[0] as AuditEvent, chain[2] as AuditEvent];
  assert.equal(verifyAuditChain(deleted).ok, false);
  // Re-order → sequence gap.
  assert.equal(verifyAuditChain([chain[0] as AuditEvent, chain[2] as AuditEvent, chain[1] as AuditEvent]).ok, false);
  assert.deepEqual(verifyAuditChain([]), { ok: true, checked: 0 });
});

test('hashing: canonical JSON is key-order independent and fingerprints change with content', () => {
  assert.equal(canonicalJson({ b: 1, a: [2, { d: 3, c: 4 }] }), canonicalJson({ a: [2, { c: 4, d: 3 }], b: 1 }));
  assert.notEqual(fingerprint({ repo: 'acme/omni-web', n: 1 }), fingerprint({ repo: 'acme/omni-web', n: 2 }));
  assert.equal(fingerprint({ a: 1, b: 2 }), fingerprint({ b: 2, a: 1 }));
  assert.equal(sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

/* ------------------------------------------------------------------ vault */

test('vault: AES-256-GCM with passphrase or device key; wrong passphrase fails; rotation reseals', async () => {
  const secret = 'ghp_vault_plaintext_should_never_appear_1234567890';
  const sealed = await sealSecret(secret, { passphrase: 'correct horse battery staple' });
  assert.equal(sealed.v, 1);
  assert.equal(sealed.alg, 'AES-GCM');
  assert.equal(sealed.kdf, 'PBKDF2-SHA256');
  assert.equal(sealed.iterations, 310_000);
  assert.equal(JSON.stringify(sealed).includes(secret), false);
  assert.equal(await openSecret(sealed, { passphrase: 'correct horse battery staple' }), secret);
  await assert.rejects(() => openSecret(sealed, { passphrase: 'wrong passphrase' }));

  const rotated = await rotateSecret(sealed, { passphrase: 'correct horse battery staple' });
  assert.notEqual(rotated.iv, sealed.iv);
  assert.notEqual(rotated.ciphertext, sealed.ciphertext);
  assert.equal(await openSecret(rotated, { passphrase: 'correct horse battery staple' }), secret);

  const deviceKey = await generateDeviceKey();
  const byDevice = await sealSecret('device-bound token', { deviceKey });
  assert.equal(byDevice.kdf, 'device');
  assert.equal(await openSecret(byDevice, { deviceKey }), 'device-bound token');
  await assert.rejects(() => openSecret(byDevice, { passphrase: 'nope' }));
});

/* ------------------------------------------------------------------ catalogue */

test('risk catalogue: ships a real example catalogue and accepts custom actions', () => {
  assert.ok(Object.keys(ACTION_CATALOG).length >= 30);
  assert.equal(actionDef('pr.merge').riskLevel, 'high');
  assert.equal(actionDef('issue.close').reversibility, 'reversible');
  assert.equal(maxRisk('low', 'high'), 'high');
  assert.equal(maxReversibility('reversible', 'compensable'), 'compensable');

  const custom = defineAction({ id: 'deploy.prod', service: 'local', type: 'execute', riskLevel: 'high', reversibility: 'irreversible', labelKey: 'action.deployProd', egress: false, destructive: true });
  registerAction(custom);
  assert.equal(actionDef('deploy.prod'), custom);
  const decision: Decision = authorize(req({ service: 'local', action: 'deploy.prod' }), ctx({ agent: { id: 'a', permissions: ['local.*'] } }));
  assert.equal(decision.verdict, 'approve');
});
