# omni-trust

[English README](README.md) · **中文说明**

**一句话定位：** 一个可嵌入、零依赖的 AI Agent「信任内核」（Trust OS）——让每一个 Agent 动作在真正触碰外部世界之前，都先经过同一道固定顺序的闸门：

> **急停 → 红线 → 连接 → 网络出口（egress）→ 权限 → 自动批准规则 → 风险**

本包从 [Omni](https://github.com/jiangyilun666/omni) 中提取，目的是让其他 Agent 运行时也能复用同一套策略、审批、审计、URL 安全与密钥密封原语。

## 当前状态（请先读）

- **Preview `0.1.x`**（本包版本 `0.1.0`）：从可工作的产品中提取，API 仍处早期；欢迎审查和提 issue。
- **不是正式版，不是标准，也没有做过第三方安全审计。** 请按你自己的威胁模型审查。
- 零运行时依赖，TypeScript 源码，Apache-2.0；在 Node ≥ 22.18 / 24 上利用内置 TypeScript 类型剥离直接运行——无需构建、打包器或 `node_modules`。
- 实际运行 `node --test`：**11 个测试用例全部通过（0 失败）**；英文 README 记录的断言调用数为 119（本次以 `test/trust.test.ts` 中 `assert.*` 调用计数核对为 119）。
- 只提供库：**没有命令行工具，也没有存储层**；事件如何持久化由你决定。

## 它解决什么问题

Agent 演示常常停在“模型调用了工具”。真正把事委派出去，还需要回答更难的问题：

- 哪些动作可以碰外部服务？每个动作有多危险？
- 什么可以静默执行、什么必须先预演确认、什么必须人工批准？
- 自动批准规则会不会悄悄覆盖不可逆、外发或禁止的动作？
- 批准之后参数被改了，旧批准还能不能重放？（TOCTOU）
- 事后有没有防篡改的证据，同时不把密钥/令牌写进日志？
- 自建的私有网络服务可以访问，而由不可信内容拼出来的 URL 访问不到？
- 凭据如何密封，让调用方只拿得到引用？

`omni-trust` 为每个问题提供一个小的、有测试的、不绑定框架的实现。

## 术语表（专业词汇注释）

| 术语 | 白话解释 | 在本项目里的精确含义 |
| --- | --- | --- |
| 策略内核（policy kernel） | 所有动作都要过的“总闸门” | `authorize(request, ctx)`：按固定顺序逐层判定，返回 `allow` / `confirm` / `approve` / `block`，并附带风险、可逆性、动作类型、是否需要预演、原因键与错误码。 |
| 红线（red line） | 无论如何都不许做的硬禁区 | 8 条硬编码禁止项：凭据外发、篡改审计、权限提升、绕过急停、越出沙箱路径、批量删除（>50）、危险 shell 命令、支付/转账。任何规则、批量操作或急停恢复都不能解除。 |
| 审批指纹（approval fingerprint） | 给“人看到的那份参数”拍的 SHA-256 指纹 | `fingerprint()` = `sha256Hex(canonicalJson(value))`。用于把审批快照绑定到精确参数；任何人可重算，因此**不是签名/MAC**，只证明参数未变，不证明谁批准。 |
| TOCTOU | “检查时”和“使用时”不是同一份东西 | Time-Of-Check to Time-Of-Use。展示参数时记录指纹，执行前复核；指纹不一致就必须重新审批。 |
| SSRF | 让服务端替攻击者去访问内网/元数据地址 | Server-Side Request Forgery。本包把 URL 分两类：**用户配置的 base**（允许私有/内网地址，但 metadata 端点始终禁止）与**动态 URL**（私有、回环、链路本地、metadata 一律拒绝，并留出 DNS 重绑定 `resolve` 接缝）。 |
| 哈希链审计（hash-chained audit） | 每条日志都“串住”上一条，改一条就露馅 | 仅追加事件，带 `seq` / `prevHash` / `hash`；`paramsMasked` 在**写入前**脱敏；`verifyAuditChain` 能定位编辑、删除、重排（`hash-mismatch` / `prev-mismatch` / `sequence-gap`）。 |
| AES-256-GCM 保险库（vault） | 用口令或设备密钥把 secret 锁起来 | `sealSecret` / `openSecret`：AES-256-GCM，密钥由 PBKDF2-SHA256（310,000 次迭代，口令模式）或设备密钥派生；可 `rotateSecret` 重封装。它**不是 KMS/HSM**。 |
| 急停（e-stop） | 一键让所有动作失效的总开关 | `ctx.eStop === true` 时内核第一步就返回 `deny`，错误码 `ESTOP_ACTIVE`，优先于其余所有规则。 |

## 示例说明

以下片段对应本仓库 `src/index.ts` 的真实导出，调用方式与英文 README 一致。

### 1. 判定一个动作

```ts
import { authorize } from 'omni-trust'; // 在本仓库内可用相对路径导入 src/index.ts

const decision = authorize(
  {
    agentId: 'agent-ada',
    service: 'github',
    action: 'pr.merge', // 高风险、可补偿（compensable）→ 需要审批
    resource: 'acme/omni-web',
    params: { repo: 'acme/omni-web', number: 73 },
  },
  {
    eStop: false,
    agent: { id: 'agent-ada', permissions: ['github.*'] },
    rules: [], // 自动批准规则永远覆盖不了高风险 / 不可逆 / 外发 / 发送动作
    egressEnabled: { github: true },
    connectedServices: ['github'],
    allowedRoots: ['/work'],
    now: Date.now(),
  },
);
// decision.verdict === 'approve'，approvalRequired === true，requiresDryRun === true
```

### 2. 写入审计链并校验，再密封一个 secret

```ts
import { appendAuditEvent, verifyAuditChain, sealSecret, openSecret } from 'omni-trust';

let chain = [];
chain = [
  ...chain,
  appendAuditEvent(chain, {
    actor: 'you',
    agent: 'agent-ada',
    action: 'pr.merge',
    resource: 'acme/omni-web#73',
    params: { token: 'ghp_this_will_be_masked', number: 73 },
    result: 'success',
  }),
];
verifyAuditChain(chain); // { ok: true, checked: 1 }
// chain[0].paramsMasked.token === 'redacted:<8 hex>'，明文不会进入记录

const sealed = await sealSecret('my-service-token', {
  passphrase: 'correct horse battery staple',
});
await openSecret(sealed, { passphrase: 'correct horse battery staple' }); // 'my-service-token'
```

### 3. 两类 URL 策略

```ts
import { validateConfiguredBase, validateDynamicUrl, configuredBaseHosts } from 'omni-trust';

validateConfiguredBase('http://10.0.0.4:3000').ok; // true：用户自己配置的内网 base
validateConfiguredBase('http://169.254.169.254/latest/meta-data').ok; // false（metadata 端点）

const bases = configuredBaseHosts(['http://10.0.0.4:3000']); // ['10.0.0.4']
validateDynamicUrl('http://10.0.0.4:3000/api', { configuredBaseHosts: bases });
// { ok: true, viaConfiguredBase: '10.0.0.4', ... }：命中用户配置的 base 才放行

validateDynamicUrl('http://10.0.0.5/admin', { configuredBaseHosts: bases });
// { ok: false, code: 'SSRF_PRIVATE_ADDRESS' }

validateDynamicUrl('https://evil.example.com/x', { resolve: () => ['10.0.0.5'] });
// { ok: false, code: 'SSRF_PRIVATE_ADDRESS' }：模拟 DNS 重绑定
```

### 典型场景（白话）

你让 Agent 去合并一个 PR。内核认出 `pr.merge` 是高风险、可补偿动作：即使 Agent 有 `github.*` 权限、GitHub 也已连接并开启出口，它仍然返回“需要审批”，并要求先预演。你看到预演里的参数（仓库、PR 号）并批准；执行前若参数被换成另一个 PR 号，审批指纹对不上，审批即作废，必须重新确认。

## 诚实边界

- **这是进程内守卫，不是操作系统沙箱。** 它拦不住以同一用户身份运行的恶意进程；不可信代码请配合 OS 级隔离。
- **审计链是“可发现篡改”，不是“不可篡改”。** 编辑/删除/重排会被 `verifyAuditChain` 发现，但能改写整个日志和锚点的人仍可伪造另一条自洽的链。`computeAnchor` 只给本地根，并明确返回 `anchoredExternally: false`；外部锚定（SIEM/WORM）留给集成方。
- **没有存储层。** `appendAuditEvent` 是纯函数，只返回新事件；持久化、并发、备份由你负责。
- **示例动作目录是 Omni 的目录**（GitHub/Notion/Gitea/QQ/微信/Gmail/文件系统/本地等）。请替换或扩展成你自己产品的目录；未知动作默认按**高风险、不可逆、外发、破坏性**处理。
- **密码学边界：** 保险库和哈希使用平台 WebCrypto 与零依赖 SHA-256。PBKDF2 310k 次迭代是有意为之，但不构成对弱口令的完整防护；`sha256Hex` 等同步哈希用于指纹与审计链，不用于加密。
- **无 CLI、无网络代码、无策略 UI。** 本包不替你联网、不存密钥、不做审批界面。
- **未经第三方审计**，不是正式版、不是标准，也没有生产部署声明。
- 安全报告请按 [`SECURITY.md`](SECURITY.md) 私下提交；名称“Omni”独立使用，与 The Omni Group 无关联。

## 与兄弟项目的关系

以下仓库真实存在，均在 `github.com/jiangyilun666/` 下：

- **[Omni](https://github.com/jiangyilun666/omni)** —— 自托管的桌面“数字员工”产品，本内核的来源；其中同一套规则驱动预演、绑定参数指纹的审批快照、急停、审计与两类 URL 策略。
- **[omni-guard](https://github.com/jiangyilun666/omni-guard)** —— 面向已有 AI 工具调用栈的“信任守卫”封装/补丁（预览 `0.3.x`）；文档说明其由 Omni 与 omni-trust 内核改编而来，适合“不想换运行时、只想包一层”的场景。
- **[omni-connector-contract](https://github.com/jiangyilun666/omni-connector-contract)** —— 连接器协议、动作清单（manifest）与审批指纹原语；不含策略引擎，与策略类能力互补。
- **[omni-model-sign](https://github.com/jiangyilun666/omni-model-sign)** —— 本地 AI 模型文件的来源签名（ECDSA P-256/SHA-256）。
- **[omni-receipt](https://github.com/jiangyilun666/omni-receipt)** —— 行动回执（Agent Action Receipts，format v1，预览）：把授权与执行证明做成可离线验证的双签产物；它是独立的提议性原语，不是被采用的标准。
- **[omni-evidence-demo](https://github.com/jiangyilun666/omni-evidence-demo)** —— 端到端证据链演示，使用 `omni-guard`、`omni-receipt` 与 `agent-supply` 协同跑通“技能审计 → 审批 → 回执 → 见证 → 独立复验”。**它不直接依赖本包**；用于理解同族项目的整体关系。

## 测试

```bash
node --test
```

本次实测（Node 24）：**11 个测试用例，11 通过 / 0 失败**（约 1.6 秒）。覆盖：策略顺序与权限、风险分级与未知动作回退、审批规则匹配与校验、八条红线、两类 SSRF（私有/元数据/重绑定/配置 base 例外）、路径约束、审计脱敏 + 哈希链 + 篡改/重排检测 + 锚点、规范化哈希与指纹、保险库密封/打开/错误口令/轮换/设备密钥、目录扩展。完整行为契约见 [`SPEC.md`](SPEC.md)。

## 来源与许可

从 [Omni](https://github.com/jiangyilun666/omni) 提取（Apache-2.0）。在 Omni 中，同一套规则守护 GitHub、Gitea、Notion、QQ 与本地工具上的真实动作；相关设计见 Omni 仓库的 `docs/ARCHITECTURE.md` 与 `docs/CONTRACTS.md`。

Apache-2.0. Copyright 2026 Omni contributors.
