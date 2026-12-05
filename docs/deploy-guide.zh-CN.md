# Clavis 从零部署与使用完全指南（零基础手把手版）

> **零密钥、零 R2 门槛、Cloudflare 免费套餐即可运行。**
> 只要你有一个免费的 Cloudflare 账号和一个 GitHub 账号，跟着本文一步步点击，**5 分钟内**就能拥有完全运行在自己账号里的私人邮箱别名系统、零知识密码库、原生 OIDC 身份提供商与 AI 密钥托管网关。

---

## 目录

- [0. 部署前准备（只需要什么？）](#0-部署前准备只需要什么)
- [1. 方式一（最推荐）：一键按钮 Deploy to Cloudflare](#1-方式一最推荐一键按钮-deploy-to-cloudflare)
- [2. 方式二：本地 CLI 一键引导部署](#2-方式二本地-cli-一键引导部署)
- [3. 方式三：GitHub Actions 自动化部署（支持私有仓库）](#3-方式三github-actions-自动化部署支持私有仓库)
- [4. 首次打开 `/setup` 初始化（图文对照）](#4-首次打开-setup-初始化图文对照)
- [5. 日常使用与进阶安全（密码库、Gemini Neon 主题、CNSA 2.0 审计）](#5-日常使用与进阶安全密码库gemini-neon-主题cnsa-20-审计)
- [6. 可选：手动绑定自定义域名与开启邮箱 / R2](#6-可选手动绑定自定义域名与开启邮箱--r2)
- [7. 常见报错排查 FAQ](#7-常见报错排查-faq)

---

## 0. 部署前准备（只需要什么？）

| 项目 | 是否必需 | 说明 |
| --- | --- | --- |
| **Cloudflare 免费账号** | 必需 | 前往 [dash.cloudflare.com](https://dash.cloudflare.com) 注册并完成邮箱验证。Cloudflare Workers 免费套餐（Free Plan）即可完整运行 Clavis。 |
| **GitHub 账号** | 推荐 | 使用一键部署按钮或 GitHub Actions 时需要，用于保存你自己的代码副本并自动构建更新。 |
| **Cloudflare R2 对象存储** | **不需要** | Clavis 默认 **0 R2 依赖**，完全不会触发新手最容易遇到的 `Error 10042` 报错，也无需提前绑定信用卡。需要大体积原始 `.eml` 归档时可随时按需开启。 |
| **手动配置 API Token / 密钥** | **不需要** | 无需手动生成 `GATEWAY_KEK`、`VAPID` 等系统密钥；Clavis 首次启动时会在你专属的 SQLite Durable Object 中自动生成并妥善托管。 |
| **自己的域名（如 `example.com`）** | 可选 | 首次部署会自动分配 `https://clavis.example.workers.dev` 免费网址，可立即体验全部控制台与密码库功能。当你准备正式接收自定义域名邮箱别名时，再按第 6 节手动绑定即可。 |

---

## 1. 方式一（最推荐）：一键按钮 Deploy to Cloudflare

如果你希望**不装任何本地工具、不敲一行命令、不填任何密钥**，直接点击下方按钮：

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/veritaswiki/clavis)

### 每一步你会看到什么、点哪里

1. **点击上方 `Deploy to Cloudflare` 按钮**
   浏览器会跳转到 Cloudflare 官方部署向导页面。如果尚未登录 Cloudflare，按提示登录即可。
2. **连接 GitHub 账号**
   Cloudflare 会请求将 `veritaswiki/clavis` 复制（Clone）到你自己的 GitHub 账号下，方便后续自动构建与升级。点击授权并确认仓库名称（默认 `clavis` 即可）。
3. **检查资源配置（无需填任何密钥！）**
   Cloudflare 会自动读取仓库根目录的 `wrangler.jsonc`，自动创建 5 个 SQLite Durable Objects（`AccountDO`、`IdentityDO`、`RealtimeDO`、`VaultDO`、`GatewayDO`）。
   - **不要手动添加环境变量或 Secret**，全部保持默认直接点 **Deploy / 部署**。
   - **不需要预先开启 R2**，也不会再弹出 R2 `10042` 报错。
4. **等待构建完成（约 1–2 分钟）**
   Cloudflare Workers Builds 会自动编译前端控制台并部署 Worker。完成后页面会显示你的专属 HTTPS 访问地址，形如：
   ```text
   https://clavis.example.workers.dev
   ```
5. **立即前往初始化**
   点击该地址打开控制台（会自动跳转到 `/setup`），继续阅读 **[第 4 节：首次打开 `/setup` 初始化](#4-首次打开-setup-初始化图文对照)**。

> **提示**：Cloudflare 官方的一键按钮仅支持公开（Public）仓库。如果你打算在私有（Private）仓库中维护自己的 Fork，请使用下方的 **方式二** 或 **方式三**。

---

## 2. 方式二：本地 CLI 一键引导部署

如果你习惯在自己电脑的终端里操作，或者希望在部署的同时一步完成自定义域名配置，可以使用 Clavis 内置的交互式部署脚本。

### 环境要求

- **Node.js ≥ 22**
- **pnpm 12**（如未安装，运行 `corepack enable` 即可）

### 操作步骤

```bash
# 1. 克隆仓库并安装依赖
git clone https://github.com/veritaswiki/clavis.git
cd clavis
pnpm install

# 2. 启动交互式引导部署
pnpm run deploy
```

### 运行过程中会自动完成什么？

1. **自动浏览器授权登录**：如果本机还没登录 Wrangler，脚本会自动触发 `wrangler login`，在浏览器中点击 **Allow** 授权即可，无需手工复制 API Token。
2. **自动探测 Cloudflare Account ID**：无需手填账号 ID。
3. **默认跳过 R2 创建**：不触发 R2 权限或 `Error 10042` 报错。
4. **安全生成缺失密钥与自动自检**：不会覆盖已有密钥，部署完成后自动校验 `/healthz` 与 `/api/v1/setup/status`。

### 常用可选参数

```bash
# 部署并直接绑定自定义域名（需域名已托管在 Cloudflare DNS）
pnpm run deploy -- --domain clavis.example.com

# 先演练预览，不修改线上 Cloudflare 资源
pnpm run deploy -- --domain clavis.example.com --dry-run --yes

# 如已开通 R2 且希望归档原始 .eml 邮件，可显式指定 R2 桶名
pnpm run deploy -- --r2-bucket clavis-mail
```

---

## 3. 方式三：GitHub Actions 自动化部署（支持私有仓库）

如果你想把 Clavis Fork 成**私有仓库**并在 GitHub 网页上随时一键发布，可以配置最小权限的 `CLOUDFLARE_API_TOKEN`。

### 第 1 步：创建最小权限 Cloudflare API Token

1. 打开 **[Cloudflare Dashboard → My Profile → API Tokens](https://dash.cloudflare.com/profile/api-tokens)**，点击 **Create Token** → **Create Custom Token**。
2. 按下表勾选权限（遵循最小权限原则）：

| 作用域 | 权限项 | 级别 | 是否必需 |
| --- | --- | --- | --- |
| Account | **Workers Scripts** | Edit | **必需** |
| Account | **Account Settings** | Read | **必需** |
| Zone | **Zone** | Read | 仅在填写 `custom_domain` 时需要 |
| Zone | **Workers Routes** | Edit | 仅在填写 `custom_domain` 时需要 |
| Account | **Workers R2 Storage** | Edit | 仅在显式填写 `r2_bucket` 时需要 |

3. 点击 **Continue to summary → Create Token**，复制生成的 Token（仅显示一次）。

### 第 2 步：填入 GitHub Repository Secrets

1. 打开你的 GitHub 仓库 → **Settings → Secrets and variables → Actions**。
2. 点击 **New repository secret**：
   - **Name**: `CLOUDFLARE_API_TOKEN`
   - **Secret**: 粘贴刚才创建的 Token
   - *(可选)* `CLOUDFLARE_ACCOUNT_ID`：如果你的 Token 仅授权了单个 Cloudflare 账号，留空即可自动探测。

### 第 3 步：在 GitHub 页面点击运行

1. 打开仓库的 **Actions** 标签页 → 左侧选择 **Deploy to Cloudflare** → 点击右侧 **Run workflow**。
2. 按需填写可选参数（初次体验可全部留空，直接部署到 `*.workers.dev`）：
   - `custom_domain`：自定义应用域名（如 `clavis.example.com`）
   - `mail_domain`：邮箱别名域名（如 `example.com`，留空时自动从 `custom_domain` 推导）
   - `worker_name`：Worker 名称（默认 `clavis`）
   - `r2_bucket`：留空则不启用 R2；如需原始邮件归档可填 `clavis-mail`
   - `dry_run`：勾选后仅做配置与构建校验，不改动线上资源
3. 点击 **Run workflow**，等待绿色对勾完成即可。所有自动生成的密钥在 CI 日志中均会自动打码（Mask）。

---

## 4. 首次打开 `/setup` 初始化（图文对照）

> **重要安全提醒**：Clavis 是严格的单所有者（Single-Owner）个人系统，初始化接口仅允许成功执行一次（完成后 `POST /api/v1/setup` 将永久返回 `409 Conflict`）。**部署完成后请第一时间打开你的网址完成初始化。**

### 步骤 4.1：打开全新 `/setup` 页面

首次访问你的 Worker 网址（例如 `https://clavis.example.workers.dev`），系统会自动跳转到 `/setup`：

![全新 Clavis 初始化页面（零配置、无需填写任何 Cloudflare Token）](images/deploy/01-setup-empty.png)

可以看到界面非常清爽，**不需要填写任何 Cloudflare Token、API Key 或 R2 凭据**——一切底层密钥与存储都已由 Clavis 自动就绪。

### 步骤 4.2：填写管理员账号、域名与密码

按下图填写 4 个输入框即可：

![在 /setup 填写所有者邮箱、邮箱域名与强口令](images/deploy/02-setup-filled.png)

1. **所有者邮箱**：例如 `admin@example.com`（仅用于你本人登录此控制台）。
2. **邮箱域名**：例如 `example.com`（用于生成每个网站的专属邮箱别名；如果暂时还没有域名，可以先填 `example.com` 占位，之后随时在「设置 → 邮箱域名」更改）。
3. **管理员登录密码 & 确认密码**：输入至少 **12 位**的强口令（页面会实时提示密码熵值强度与两次输入是否一致）。
   - **为什么不用填系统密钥？** 默认情况下，这一个强口令既用于管理员登录，又会在你的浏览器本地通过 **Argon2id (64 MiB)** 派生零知识密码库主密钥——**你的密码库明文与主密钥永远不会离开浏览器**。
   - 如果希望把「控制台登录密码」和「密码库主密码」分开设置，可点击下方的「**高级选项**」展开独立输入框。
4. 点击 **「立即创建并进入 Clavis →」**。

### 步骤 4.3：进入控制台概览（Dashboard）

几秒钟后，系统会自动跳转到主控制台：

![初始化完成后的 Clavis 控制台首页](images/deploy/03-dashboard.png)

- 右下角出现绿色提示 **`Clavis 已准备就绪`**，说明部署与初始化已经 100% 成功！
- 顶部橙色提示条（`example.com 的 Email Routing MX 记录尚未验证`）是**非阻塞提醒**——在你尚未配置邮箱路由前，依然可以立即正常使用密码库、别名管理、AI 托管网关和所有其他功能。

---

## 5. 日常使用与进阶安全（密码库、Gemini Neon 主题、CNSA 2.0 审计）

### 5.1 零知识密码库（Vault）

1. 在左侧栏点击 **「概览」** → **「+ 新建别名」**，为常用网站（如 `https://github.com` 或 `https://cloudflare.com`）生成专属独立别名。
2. 切换到左侧 **「密码库」**，点击右上角 **「+ 添加凭据」**，保存该网站的登录密码与备注：

![Clavis 零知识密码库界面（Argon2id + AES-256-GCM 浏览器端加密）](images/deploy/04-vault.png)

- **端到端零知识**：所有凭据都在浏览器内存中通过 `Argon2id + AES-256-GCM` 加密后再上传，Cloudflare 服务器仅保存密文、随机 IV 和公开 KDF 参数。
- **自动锁定**：默认 **15 分钟**无操作自动清除内存密钥，也可随时点击右上角「立即锁定」。
- **防遗忘提醒**：零知识设计决定了 Clavis **无法替你找回主密码**，请务必离线妥善备份主密码（也可在「设置」中开启 Bitwarden 移动端同步作为加密备份）。

### 5.2 Gemini Neon 主题与 NSA CNSA 2.0 抗量子安全态势

点击左侧栏 **「设置」**，即可一览主题切换与银行级抗量子安全面板：

![设置页：Gemini Neon 主题切换与 NSA CNSA 2.0 抗量子安全态势 + 浏览器本地审计验签](images/deploy/05-settings-theme-security.png)

- **外观与主题（右侧卡片）**：支持在 **自动 / 浅色 / 深色 / Gemini Neon** 四种视觉主题间一键切换，偏好会自动持久化到本地浏览器。
- **安全与抗量子态势（左侧卡片）**：
  - **抗量子密钥封装**：`ECDH-P384 + ML-KEM-1024`（NIST FIPS 203 / NSA CNSA 2.0 级别）
  - **抗量子审计签名**：`ECDSA-P384 + ML-DSA-87`（NIST FIPS 204）
  - **KEK 信封与轮换**：默认 `DO 托管 KEK` 零配置即用；进阶用户可随时通过 `wrangler secret put GATEWAY_KEK` 或 Cloudflare Secrets Store 无损升级外部信封密钥。
  - **浏览器本地审计验证**：点击卡片右上角 **「验证审计账本」**，浏览器会独立下载审计链并在本地重算 `SHA-512` 哈希链及抗量子混合签名，验证通过后显示绿色 **「审计账本已在浏览器端通过密码学验证」** 徽章。

---

## 6. 可选：手动绑定自定义域名与开启邮箱 / R2

> **安全边界说明**：Clavis **绝不向你索要 Cloudflare API Token**，也**绝不越权自动修改你的 DNS 解析或邮件路由**。自定义域名与邮件路由完全由你在 Cloudflare 官方控制台手动掌控，透明、可逆、零风险。

### 6.1 手动绑定自定义应用域名（如 `clavis.example.com`）

在 **「设置」** 页面向下滚动到 **「自定义应用域名」** 卡片：

![设置页自定义应用域名卡片（纯手动配置、DNS 验证与官方控制台快捷入口）](images/deploy/06-settings-custom-domain.png)

按以下 3 步即可完成绑定：

1. **在 Cloudflare Dashboard 添加自定义域名**
   点击卡片里的 **「打开 Cloudflare 自定义域名设置 ↗」**（或手动进入 **Cloudflare Dashboard → Workers & Pages → `clavis` → Settings → Domains & Routes → Add → Custom Domain**），输入你想使用的子域名（例如 `clavis.example.com`）并确认。
   - Cloudflare 会自动配置 DNS 记录并签发免费 HTTPS 证书。
   - 切换期间原有的 `*.workers.dev` 地址仍然可用，不用担心把自己锁在外面。
   - *(如果你习惯本地 CLI，也可以直接复制卡片里生成的 `pnpm run deploy -- --domain clavis.example.com --mail-domain example.com` 命令执行。)*
2. **在 Clavis 中验证并保存**
   回到 Clavis「设置 → 自定义应用域名」输入框，填入 `clavis.example.com`，先点击 **「验证 DNS」** 确认解析与 HTTPS 连通，再点击 **「保存」**。
3. **注册 Passkey（推荐）**
   绑定好自己的域名后，用新域名（`https://clavis.example.com`）重新打开控制台，再前往注册 **Passkey（Touch ID / Face ID / YubiKey）**，这样通行密钥会干净地归属到你自己的域名下。

### 6.2 手动开启 Cloudflare Email Routing（接收别名邮件）

想让 `github.k7m4q9xz2a@example.com` 这样的专属别名真实收到验证码和邮件，只需在 Cloudflare 开启免费的全收路由（Catch-all）：

1. 打开 **[Cloudflare Dashboard → Email Routing](https://dash.cloudflare.com/?to=/:account/:zone/email/routing/overview)**，选择你的域名（如 `example.com`）。
2. 点击 **Enable Email Routing**，按引导一键添加所需的 MX 与 SPF 记录。
3. 进入 **Email Routing → Routing rules → Catch-all address**：
   - 点击 **Edit**；
   - **Action** 选择 **Send to a Worker**；
   - **Destination** 选择 **`clavis`**；
   - 打开开关并点击 **Save**。
4. 回到 Clavis「设置 → 邮箱域名」点击 **「检查 MX」**，状态变为绿色「MX 已验证」即大功告成。

> **隐私必做 — 关闭 Cloudflare `Email preview`**：
> 如果你开启了 **Cloudflare Email Sending** 用于从别名直接发信，Cloudflare 默认会打开 **`Email preview`**（会在 Cloudflare 日志中保留 **7 天**发信正文）。为确保零留存隐私，请立即前往 **Cloudflare Dashboard → Email → Email Sending → Domain settings**，将 **`Email preview`** 关闭。

### 6.3 可选：开启 R2 归档原始 `.eml` 邮件

Clavis 默认**不需要 R2** 即可运行所有核心功能（密码库、别名、AI 网关、审计日志、验证码提取等均保存在 SQLite Durable Objects 中）。

如果你希望长期保存包含大体积附件的完整原始 `.eml` 邮件文件：
1. 先前往 **[Cloudflare R2 Overview](https://dash.cloudflare.com/?to=/:account/r2/overview)** 激活免费 R2（每月含 10 GB 免费存储额度，需 Cloudflare 账号绑定付款方式）。
2. 使用 CLI 带参数重新部署：`pnpm run deploy -- --r2-bucket clavis-mail`（或在 `wrangler.jsonc` 中取消注释 `r2_buckets` 配置后重新部署）。

---

## 7. 常见报错排查 FAQ

| 现象 / 报错 | 原因 | 解决方法 |
| --- | --- | --- |
| **部署时提示账号未激活 / 无法分配 `workers.dev` 子域** | 新注册的 Cloudflare 账号尚未验证注册邮箱，或从未初始化过 Workers 子域。 | 登录 [Cloudflare Dashboard](https://dash.cloudflare.com)，先完成邮箱验证，再点击左侧 **Workers & Pages** 任意创建一个默认子域（如 `example.workers.dev`），随后重试部署即可。 |
| **遇到 `R2 Error 10042: Please enable R2 through the Cloudflare Dashboard`** | 你显式传入了 `--r2-bucket` 或手动启用了 `wrangler.jsonc` 中的 `r2_buckets`，但该 Cloudflare 账号从未激活过 R2。 | 如果不需要 R2 原始邮件归档，直接去掉 `--r2-bucket` 参数重新部署即可；如果确实需要 R2，打开 [R2 Overview](https://dash.cloudflare.com/?to=/:account/r2/overview) 点击激活后再重试。 |
| **免费套餐下 `SEND_EMAIL` 发信提示目标邮箱未验证** | Cloudflare Workers 免费套餐限制原生 `SEND_EMAIL` 只能发给在 Cloudflare Email Routing 中已验证的收件地址。 | 方案一：在 Cloudflare Email Routing 中验证该收件地址；方案二：升级 Workers Paid（每月含 3,000 封免费任意收件人邮件）；方案三：在 Clavis **AI 网关 → 服务** 中配置 Resend / Postmark / SendGrid 作为自动发信回退，或直接导出 `.eml`。 |
| **自定义域名保存后「验证 DNS」提示未生效** | DNS 记录仍在传播中，或尚未在 Cloudflare Dashboard → Workers → Domains & Routes 添加该 Custom Domain。 | 确认已在 Cloudflare Dashboard 的 Worker 设置中添加了对应的 Custom Domain（状态显示 `Active`），等待 1–3 分钟后再次点击「验证 DNS」。 |
| **忘记管理员登录密码或密码库主密码** | 密码库采用浏览器端零知识加密，服务端不保存主密码明文，因此无法找回密码库密文。 | 如仍记得密码库主密码、仅想修改控制台登录密码，可在「设置 → 管理员登录密码」直接修改；若彻底遗忘主密码，请使用离线备份或 Bitwarden 同步备份恢复，并清空 Durable Object 后重新部署。 |
| **打开 `/setup` 提示「此实例已完成初始化」或返回 `409 Conflict`** | Clavis 的单所有者机制确保 `/setup` 只能执行一次，防止实例被他人抢注。 | 如果是你本人之前已完成初始化，直接点击「前往登录」进入 `/login` 即可；如果是在部署后尚未操作就被他人抢先初始化，请立即在 Cloudflare Dashboard 删除该 Worker 及关联的 Durable Objects 后重新部署并第一时间完成 `/setup`。 |
| **如何轮换或升级 `GATEWAY_KEK` 信封密钥？** | 默认使用 `DO 托管 KEK`，进阶场景希望将密钥封装与存储隔离。 | 运行 `wrangler secret put GATEWAY_KEK`（输入 ≥32 位随机字符，如 `openssl rand -base64 32`）或在 `wrangler.jsonc` 绑定 Cloudflare Secrets Store。Clavis 会在下次访问时自动无损升级旧密文信封；注意：**升级外部 `GATEWAY_KEK` 后请勿直接删除该 Secret**，否则系统会 fail-closed 拒绝解密。 |
| **浏览器的 Clavis 扩展配对失败或提示权限错误** | 扩展尚未授予目标 Worker 域名的主机权限，或配对码已超过 10 分钟有效期。 | 在 Clavis 控制台「浏览器扩展」页面重新生成一个一次性配对码，在扩展设置中核对完整 HTTPS 网址（不含末尾斜杠），并在浏览器弹窗中允许访问该域名。 |

---

## 下一步阅读

- **[Getting Started (English)](./getting-started.md)** — 英文版部署与进阶配置手册
- **[浏览器扩展安装与配对指南](./browser-extensions.md)** — Chrome / Firefox / Safari 一键登录与自动提取验证码
- **[AI 密钥托管网关与 Remote MCP](./ai-custody-mcp.md)** — 接入 Claude Code、Codex CLI、Cursor、Antigravity 与 Touch ID 审批
- **[移动端同步与原生 OIDC IdP](./mobile-and-oidc.md)** — Bitwarden iOS/Android 同步与自托管 SSO 单点登录
- **[隐私声明](./privacy.md)** — 零开发者服务器、零遥测与权限披露
