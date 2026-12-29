# AE Script Hub

基于 **Cloudflare Workers 全栈边缘架构** 的 After Effects 脚本托管、多文件脚本包分发、双层联合审毒、双屏在线可视化沙箱与翻唱二创特效短片库（`/vfx`）。

## 核心特性

- **多文件脚本包与安全审毒**
  - 支持主 `.jsx` + 配套 Node `.js` + 封面图 / `.lrc` / `.ffx` / 特效短片打包托管（下载自动打 UTF-8 `.zip`）。
  - **Acorn AST 静态分析 + Cloudflare Workers AI 联合语义审毒**，四级评级：`safe`（纯安全）/ `privileged`（高权限本地工具）/ `suspicious`（可疑需复核）/ `malicious`（高危恶意），并在 CodeMirror 6 编辑器中高亮标出风险行。
  - **版本快照、行级 Diff 对比与回滚**：作者凭一次性管理口令（`aesh_...`，服务端仅存 SHA-256 哈希）可发布新版本、查看任意两版 Diff 或回滚。
  - **无登录兼容性实测反馈区**：支持访客提交 AE 版本 / 操作系统实测报告，带 Turnstile 与 D1 滑动窗口限流。
- **双层强隔离浏览器端 AE 沙箱**
  - 空源 `<iframe sandbox="allow-scripts">`（无 `allow-same-origin`）+ 严格 CSP + 内部 Blob Web Worker + 5s 超时强杀。
  - **ScriptUI 交互面板预览**：支持常规控件与递归下降 Resource String 解析，点击滑块/按钮实时联动合成。
  - **AE 合成画布与时间轴引擎**：支持形状层、贝塞尔 `Shape()`、Trim Paths、文字关键帧、表达式、混合模式（`Add/Screen/Multiply/Overlay`）、高频 AE 特效（`Glow` / `Gaussian Blur` / `Drop Shadow` / `Fill`）、轨道遮罩（Alpha / Luma Matte）、Web Audio FFT 实时频谱、`<video>` 特效短片逐帧同步，以及 PNG 截图 / 5 秒 WebM 录屏导出。
  - **图层检查器与迷你时间轴**：支持图层显隐、独奏（Solo）、画布选框高亮、特效参数与表达式源码查看。
  - **独立分享与外嵌**：`/s/:id` 动态 Open Graph 卡片注入、`/embed/:id` 纯净外嵌交互卡片（支持 `<iframe>` 嵌入博客/文档）。
- **翻唱二创特效短片库（`/vfx`）**
  - 专为翻唱二创 / 歌切 PV 整理的轻量叠加特效短片墙（硬性限制 ≤ 20 秒、≤ 15 MB），支持手动/快捷标签多维筛选、鼠标悬停静音循环预览、R2 HTTP `Range` 206 流式播放、黑底 Screen 模拟预览，以及一键「试叠」注入 AE 脚本沙箱。
- **Fail-Closed 审核后台（`/admin`）**
  - 非 `localhost` 公网域名默认拒绝未授权访问（`401`），支持 Cloudflare Access 或 `ADMIN_SECRET` 密钥鉴权，统一管理 AE 脚本与 VFX 特效短片。

## 技术栈

- **前端**：React 19 + TypeScript + Vite 6 + Tailwind CSS v4 + CodeMirror 6
- **边缘后端**：Hono + Zod 运行在 Cloudflare Workers（`@cloudflare/vite-plugin` 单单元构建）
- **存储与 AI**：Cloudflare D1（SQLite）+ Cloudflare R2 + Cloudflare Workers AI
- **测试与包管理**：Vitest + pnpm

## 本地开发

```bash
pnpm install
pnpm dev
```

打开终端输出地址（默认 `http://localhost:5173`）。本地开发时 `@cloudflare/vite-plugin` 会自动挂载本地 D1 与 R2 模拟环境，Workers AI 自动降级为本地静态启发式审计（免登录 Cloudflare 即可离线跑通）；如需在本地直连真实 Workers AI，登录 Wrangler 后运行 `pnpm run dev:remote`。

### 本地验证命令

```bash
pnpm test
pnpm run typecheck
pnpm run build
```

## 通过 GitHub 部署到 Cloudflare Workers

1. **创建线上 D1 数据库与 R2 存储桶**：
   ```bash
   pnpm exec wrangler login
   pnpm exec wrangler d1 create ae-script-hub-db
   pnpm exec wrangler r2 bucket create ae-script-hub-files
   ```
2. **填入真实 `database_id`**：将上一步返回的 `database_id` 填入 `wrangler.jsonc`。
3. **应用线上数据库迁移（部署前必做）**：
   ```bash
   pnpm run db:migrate:remote
   ```
   > 包含新表/新索引的变更发布到 Worker 前，请务必先执行 `pnpm run db:migrate:remote`。
4. **绑定 GitHub 自动部署（Workers Builds）**：
   - 在 Cloudflare Dashboard → *Workers & Pages* → *Create* → *Connect to Git* 选择本仓库。
   - 构建命令（Build command）：`pnpm run build`
   - 部署命令（Deploy command）二选一：
     - **方案 A（CI 已授权 D1 迁移权限）**：`pnpm run db:migrate:remote && pnpm exec wrangler deploy`
     - **方案 B（手动执行迁移）**：合并/发布新版本前在本地手动执行一次 `pnpm run db:migrate:remote`，CI 部署命令仅配置 `pnpm exec wrangler deploy`。
   - 以后每次 `git push` 到 `main` 分支都会自动构建并部署到全球边缘节点。

## 公网安全配置（推荐上线前完成）

1. **开启 Cloudflare Turnstile 人机验证**：
   - 在 Cloudflare 控制台 → *Turnstile* 创建站点，将 `Site Key` 填入 `wrangler.jsonc` 的 `TURNSTILE_SITE_KEY`。
   - 将 `Secret Key` 设为 Worker Secret（切勿提交到 Git）：
     ```bash
     pnpm exec wrangler secret put TURNSTILE_SECRET_KEY
     ```
2. **保护 `/admin` 审核后台**：
   - **推荐（Cloudflare Zero Trust Access JWT 验签）**：
     1. 在 Cloudflare Zero Trust → *Access → Applications* 为 `https://你的域名/admin` 和 `https://你的域名/api/admin/*` 配置策略；
     2. 在 Zero Trust 应用设置与 Overview 中获取 **Team Domain**（例如 `<team>.cloudflareaccess.com`）与 **Application Audience (AUD) Tag**；
     3. 在 **Cloudflare Dashboard → Worker → Settings → Variables and Secrets** 中添加环境变量 `CF_ACCESS_TEAM_DOMAIN` 与 `CF_ACCESS_AUD`（`wrangler.jsonc` 已设置 `"keep_vars": true` 以防止后续 `wrangler deploy` 清空面板环境变量；若使用本地未提交覆盖配置，也**切勿**向公共仓库 `wrangler.jsonc` 提交空字符串默认值以免覆盖线上配置）：
        ```jsonc
        "CF_ACCESS_TEAM_DOMAIN": "<your-team>.cloudflareaccess.com",
        "CF_ACCESS_AUD": "<your-access-application-aud-tag>"
        ```
        Worker 会从 `https://${CF_ACCESS_TEAM_DOMAIN}/cdn-cgi/access/certs` 拉取公钥并用 Web Crypto 对 `Cf-Access-Jwt-Assertion` 进行严格验签，不会信任未验签的 `Cf-Access-Authenticated-User-Email` 请求头。
   - **备选密钥**：运行 `pnpm exec wrangler secret put ADMIN_SECRET` 设置管理员密钥，访问 `/admin` 时通过 `X-Admin-Key` 解锁。
   - **存量部署升级提示**：此前仅配置 Cloudflare Access 邮箱白名单、未设置 `CF_ACCESS_TEAM_DOMAIN` 与 `CF_ACCESS_AUD`（且未设置 `ADMIN_SECRET`）的线上实例，升级后 `/api/admin/*` 将按 fail-closed 原则返回 `401`，请补齐上述两个 Access 变量（或配置 `ADMIN_SECRET`）。
