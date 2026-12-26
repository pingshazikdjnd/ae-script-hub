# AGENTS.md — AE Script Hub 工程规范与 AI 协作约束

本文件为所有后续在本仓库（`AE Script Hub`）协作的 AI Agent 与开发者定义不可突破的架构边界、安全红线与验证流程。

---

## 1. 项目定位与技术栈约束

- **产品定位**：基于 Cloudflare Edge 的 After Effects 脚本托管、多文件脚本包分发、双层联合审毒与双屏在线可视化沙箱平台。
- **固定技术栈**：
  - 前端：`React 19` + `TypeScript` + `Vite 6` + `Tailwind CSS v4` + `CodeMirror 6`
  - 边缘后端：`Hono` + `Zod` 运行于 **Cloudflare Workers**（通过 `@cloudflare/vite-plugin` 单单元构建）
  - 存储与 AI：`Cloudflare D1`（SQLite）+ `Cloudflare R2`（脚本包与附件）+ `Cloudflare Workers AI`
  - 测试：`Vitest`
- **包管理强约束**：
  - 统一使用 **`pnpm`**，禁止混用 `npm` / `yarn` 或生成 `package-lock.json`。
  - 保留 `package.json` 中的 `"pnpm": { "onlyBuiltDependencies": ["esbuild", "workerd"] }`，否则 pnpm 10 会跳过 `workerd` 二进制安装导致本地开发失败。
  - 清理临时构建缓存时，**禁止删除 `.wrangler/state`**（包含本地 D1/R2 持久化数据）。
- **本地离线开发约定**：
  - 保持 `vite.config.ts` 中 `cloudflare({ remoteBindings: mode === 'remote' })`；确保 `pnpm dev` 无需登录 Cloudflare 即可离线跑通（`pnpm run dev:remote` 用于直连线上 Workers AI）。

---

## 2. 目录结构与模块化边界（防膨胀红线）

修改或新增功能时，严格遵守以下分层与单一职责原则：

```text
src/
├── shared/          # 前后端共享契约与纯函数（严禁引用 DOM/window/D1/Node API）
│   ├── types.ts             # 全栈统一类型与 IR 协议
│   ├── static-scanner.ts    # Acorn AST 多文件静态扫描与三级分类引擎
│   └── sample-scripts.ts    # 内置示例 AE 脚本
├── worker/          # Cloudflare Workers 边缘后端
│   ├── index.ts             # 薄入口（<= 150 行），仅挂载健康检查、子路由与 /s/:id OG 注入
│   ├── db.ts                # D1/R2 绑定类型、Schema 自迁移与行映射
│   ├── security.ts          # SHA-256、D1 滑动窗口限流、Turnstile 校验、Admin 鉴权
│   ├── ai-auditor.ts        # Workers AI 联合语义审毒与本地兜底
│   ├── og.ts                # /s/:id 动态 Open Graph HTML 注入与转义
│   ├── zip.ts               # 零依赖 UTF-8 Store ZIP 打包器
│   └── routes/
│       ├── scripts.ts       # 公开列表/详情/下载/附件/上传/点赞/重审/作者口令管理
│       └── admin.ts         # /api/admin/* 审核后台子路由
└── client/          # 浏览器端 React 工作台
    ├── sandbox/
    │   ├── ae-engine.ts     # 自包含 AE/ScriptUI/DOM 沙箱执行引擎（见第 3 节特殊约束）
    │   └── sandbox-client.ts# 空源 iframe + CSP + Blob Worker 双层沙箱宿主
    ├── renderer/
    │   └── comp-renderer.ts # 纯 TS Canvas 2D/表达式/插值/FFT 引擎（严禁引入 React）
    ├── hooks/               # 浏览器副作用 Hook（Web Audio / MediaRecorder 等）
    ├── utils/               # 路由与包内素材加载工具
    └── components/          # 高内聚 UI 组件（单文件尽量控制在 400 行以内）
```

- **新增 API 路由**：按领域放入 `src/worker/routes/` 并通过 `app.route(...)` 挂载，不要把业务逻辑堆回 `src/worker/index.ts`。
- **新增渲染或表达式特性**：优先放入 `src/client/renderer/comp-renderer.ts` 保持纯函数可单测，不要直接塞进 `CompViewport.tsx`。
- **新增弹窗或独立面板**：在 `src/client/components/` 新建组件文件，避免继续撑大 `App.tsx`。

---

## 3. 安全红线（严禁回退）

### 3.1 浏览器端双层强隔离沙箱
- `src/client/sandbox/sandbox-client.ts` **必须保持** `<iframe sandbox="allow-scripts">`（**严禁添加 `allow-same-origin`**），并维持严格 CSP（`default-src 'none'; connect-src 'none'; img-src 'none'`）与超时强制销毁机制。
- **严禁在 Cloudflare Workers 服务端或本机 Shell 中执行用户上传的 `.jsx` 或配套 `.js`**；所有脚本执行仅允许在浏览器空源沙箱内完成。
- **`ae-engine.ts` 自包含约束**：`bootAeSandboxEngine` 通过 `Function.prototype.toString()` 序列化后注入空源 `<iframe>`。在引入专门的独立子打包管线之前，**`bootAeSandboxEngine` 内部禁止引用任何外部运行时变量、外部导入函数或需要编译助手的语法**（仅允许 `import type`）。

### 3.2 三级联合审毒引擎
- 审毒结论分为四态：`safe`（🟢 纯安全）、`privileged`（🟡 高权限本地工具）、`suspicious`（🟠 可疑需复核）、`malicious`（🔴 高危恶意）。
- `src/worker/ai-auditor.ts` **必须保留安全底线**：静态 AST 判为 `malicious` 时禁止被 LLM 降级为 `safe`/`privileged`；静态判为 `privileged` 时禁止被降级为 `safe`。
- 传给 Workers AI 的用户脚本必须严格包裹在 `<UNTRUSTED_AE_BUNDLE>` 隔离标签内，抵御 Prompt Injection。
- 维护 `static-scanner.ts` 时，保留对 AE 图层 `.remove()` 的防误报过滤，以及对本地 `node`/`ffmpeg` 上下文与高危 Shell（`powershell`/`curl`/`Socket`/`http`）的区分。

### 3.3 默认拒绝（Fail-Closed）与隐私脱敏
- `/api/admin/*` 在所有非 `localhost` 域名下**必须默认拒绝未认证请求（`401`）**，仅放行经过边缘校验的 `Cf-Access-Authenticated-User-Email` 或匹配的 `X-Admin-Key`（`ADMIN_SECRET`）。严禁让 `ALLOW_LOCAL_ADMIN` 在公网域名生效。
- D1 数据库**禁止存储明文访客 IP 与明文作者管理口令（`aesh_...`）**，必须经 `sha256Hex` 哈希后再持久化。
- **禁止向 Git 提交** `TURNSTILE_SECRET_KEY`、`ADMIN_SECRET`、真实线上秘钥或 `.dev.vars`。

---

## 4. 数据库迁移、脚本包与 Cloudflare 约定

- **D1 Schema 双轨同步**：每次修改表结构必须**同时**做两件事：
  1. 在 `migrations/` 新增递增编号的 `.sql` 文件（如 `0005_*.sql`）；
  2. 在 `src/worker/db.ts` 的 `ensureSchema()` 中补充幂等 `CREATE TABLE IF NOT EXISTS` / `ALTER TABLE` 兜底，确保本地和首次部署不崩。
- **多文件脚本包与 ZIP**：
  - 统一校验总大小与文件名清洗（`sanitizeFilename`）。
  - `src/worker/zip.ts` 必须保留 UTF-8 文件名标志位（General Purpose Bit 11 = `0x0800`），避免中文文件名在 Windows/macOS 解压乱码。
- **动态 OG 路由**：保持 `wrangler.jsonc` 中的 `assets.binding: "ASSETS"` 与 `run_worker_first: ["/api/*", "/s/*"]`，并在注入 HTML 前使用 `escapeHtmlAttr` 防止 XSS。

---

## 5. 变更完成前的强制验证门禁

任何代码改动完成后，交付前**必须全部通过**以下命令：

```bash
pnpm test
pnpm run typecheck
pnpm run build
```

- 改动 `static-scanner.ts`、`zip.ts`、`comp-renderer.ts`、`security.ts` 或 `og.ts` 时，**必须同步补充或更新 `tests/*.test.ts` 单元测试**。
- 改动前端关键交互、沙箱执行或 `/s/:id`、`/admin` 路由时，需确认无浏览器控制台报错。
