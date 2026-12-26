import React from 'react';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  FileCode2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  Terminal,
  Wrench,
} from 'lucide-react';
import type {
  AiAuditResult,
  PermissionCategory,
  SecurityClassification,
  StaticScanReport,
} from '../../shared/types.ts';

interface SecurityReportPanelProps {
  staticReport: StaticScanReport;
  aiAudit: AiAuditResult | null;
  status?: string;
  canReaudit?: boolean;
  reauditing?: boolean;
  onReaudit?: () => void;
  onJumpToLine?: (file: string | undefined, line: number) => void;
}

const PERMISSION_LABELS: Record<PermissionCategory, { label: string; tone: 'danger' | 'warn' | 'info' }> = {
  system_exec: { label: '调用本机命令行 (callSystem / child_process)', tone: 'warn' },
  network: { label: '外部网络连接 (Socket / http / fetch)', tone: 'danger' },
  filesystem: { label: '本地磁盘读写 (File / Folder / fs)', tone: 'warn' },
  dynamic_eval: { label: '动态代码执行 (eval / Function)', tone: 'danger' },
  obfuscation: { label: '疑似混淆/超长编码载荷', tone: 'danger' },
  binary_jsxbin: { label: '编译二进制 (.jsxbin)', tone: 'danger' },
  script_ui: { label: 'ScriptUI 面板界面', tone: 'info' },
  ae_dom: { label: 'AE 项目/合成对象操作', tone: 'info' },
};

const TIER_META: Record<
  SecurityClassification,
  { badge: string; label: string; desc: string; icon: React.ReactNode }
> = {
  safe: {
    badge: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    label: '🟢 纯安全脚本',
    desc: '无文件写入、网络外连或系统命令调用，可在 After Effects 中直接放心运行。',
    icon: <ShieldCheck className="w-4 h-4 text-emerald-400" />,
  },
  privileged: {
    badge: 'bg-amber-500/15 text-amber-200 border-amber-500/35',
    label: '🟡 高权限本地工具',
    desc: '需要读写本地临时文件或调用本机 Node.js/FFmpeg 等工具，但未发现网络外连或恶意混淆特征。请确认信任作者并在 AE 首选项开启写入权限。',
    icon: <Wrench className="w-4 h-4 text-amber-400" />,
  },
  suspicious: {
    badge: 'bg-orange-500/15 text-orange-300 border-orange-500/35',
    label: '🟠 疑似可疑 / 需人工复核',
    desc: '包含网络连接、动态 eval 或编译二进制等高敏感特征，建议逐行检查源码后再使用。',
    icon: <ShieldQuestion className="w-4 h-4 text-orange-400" />,
  },
  malicious: {
    badge: 'bg-rose-500/15 text-rose-300 border-rose-500/35',
    label: '🔴 高危 / 疑似恶意',
    desc: '命中高危系统 Shell 命令或恶意后门特征，已被隔离标红，切勿在个人电脑运行！',
    icon: <ShieldAlert className="w-4 h-4 text-rose-400" />,
  },
};

export const SecurityReportPanel: React.FC<SecurityReportPanelProps> = ({
  staticReport,
  aiAudit,
  status,
  canReaudit,
  reauditing,
  onReaudit,
  onJumpToLine,
}) => {
  const effectiveTier: SecurityClassification = aiAudit?.verdict ?? staticReport.classification;
  const tier = TIER_META[effectiveTier];

  return (
    <div className="flex flex-col gap-3 text-xs">
      {/* Three-Tier Verdict Banner */}
      <div className="rounded-lg border border-[#2e2e38] bg-[#1a1a20] p-3.5 flex flex-col gap-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            {tier.icon}
            <span className="font-semibold text-[#ececf4]">综合安全评级</span>
            <span className={`px-2 py-0.5 rounded border text-[11px] font-medium ${tier.badge}`}>
              {tier.label}
            </span>
            <span className="text-[10px] font-mono text-[#7c7c8e] px-1.5 py-0.5 rounded bg-[#23232c]">
              {staticReport.parserMode === 'ast' ? 'Acorn AST' : 'Regex'} · 风险分 {staticReport.score}/100
            </span>
          </div>

          {canReaudit && onReaudit && (
            <button
              type="button"
              onClick={onReaudit}
              disabled={reauditing}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-[#242838] hover:bg-[#313850] border border-[#3a4364] text-[11px] text-[#aec4ff] cursor-pointer disabled:opacity-50"
            >
              <RefreshCw className={`w-3 h-3 ${reauditing ? 'animate-spin' : ''}`} />
              {reauditing ? '重新审毒中...' : '用最新规则重新审毒'}
            </button>
          )}
        </div>

        <p className="text-[11px] text-[#b6b6c8] leading-relaxed">{tier.desc}</p>

        {/* Scanned files in bundle */}
        {staticReport.scannedFiles && staticReport.scannedFiles.length > 0 && (
          <div className="flex items-center flex-wrap gap-1.5 text-[11px]">
            <span className="text-[#808094]">已联合扫描文件：</span>
            {staticReport.scannedFiles.map((fname) => (
              <span
                key={fname}
                className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#131318] border border-[#2b2b38] font-mono text-[10px] text-[#cbd5f5]"
              >
                <FileCode2 className="w-3 h-3 text-[#6691ff]" />
                {fname}
              </span>
            ))}
          </div>
        )}

        {/* Environment Requirements for Privileged Tools */}
        {staticReport.requirements && staticReport.requirements.length > 0 && (
          <div className="rounded-md border border-amber-500/25 bg-amber-500/5 px-3 py-2 space-y-1">
            <p className="text-[11px] font-medium text-amber-300">使用前提与环境说明：</p>
            <ul className="list-disc list-inside text-[11px] text-amber-200/85 space-y-0.5">
              {staticReport.requirements.map((req, idx) => (
                <li key={idx}>{req}</li>
              ))}
            </ul>
          </div>
        )}

        {/* Permission Pills */}
        <div className="flex flex-wrap gap-1.5">
          {staticReport.permissions.length === 0 ? (
            <span className="text-[11px] text-[#88889a]">未检测到敏感系统权限调用</span>
          ) : (
            staticReport.permissions.map((perm) => {
              const meta = PERMISSION_LABELS[perm];
              const cls =
                meta.tone === 'danger'
                  ? 'bg-rose-500/10 text-rose-300 border-rose-500/30'
                  : meta.tone === 'warn'
                    ? 'bg-amber-500/10 text-amber-200 border-amber-500/30'
                    : 'bg-[#252836] text-[#9cb8ff] border-[#374266]';
              return (
                <span key={perm} className={`px-2 py-0.5 rounded text-[11px] border ${cls}`}>
                  {meta.label}
                </span>
              );
            })
          )}
        </div>

        {/* Per-file Detailed Static Findings */}
        {staticReport.findings.length > 0 && (
          <div className="space-y-1.5 pt-1.5 border-t border-[#272730]">
            {staticReport.findings.map((f) => (
              <div
                key={f.id}
                className="rounded bg-[#141419] border border-[#2c2c36] px-2.5 py-2 flex flex-col gap-1"
              >
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={`font-medium flex items-center gap-1.5 ${
                      f.severity === 'critical' || f.severity === 'high'
                        ? 'text-rose-300'
                        : 'text-amber-200'
                    }`}
                  >
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                    {f.title}
                  </span>
                  {onJumpToLine ? (
                    <button
                      type="button"
                      onClick={() => onJumpToLine(f.file, f.line)}
                      className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-[#222536] hover:bg-[#313857] text-[#8db2ff] hover:text-white transition-colors cursor-pointer shrink-0"
                      title="点击在代码编辑器中定位到此行"
                    >
                      {f.file ? `${f.file} · ` : ''}Line {f.line} ↗
                    </button>
                  ) : (
                    <span className="font-mono text-[10px] text-[#848498]">
                      {f.file ? `${f.file} · ` : ''}Line {f.line}
                    </span>
                  )}
                </div>
                <p className="text-[11px] text-[#a6a6b8]">{f.detail}</p>
                {f.snippet && (
                  <code className="block font-mono text-[10px] text-[#d0d0de] bg-[#0f0f13] px-2 py-1 rounded overflow-x-auto">
                    {f.snippet}
                  </code>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Cloudflare Workers AI Audit Card */}
      <div className="rounded-lg border border-[#2e2e38] bg-[#1a1a20] p-3 flex flex-col gap-2">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Bot className="w-4 h-4 text-[#6c95ff]" />
            <span className="font-semibold text-[#e6e6ee]">Cloudflare Workers AI 联合语义审毒</span>
          </div>
          {status === 'auditing' && !aiAudit ? (
            <span className="text-[11px] text-amber-300 animate-pulse">AI 异步审计中...</span>
          ) : aiAudit ? (
            <span className={`px-2 py-0.5 rounded border text-[11px] font-medium ${TIER_META[aiAudit.verdict].badge}`}>
              {TIER_META[aiAudit.verdict].label} ({Math.round(aiAudit.confidence * 100)}%)
            </span>
          ) : (
            <span className="text-[11px] text-[#7c7c8e]">本地实时编辑模式（上传后触发 AI 审毒）</span>
          )}
        </div>

        {aiAudit && (
          <>
            <p className="text-[11px] text-[#c8c8d6] leading-relaxed">{aiAudit.summary}</p>
            {aiAudit.reasons.length > 0 && (
              <ul className="space-y-1 text-[11px] text-[#9c9cb0]">
                {aiAudit.reasons.map((r, i) => (
                  <li key={i} className="flex items-start gap-1.5">
                    {aiAudit.verdict === 'safe' || aiAudit.verdict === 'privileged' ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                    ) : (
                      <Terminal className="w-3.5 h-3.5 text-rose-400 shrink-0 mt-0.5" />
                    )}
                    <span>{r}</span>
                  </li>
                ))}
              </ul>
            )}
            <div className="flex items-center justify-between pt-1.5 border-t border-[#262630] text-[10px] text-[#76768a] font-mono">
              <span>Model: {aiAudit.model}</span>
              <span>
                Mode: {aiAudit.mode === 'workers-ai' ? 'Cloudflare Workers AI' : 'Local Fallback (Offline Dev)'}
              </span>
            </div>
          </>
        )}
      </div>
    </div>
  );
};
