import React from 'react';
import {
  BookOpen,
  Check,
  Code,
  Copy,
  Cpu,
  Download,
  Eye,
  Film,
  Heart,
  KeyRound,
  Layers,
  Link2,
  Package,
  Play,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldQuestion,
  Upload,
  Wrench,
  X,
} from 'lucide-react';
import type { ScriptDetail, SecurityClassification } from '../../shared/types.ts';

export interface HealthStatus {
  ok: boolean;
  bindings: { d1: boolean; r2: boolean; ai: boolean };
  aiModel: string;
}

interface StudioTopBarProps {
  health: HealthStatus | null;
  activeView: 'studio' | 'vfx';
  onSwitchView: (view: 'studio' | 'vfx') => void;
  onOpenAdmin: () => void;
  onOpenUpload: () => void;
}

export const StudioTopBar: React.FC<StudioTopBarProps> = ({
  health,
  activeView,
  onSwitchView,
  onOpenAdmin,
  onOpenUpload,
}) => (
  <header className="h-13 px-4 border-b border-[#272731] bg-[#18181e] flex items-center justify-between gap-4 shrink-0">
    <div className="flex items-center gap-3 min-w-0">
      <div className="w-7 h-7 rounded-md bg-gradient-to-br from-[#4f7cff] to-[#7b5cff] flex items-center justify-center font-bold text-xs text-white shadow-md shrink-0">
        AE
      </div>
      <div className="min-w-0">
        <h1 className="text-sm font-semibold tracking-tight text-white truncate">AE Script Hub</h1>
        <p className="hidden lg:block text-[11px] text-[#88889b] truncate">
          翻唱二创 AE 脚本沙箱 · 特效短片库 · 联合审毒
        </p>
      </div>

      <nav className="inline-flex items-center rounded-lg bg-[#121217] border border-[#2a2a36] p-0.5 text-xs ml-1 shrink-0">
        <button
          type="button"
          onClick={() => onSwitchView('studio')}
          className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md transition-colors cursor-pointer ${
            activeView === 'studio'
              ? 'bg-[#262e49] text-white font-medium'
              : 'text-[#8e8ea4] hover:text-white'
          }`}
        >
          <Layers className="w-3.5 h-3.5 text-[#6691ff]" />
          <span>脚本工作台</span>
        </button>
        <button
          type="button"
          onClick={() => onSwitchView('vfx')}
          className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md transition-colors cursor-pointer ${
            activeView === 'vfx'
              ? 'bg-cyan-600/25 text-cyan-100 font-medium border border-cyan-500/35'
              : 'text-[#8e8ea4] hover:text-white'
          }`}
        >
          <Film className="w-3.5 h-3.5 text-cyan-400" />
          <span>特效短片库</span>
        </button>
      </nav>
    </div>

    <div className="flex items-center gap-3 shrink-0">
      {health && (
        <div className="hidden md:flex items-center gap-2 text-[11px] text-[#8e8ea2] bg-[#131318] border border-[#2a2a35] px-2.5 py-1 rounded-full font-mono">
          <Cpu className="w-3.5 h-3.5 text-[#5c89ff]" />
          <span>D1:{health.bindings.d1 ? 'ON' : 'OFF'}</span>
          <span>R2:{health.bindings.r2 ? 'ON' : 'OFF'}</span>
          <span>AI:{health.bindings.ai ? 'ON' : 'OFF'}</span>
        </div>
      )}

      <button
        type="button"
        onClick={onOpenAdmin}
        className="inline-flex items-center gap-1.5 rounded-md bg-[#22222c] hover:bg-[#2d2d3b] border border-[#343442] px-2.5 py-1.5 text-xs text-[#c2c2d4] hover:text-white transition-colors cursor-pointer"
        title="审核与安全管理后台 (/admin)"
      >
        <Shield className="w-3.5 h-3.5 text-[#7ea1ff]" />
        <span className="hidden sm:inline">审核后台</span>
      </button>

      <button
        type="button"
        onClick={onOpenUpload}
        className="inline-flex items-center gap-1.5 rounded-md bg-[#4f7cff] hover:bg-[#3f6ef7] px-3 py-1.5 text-xs font-medium text-white shadow-sm transition-colors cursor-pointer"
      >
        <Upload className="w-3.5 h-3.5" />
        上传脚本包
      </button>
    </div>
  </header>
);

interface ManageTokenBannerProps {
  title: string;
  token: string;
  copied: boolean;
  onCopy: () => void;
  onDismiss: () => void;
}

export const ManageTokenBanner: React.FC<ManageTokenBannerProps> = ({
  title,
  token,
  copied,
  onCopy,
  onDismiss,
}) => (
  <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
    <div className="flex items-start gap-2.5 min-w-0">
      <KeyRound className="w-4 h-4 text-amber-300 shrink-0 mt-0.5" />
      <div className="space-y-1 min-w-0">
        <p className="font-semibold text-amber-100">
          请妥善保存「{title}」的作者管理口令（仅展示一次，已自动缓存到本浏览器）：
        </p>
        <div className="flex items-center flex-wrap gap-2">
          <code className="px-2 py-0.5 rounded bg-[#141418] border border-amber-500/30 font-mono text-[11px] text-amber-200 select-all">
            {token}
          </code>
          <span className="text-[11px] text-amber-200/80">
            凭此口令可在免注册模式下更新版本或删除投稿。
          </span>
        </div>
      </div>
    </div>
    <div className="flex items-center gap-2 shrink-0">
      <button
        type="button"
        onClick={onCopy}
        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-amber-500/20 hover:bg-amber-500/30 border border-amber-400/40 text-amber-100 font-medium cursor-pointer"
      >
        {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
        {copied ? '已复制口令' : '复制口令'}
      </button>
      <button
        type="button"
        onClick={onDismiss}
        className="p-1 text-amber-200/70 hover:text-white cursor-pointer"
        title="关闭提示"
      >
        <X className="w-4 h-4" />
      </button>
    </div>
  </div>
);

interface ScriptActionHeaderProps {
  script: ScriptDetail;
  activeTier: SecurityClassification;
  fileCount: number;
  running: boolean;
  copiedLink: boolean;
  liked: boolean;
  onLike: () => void;
  onOpenInstallGuide: () => void;
  onOpenAuthorManage: () => void;
  onOpenEmbedModal: () => void;
  onCopyShareLink: () => void;
  onRunSandbox: () => void;
}

export const ScriptActionHeader: React.FC<ScriptActionHeaderProps> = ({
  script,
  activeTier,
  fileCount,
  running,
  copiedLink,
  liked,
  onLike,
  onOpenInstallGuide,
  onOpenAuthorManage,
  onOpenEmbedModal,
  onCopyShareLink,
  onRunSandbox,
}) => {
  const isMultiFileBundle = fileCount > 1;
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#282833] bg-[#18181f] px-4 py-3">
      <div className="min-w-0">
        <div className="flex items-center gap-2 flex-wrap">
          <h2 className="text-sm font-semibold text-white truncate">{script.title}</h2>
          <span className="font-mono text-[11px] text-[#88889e] bg-[#121217] px-2 py-0.5 rounded border border-[#282834]">
            {script.filename}
          </span>
          {isMultiFileBundle && (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-violet-500/15 border border-violet-500/30 text-violet-200 text-[11px]">
              <Package className="w-3 h-3" />
              共 {fileCount} 个文件
            </span>
          )}
          {activeTier === 'privileged' && (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-500/15 border border-amber-500/35 text-amber-200 text-[11px] font-medium">
              <Wrench className="w-3 h-3" />
              高权限本地工具
            </span>
          )}
          {activeTier === 'suspicious' && (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-orange-500/15 border border-orange-500/35 text-orange-300 text-[11px] font-medium">
              <ShieldQuestion className="w-3 h-3" />
              需复核
            </span>
          )}
          {activeTier === 'malicious' && (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-rose-500/15 border border-rose-500/35 text-rose-300 text-[11px] font-medium">
              <ShieldAlert className="w-3 h-3" />
              高危 / 疑似恶意
            </span>
          )}
        </div>
        <div className="flex items-center flex-wrap gap-3 text-xs text-[#9494a8] mt-1">
          <span>
            作者：{script.author} · {script.description || '无描述'}
          </span>
          <span className="inline-flex items-center gap-2.5 text-[11px] font-mono text-[#7c7c92]">
            <span className="inline-flex items-center gap-1" title="浏览量">
              <Eye className="w-3 h-3" />
              {script.viewsCount ?? 0}
            </span>
            <span className="inline-flex items-center gap-1" title="下载量">
              <Download className="w-3 h-3" />
              {script.downloadsCount ?? 0}
            </span>
          </span>
        </div>
      </div>

      <div className="flex items-center flex-wrap gap-2 shrink-0">
        <button
          type="button"
          onClick={onLike}
          className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs transition-colors cursor-pointer ${
            liked
              ? 'bg-rose-500/15 border-rose-500/40 text-rose-300'
              : 'bg-[#22222b] hover:bg-[#2d2d39] border-[#343442] text-[#d2d2de]'
          }`}
          title={liked ? '已点赞' : '给脚本点赞'}
        >
          <Heart className={`w-3.5 h-3.5 ${liked ? 'fill-rose-400 text-rose-400' : ''}`} />
          <span className="font-mono">{script.likesCount ?? 0}</span>
        </button>
        {!script.isSample && (
          <button
            type="button"
            onClick={onOpenAuthorManage}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#22222b] hover:bg-[#2d2d39] border border-[#343442] px-3 py-1.5 text-xs text-[#d2d2de] transition-colors cursor-pointer"
            title="凭作者管理口令更新版本或删除"
          >
            <KeyRound className="w-3.5 h-3.5 text-amber-300" />
            作者管理
          </button>
        )}
        <button
          type="button"
          onClick={onOpenEmbedModal}
          className="inline-flex items-center gap-1.5 rounded-md bg-[#22222b] hover:bg-[#2d2d39] border border-[#343442] px-2.5 py-1.5 text-xs text-[#d2d2de] transition-colors cursor-pointer"
          title={`获取 /embed/${script.id} 外嵌 iframe 代码`}
        >
          <Code className="w-3.5 h-3.5 text-cyan-300" />
          嵌入
        </button>
        <button
          type="button"
          onClick={onCopyShareLink}
          className="inline-flex items-center gap-1.5 rounded-md bg-[#22222b] hover:bg-[#2d2d39] border border-[#343442] px-3 py-1.5 text-xs text-[#d2d2de] transition-colors cursor-pointer"
          title={`复制独立分享链接 /s/${script.id}`}
        >
          {copiedLink ? (
            <>
              <Check className="w-3.5 h-3.5 text-emerald-400" />
              已复制链接
            </>
          ) : (
            <>
              <Link2 className="w-3.5 h-3.5" />
              分享链接
            </>
          )}
        </button>
        <button
          type="button"
          onClick={onOpenInstallGuide}
          className="inline-flex items-center gap-1.5 rounded-md bg-[#22222b] hover:bg-[#2d2d39] border border-[#343442] px-2.5 py-1.5 text-xs text-[#d2d2de] transition-colors cursor-pointer"
          title="查看 After Effects 安装路径与配置指引"
        >
          <BookOpen className="w-3.5 h-3.5 text-[#8db2ff]" />
          安装指引
        </button>
        <button
          type="button"
          onClick={onRunSandbox}
          disabled={running}
          className="inline-flex items-center gap-1.5 rounded-md bg-[#2a3350] hover:bg-[#384770] border border-[#455a94] px-3 py-1.5 text-xs font-medium text-[#e6eeff] transition-colors cursor-pointer"
        >
          {running ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
          运行沙箱预览
        </button>
        <a
          href={`/api/scripts/${encodeURIComponent(script.id)}/download`}
          className="inline-flex items-center gap-1.5 rounded-md bg-[#22222b] hover:bg-[#2d2d39] border border-[#343442] px-3 py-1.5 text-xs text-[#d2d2de] transition-colors"
        >
          <Download className="w-3.5 h-3.5" />
          {isMultiFileBundle ? '下载脚本包 (.zip)' : '下载 .jsx'}
        </a>
      </div>
    </div>
  );
};
