import React, { useState } from 'react';
import { BookOpen, Check, Copy, FolderOpen, Monitor, ShieldAlert, X } from 'lucide-react';
import type { ScriptDetail, SecurityClassification } from '../../shared/types.ts';

interface InstallGuideModalProps {
  open: boolean;
  script: ScriptDetail;
  tier: SecurityClassification;
  onClose: () => void;
}

const PATHS = {
  windows: {
    scripts: 'C:\\Program Files\\Adobe\\Adobe After Effects 2024\\Support Files\\Scripts\\',
    panels:
      'C:\\Program Files\\Adobe\\Adobe After Effects 2024\\Support Files\\Scripts\\ScriptUI Panels\\',
  },
  macos: {
    scripts: '/Applications/Adobe After Effects 2024/Scripts/',
    panels: '/Applications/Adobe After Effects 2024/Scripts/ScriptUI Panels/',
  },
};

export const InstallGuideModal: React.FC<InstallGuideModalProps> = ({
  open,
  script,
  tier,
  onClose,
}) => {
  const [os, setOs] = useState<'windows' | 'macos'>('windows');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  if (!open) return null;

  const isBundle = (script.files?.length ?? 1) > 1;
  const needsWritePerm = tier === 'privileged' || script.staticReport.requirements.length > 0;
  const isPanel = script.hasScriptUI;

  const copyPath = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1600);
    } catch {
      window.prompt('复制以下路径：', text);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs flex items-center justify-center p-4">
      <div className="w-full max-w-xl rounded-xl border border-[#343442] bg-[#1b1b21] shadow-2xl overflow-hidden text-xs">
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-[#2b2b36] bg-[#16161b]">
          <div className="flex items-center gap-2">
            <BookOpen className="w-4 h-4 text-[#6691ff]" />
            <h2 className="text-sm font-semibold text-white">After Effects 脚本安装指引</h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-[#8e8ea0] hover:text-white cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4">
          {/* OS Switcher */}
          <div className="flex items-center justify-between">
            <span className="text-[#a0a0b4]">选择你的操作系统：</span>
            <div className="inline-flex rounded-md border border-[#30303e] bg-[#121217] p-0.5">
              <button
                type="button"
                onClick={() => setOs('windows')}
                className={`inline-flex items-center gap-1 px-3 py-1 rounded text-[11px] cursor-pointer ${
                  os === 'windows' ? 'bg-[#2a3350] text-white font-medium' : 'text-[#8e8ea2]'
                }`}
              >
                <Monitor className="w-3 h-3" />
                Windows
              </button>
              <button
                type="button"
                onClick={() => setOs('macos')}
                className={`inline-flex items-center gap-1 px-3 py-1 rounded text-[11px] cursor-pointer ${
                  os === 'macos' ? 'bg-[#2a3350] text-white font-medium' : 'text-[#8e8ea2]'
                }`}
              >
                macOS
              </button>
            </div>
          </div>

          {/* Target Directory Cards */}
          <div className="space-y-2.5">
            <div
              className={`rounded-lg border p-3 space-y-1.5 ${
                isPanel
                  ? 'border-[#4f7cff]/60 bg-[#1e2336]'
                  : 'border-[#2c2c38] bg-[#14141a]'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium text-[#e6e6f0] inline-flex items-center gap-1.5">
                  <FolderOpen className="w-3.5 h-3.5 text-[#7ea1ff]" />
                  ScriptUI 可停靠面板目录 {isPanel ? '（推荐此脚本放入）' : ''}
                </span>
                <button
                  type="button"
                  onClick={() => void copyPath('panels', PATHS[os].panels)}
                  className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#262a3c] hover:bg-[#333b56] text-[11px] text-[#a7c2ff] cursor-pointer"
                >
                  {copiedKey === 'panels' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                  {copiedKey === 'panels' ? '已复制' : '复制路径'}
                </button>
              </div>
              <code className="block font-mono text-[11px] text-[#cfd8f4] bg-[#0f0f13] px-2.5 py-1.5 rounded overflow-x-auto whitespace-nowrap">
                {PATHS[os].panels}
              </code>
              <p className="text-[11px] text-[#8d8da2]">
                放入后重启 AE，在顶部菜单 <strong>窗口 (Window)</strong> 最下方即可打开停靠面板。
              </p>
            </div>

            <div
              className={`rounded-lg border p-3 space-y-1.5 ${
                !isPanel
                  ? 'border-[#4f7cff]/60 bg-[#1e2336]'
                  : 'border-[#2c2c38] bg-[#14141a]'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium text-[#e6e6f0] inline-flex items-center gap-1.5">
                  <FolderOpen className="w-3.5 h-3.5 text-emerald-400" />
                  常规一次性脚本目录 {!isPanel ? '（推荐此脚本放入）' : ''}
                </span>
                <button
                  type="button"
                  onClick={() => void copyPath('scripts', PATHS[os].scripts)}
                  className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#262a3c] hover:bg-[#333b56] text-[11px] text-[#a7c2ff] cursor-pointer"
                >
                  {copiedKey === 'scripts' ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                  {copiedKey === 'scripts' ? '已复制' : '复制路径'}
                </button>
              </div>
              <code className="block font-mono text-[11px] text-[#cfd8f4] bg-[#0f0f13] px-2.5 py-1.5 rounded overflow-x-auto whitespace-nowrap">
                {PATHS[os].scripts}
              </code>
              <p className="text-[11px] text-[#8d8da2]">
                在 AE 中点击 <strong>文件 → 脚本 → 运行脚本文件...</strong> 即可直接运行（也可放任意目录直接运行）。
              </p>
            </div>
          </div>

          {/* Script-specific Notices */}
          <div className="rounded-lg border border-[#2c2c38] bg-[#14141a] p-3 space-y-1.5 text-[11px] text-[#b8b8ca]">
            <p className="font-semibold text-[#e6e6f0]">当前脚本（{script.filename}）使用提示：</p>
            <ul className="list-disc list-inside space-y-1">
              {isBundle && (
                <li className="text-violet-200">
                  此作品为<strong>多文件脚本包</strong>：下载 `.zip` 后请将全部文件解压到<strong>同一个文件夹</strong>，不要单独移动 `.jsx`（否则找不到配套 `.js` 或封面素材）。
                </li>
              )}
              {needsWritePerm && (
                <li className="text-amber-200">
                  需在 AE 中开启权限：<strong>编辑 → 首选项 → 脚本和表达式 → 勾选「允许脚本写入文件和访问网络」</strong>。
                </li>
              )}
              {script.staticReport.requirements
                .filter((req) => !(needsWritePerm && req.includes('允许脚本写入')))
                .map((req, i) => (
                  <li key={i}>{req}</li>
                ))}
              <li>若你的 AE 不是 2024 版，请将路径中的 `2024` 替换为本机对应版本号。</li>
            </ul>
          </div>

          {tier === 'malicious' && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 p-3 flex items-start gap-2 text-[11px] text-rose-200">
              <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
              <span>警告：此脚本已被审毒引擎标记为高危/疑似恶意，强烈不建议在本机 After Effects 中运行！</span>
            </div>
          )}

          <div className="flex justify-end pt-1">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-1.5 rounded-md bg-[#2a3350] hover:bg-[#384770] text-white font-medium cursor-pointer"
            >
              知道了
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
