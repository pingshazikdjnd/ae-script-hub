import React, { useState } from 'react';
import { Check, Code, Copy, ExternalLink, X } from 'lucide-react';
import type { ScriptDetail } from '../../shared/types.ts';

interface EmbedCodeModalProps {
  open: boolean;
  script: ScriptDetail;
  onClose: () => void;
}

export function escapeIframeTitleAttr(raw: string): string {
  return String(raw ?? '')
    .replace(/[\r\n]+/g, ' ')
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

export function buildEmbedIframeSnippet(
  origin: string,
  scriptId: string,
  title: string,
  viewMode: 'both' | 'comp' | 'ui',
  height: number,
): string {
  const embedUrl = `${origin}/embed/${encodeURIComponent(scriptId)}?view=${viewMode}`;
  return `<iframe src="${embedUrl}" width="100%" height="${height}" style="border:1px solid #282833;border-radius:12px;background:#111116;" loading="lazy" title="${escapeIframeTitleAttr(title)} - AE Script Hub"></iframe>`;
}

export const EmbedCodeModal: React.FC<EmbedCodeModalProps> = ({ open, script, onClose }) => {
  const [viewMode, setViewMode] = useState<'both' | 'comp' | 'ui'>('both');
  const [height, setHeight] = useState(520);
  const [copied, setCopied] = useState(false);

  if (!open) return null;

  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://ae-script-hub.example';
  const embedUrl = `${origin}/embed/${encodeURIComponent(script.id)}?view=${viewMode}`;
  const iframeSnippet = buildEmbedIframeSnippet(origin, script.id, script.title, viewMode, height);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(iframeSnippet);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      window.prompt('复制外嵌代码：', iframeSnippet);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs flex items-center justify-center p-4">
      <div className="w-full max-w-xl rounded-xl border border-[#343442] bg-[#1b1b21] shadow-2xl overflow-hidden text-xs">
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-[#2b2b36] bg-[#16161b]">
          <div className="flex items-center gap-2">
            <Code className="w-4 h-4 text-[#6691ff]" />
            <h2 className="text-sm font-semibold text-white">外嵌交互式预览卡片 (/embed)</h2>
          </div>
          <button type="button" onClick={onClose} className="text-[#8e8ea0] hover:text-white cursor-pointer">
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4">
          <p className="text-[#9e9eb2]">
            将此 <code className="text-[#8fb4ff]">&lt;iframe&gt;</code> 代码粘贴到博客、Notion、文档站或作品集中，访客无需安装 AE 即可直接交互体验「{script.title}」。
          </p>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-[11px] text-[#a0a0b4] mb-1">默认视图模式</label>
              <div className="flex gap-1">
                {(
                  [
                    ['both', '双屏模式'],
                    ['comp', '仅画布'],
                    ['ui', '仅面板'],
                  ] as const
                ).map(([k, label]) => (
                  <button
                    key={k}
                    type="button"
                    onClick={() => setViewMode(k)}
                    className={`flex-1 py-1.5 rounded border text-[11px] cursor-pointer ${
                      viewMode === k
                        ? 'bg-[#2a3350] border-[#4f7cff] text-white'
                        : 'bg-[#121217] border-[#2d2d3a] text-[#9898ac] hover:text-white'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div>
              <label className="block text-[11px] text-[#a0a0b4] mb-1">高度 (px)</label>
              <input
                type="number"
                min={320}
                max={960}
                step={20}
                value={height}
                onChange={(e) => setHeight(Math.max(320, Math.min(960, Number(e.target.value) || 520)))}
                className="w-full rounded bg-[#121217] border border-[#2d2d3a] px-3 py-1.5 font-mono text-white focus:outline-none focus:border-[#4f7cff]"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <label className="block text-[11px] text-[#a0a0b4]">HTML 嵌入代码</label>
            <pre className="rounded-lg bg-[#101015] border border-[#2b2b36] p-3 font-mono text-[11px] text-[#b9d0ff] whitespace-pre-wrap break-all select-all">
              {iframeSnippet}
            </pre>
          </div>

          <div className="flex items-center justify-between pt-2 border-t border-[#282834]">
            <a
              href={embedUrl}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 text-[#8fb4ff] hover:underline"
            >
              <ExternalLink className="w-3.5 h-3.5" />
              新窗口预览 /embed/{script.id}
            </a>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={onClose}
                className="px-3 py-1.5 rounded-md border border-[#343440] text-[#b8b8c8] hover:text-white cursor-pointer"
              >
                关闭
              </button>
              <button
                type="button"
                onClick={() => void handleCopy()}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-md bg-[#4f7cff] hover:bg-[#3f6ef7] text-white font-medium cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? '已复制代码' : '复制 iframe 代码'}
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
