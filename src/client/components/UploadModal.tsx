import React, { useMemo, useState } from 'react';
import {
  FileCode2,
  FolderPlus,
  Package,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  Trash2,
  Upload,
  Wrench,
  X,
} from 'lucide-react';
import { scanScriptBundle } from '../../shared/static-scanner.ts';
import type { ScriptDetail, SecurityClassification } from '../../shared/types.ts';
import { TurnstileWidget } from './TurnstileWidget.tsx';

interface UploadModalProps {
  open: boolean;
  turnstileSiteKey: string;
  onClose: () => void;
  onUploaded: (script: ScriptDetail, manageToken?: string) => void;
}

interface PendingCompanion {
  name: string;
  content: string;
  encoding: 'utf8' | 'base64';
  mimeType: string;
  byteSize: number;
  isJs: boolean;
}

const MAX_ENTRY_SCRIPT_BYTES = 1024 * 1024;
const MAX_BUNDLE_TOTAL_BYTES = 12 * 1024 * 1024;
const MAX_COMPANION_TEXT_BYTES = 10 * 1024 * 1024;
const MAX_COMPANION_BINARY_BYTES = Math.floor((10 * 1024 * 1024) / 4) * 3;
const MAX_COMPANIONS_COUNT = 10;

function readFileAsBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const res = typeof reader.result === 'string' ? reader.result : '';
      resolve(res.includes(',') ? res.split(',').pop() || '' : res);
    };
    reader.onerror = () => reject(new Error('读取二进制文件失败'));
    reader.readAsDataURL(file);
  });
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

const PREVIEW_BADGE: Record<
  SecurityClassification,
  { box: string; title: string; icon: React.ReactNode }
> = {
  safe: {
    box: 'border-emerald-500/30 bg-emerald-500/5 text-emerald-200',
    title: '🟢 纯安全脚本',
    icon: <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />,
  },
  privileged: {
    box: 'border-amber-500/35 bg-amber-500/10 text-amber-100',
    title: '🟡 高权限本地工具（将正常发布并向下载者透明标注权限）',
    icon: <Wrench className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />,
  },
  suspicious: {
    box: 'border-orange-500/35 bg-orange-500/10 text-orange-100',
    title: '🟠 含敏感特征（上传后需复核）',
    icon: <ShieldQuestion className="w-4 h-4 text-orange-400 shrink-0 mt-0.5" />,
  },
  malicious: {
    box: 'border-rose-500/40 bg-rose-500/10 text-rose-200',
    title: '🔴 检测到高危/恶意特征（上传后将被隔离标红）',
    icon: <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />,
  },
};

export const UploadModal: React.FC<UploadModalProps> = ({
  open,
  turnstileSiteKey,
  onClose,
  onUploaded,
}) => {
  const [title, setTitle] = useState('');
  const [author, setAuthor] = useState('');
  const [description, setDescription] = useState('');
  const [filename, setFilename] = useState('MyScript.jsx');
  const [source, setSource] = useState('');
  const [companions, setCompanions] = useState<PendingCompanion[]>([]);
  const [turnstileToken, setTurnstileToken] = useState('');
  const [turnstileResetKey, setTurnstileResetKey] = useState(0);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const previewScan = useMemo(() => {
    if (!source.trim()) return null;
    const jsCompanions = companions
      .filter((c) => c.isJs && c.encoding === 'utf8')
      .map((c) => ({ name: c.name, source: c.content }));
    return scanScriptBundle(source, filename || 'script.jsx', jsCompanions);
  }, [source, filename, companions]);

  if (!open) return null;

  const ingestFiles = async (fileList: FileList | File[] | null, forceCompanionOnly = false) => {
    const files = fileList ? Array.from(fileList) : [];
    if (files.length === 0) return;
    setError(null);

    try {
      const encoder = new TextEncoder();
      let nextSource = source;
      let nextFilename = filename;
      let nextTitle = title;
      let entryByteSize = nextSource ? encoder.encode(nextSource).byteLength : 0;
      const projectedCompanions = new Map<string, number>(
        companions.map((c) => [c.name, c.byteSize]),
      );
      const addedCompanions: PendingCompanion[] = [];

      const getProjectedTotalBytes = () => {
        let sum = entryByteSize;
        for (const sz of projectedCompanions.values()) sum += sz;
        return sum;
      };

      for (const file of files) {
        const isEntryCandidate = !forceCompanionOnly && /\.(jsx|jsxbin)$/i.test(file.name);
        if (isEntryCandidate && (!nextSource.trim() || files.length === 1)) {
          if (file.size > MAX_ENTRY_SCRIPT_BYTES) {
            setError(
              `主脚本 ${file.name} 体积不能超过 1 MB（当前 ${(file.size / (1024 * 1024)).toFixed(2)} MB）。`,
            );
            return;
          }
          const prevEntrySize = entryByteSize;
          entryByteSize = file.size;
          if (getProjectedTotalBytes() > MAX_BUNDLE_TOTAL_BYTES) {
            entryByteSize = prevEntrySize;
            setError('脚本包总大小不能超过 12 MB，请删减大文件后重试。');
            return;
          }
          nextFilename = file.name;
          if (!nextTitle) nextTitle = file.name.replace(/\.(jsx|jsxbin|js)$/i, '');
          nextSource = await file.text();
        } else {
          const isText = /\.(js|mjs|cjs|jsx|json|lrc|srt|txt|md|css|html)$/i.test(file.name);
          const isJs = /\.(js|mjs|cjs|jsx)$/i.test(file.name);
          const maxSingleCompBytes = isText ? MAX_COMPANION_TEXT_BYTES : MAX_COMPANION_BINARY_BYTES;
          if (file.size > maxSingleCompBytes) {
            setError(
              isText
                ? `文本附属文件 ${file.name} 体积不能超过 10 MB（当前 ${(file.size / (1024 * 1024)).toFixed(2)} MB）。`
                : `二进制附属文件 ${file.name} 体积不能超过 7.5 MB（Base64 编码上限 10 MB，当前 ${(file.size / (1024 * 1024)).toFixed(2)} MB）。`,
            );
            return;
          }
          const isNewCompanion = !projectedCompanions.has(file.name);
          if (isNewCompanion && projectedCompanions.size >= MAX_COMPANIONS_COUNT) {
            setError(`附属文件最多支持 ${MAX_COMPANIONS_COUNT} 个，请先移除部分文件再添加。`);
            return;
          }
          const prevCompSize = projectedCompanions.get(file.name);
          projectedCompanions.set(file.name, file.size);
          if (getProjectedTotalBytes() > MAX_BUNDLE_TOTAL_BYTES) {
            if (prevCompSize === undefined) projectedCompanions.delete(file.name);
            else projectedCompanions.set(file.name, prevCompSize);
            setError('脚本包总大小不能超过 12 MB，请删减大文件后重试。');
            return;
          }

          if (isText) {
            const text = await file.text();
            if (encoder.encode(text).byteLength > MAX_COMPANION_TEXT_BYTES) {
              setError(`文本附属文件 ${file.name} UTF-8 体积不能超过 10 MB。`);
              return;
            }
            addedCompanions.push({
              name: file.name,
              content: text,
              encoding: 'utf8',
              mimeType:
                file.type || (isJs ? 'text/javascript; charset=utf-8' : 'text/plain; charset=utf-8'),
              byteSize: file.size,
              isJs,
            });
          } else {
            const b64 = await readFileAsBase64(file);
            if (b64.length > MAX_COMPANION_TEXT_BYTES) {
              setError(`二进制附属文件 ${file.name} Base64 编码后超过 10 MB 上限。`);
              return;
            }
            addedCompanions.push({
              name: file.name,
              content: b64,
              encoding: 'base64',
              mimeType: file.type || 'application/octet-stream',
              byteSize: file.size,
              isJs: false,
            });
          }
        }
      }

      setFilename(nextFilename);
      setTitle(nextTitle);
      setSource(nextSource);

      if (addedCompanions.length > 0) {
        setCompanions((prev) => {
          const map = new Map<string, PendingCompanion>();
          for (const p of prev) map.set(p.name, p);
          for (const a of addedCompanions) map.set(a.name, a);
          return Array.from(map.values()).slice(0, 10);
        });
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '读取上传文件失败，请重试。');
    }
  };

  const removeCompanion = (name: string) => {
    setCompanions((prev) => prev.filter((c) => c.name !== name));
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim() || !source.trim()) {
      setError('请填写脚本名称并提供主 .jsx 脚本源码。');
      return;
    }
    const entryBytes = new TextEncoder().encode(source).byteLength;
    if (entryBytes > MAX_ENTRY_SCRIPT_BYTES) {
      setError(
        `主脚本 UTF-8 体积不能超过 1 MB（当前 ${(entryBytes / (1024 * 1024)).toFixed(2)} MB）。`,
      );
      return;
    }
    const totalBundleBytes =
      entryBytes + companions.reduce((sum, item) => sum + item.byteSize, 0);
    if (totalBundleBytes > MAX_BUNDLE_TOTAL_BYTES) {
      setError('脚本包总大小不能超过 12 MB，请删减大文件后重试。');
      return;
    }
    if (turnstileSiteKey && !turnstileToken) {
      setError('请先完成 Cloudflare Turnstile 人机验证。');
      return;
    }

    setSubmitting(true);
    setError(null);

    try {
      const res = await fetch('/api/scripts', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title: title.trim(),
          author: author.trim() || 'Anonymous',
          description: description.trim(),
          filename: filename.trim() || 'script.jsx',
          source,
          companions: companions.map(({ name, content, encoding, mimeType }) => ({
            name,
            content,
            encoding,
            mimeType,
          })),
          turnstileToken: turnstileToken || undefined,
        }),
      });

      const data = (await res.json().catch(() => ({}))) as {
        script?: ScriptDetail;
        manageToken?: string;
        error?: string;
      };
      if (!res.ok || !data.script) {
        throw new Error(data.error || `上传失败 (${res.status})`);
      }

      onUploaded(data.script, data.manageToken);
      setTitle('');
      setAuthor('');
      setDescription('');
      setFilename('MyScript.jsx');
      setSource('');
      setCompanions([]);
      setTurnstileToken('');
      setTurnstileResetKey((k) => k + 1);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : '上传请求失败');
      setTurnstileToken('');
      setTurnstileResetKey((k) => k + 1);
    } finally {
      setSubmitting(false);
    }
  };

  const badge = previewScan ? PREVIEW_BADGE[previewScan.classification] : null;

  return (
    <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs flex items-center justify-center p-4">
      <div className="w-full max-w-2xl rounded-xl border border-[#343440] bg-[#1b1b21] shadow-2xl overflow-hidden flex flex-col max-h-[90vh]">
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-[#2b2b36] bg-[#16161b]">
          <div className="flex items-center gap-2">
            <Upload className="w-4 h-4 text-[#6691ff]" />
            <h2 className="text-sm font-semibold text-white">
              公开投稿 AE 脚本 / 多文件脚本包（联合静态扫描 + Workers AI 审毒）
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-[#8e8ea0] hover:text-white transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-5 space-y-4 overflow-y-auto text-xs">
          {/* Multi-file Picker */}
          <label className="flex items-center justify-between gap-3 rounded-lg border border-dashed border-[#3b3b4a] hover:border-[#5582ff] bg-[#141419] px-4 py-3 cursor-pointer transition-colors">
            <div className="flex items-center gap-3">
              <FileCode2 className="w-5 h-5 text-[#6691ff]" />
              <div>
                <p className="font-medium text-[#e4e4ee]">
                  点击选择主 .jsx（支持同时多选配套 .js / 封面图 / 特效短片 .mp4/.webm / .lrc / .ffx）
                </p>
                <p className="text-[11px] text-[#7c7c8e]">
                  例如同时勾选主脚本、配套 Node .js 以及特效短片视频或封面图，将打包托管并联合审毒（总包上限 12MB）
                </p>
              </div>
            </div>
            <span className="px-2.5 py-1 rounded bg-[#272a38] text-[#a7c1ff] font-medium shrink-0">
              选择文件
            </span>
            <input
              type="file"
              multiple
              accept=".jsx,.js,.mjs,.cjs,.jsxbin,.png,.jpg,.jpeg,.webp,.mp4,.webm,.mov,.m4v,.lrc,.srt,.json,.ffx,.txt"
              onChange={(e) => {
                const picked = e.target.files ? Array.from(e.target.files) : [];
                e.target.value = '';
                void ingestFiles(picked, false);
              }}
              className="hidden"
            />
          </label>

          {/* Companion Files Section */}
          <div className="rounded-lg border border-[#2a2a36] bg-[#141419] p-3 space-y-2">
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-[#c8c8d8]">
                <Package className="w-3.5 h-3.5 text-[#6691ff]" />
                附属配套文件 ({companions.length}/10)
              </span>
              <label className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#232635] hover:bg-[#2d3247] text-[11px] text-[#9ebaff] cursor-pointer">
                <FolderPlus className="w-3 h-3" />
                添加配套 .js / 素材
                <input
                  type="file"
                  multiple
                  accept=".js,.mjs,.cjs,.png,.jpg,.jpeg,.webp,.mp4,.webm,.mov,.m4v,.lrc,.srt,.json,.ffx,.txt"
                  onChange={(e) => {
                    const picked = e.target.files ? Array.from(e.target.files) : [];
                    e.target.value = '';
                    void ingestFiles(picked, true);
                  }}
                  className="hidden"
                />
              </label>
            </div>

            {companions.length === 0 ? (
              <p className="text-[11px] text-[#76768a]">
                单文件 .jsx 可留空；若脚本依赖同目录的 Node 辅助脚本（如 <code className="text-[#9cb8ff]">spectrum_bake.js</code>）或默认封面图，请在此一并附上，下载时会自动打成 .zip 包。
              </p>
            ) : (
              <div className="flex flex-wrap gap-2">
                {companions.map((c) => (
                  <div
                    key={c.name}
                    className="inline-flex items-center gap-2 rounded-md border border-[#323446] bg-[#1d1e28] px-2.5 py-1 text-[11px]"
                  >
                    <span
                      className={`px-1 rounded text-[9px] font-mono ${
                        c.isJs
                          ? 'bg-amber-500/20 text-amber-300'
                          : /\.(mp4|webm|mov|m4v)$/i.test(c.name)
                            ? 'bg-cyan-500/20 text-cyan-200'
                            : 'bg-sky-500/20 text-sky-300'
                      }`}
                    >
                      {c.isJs ? 'JS' : /\.(mp4|webm|mov|m4v)$/i.test(c.name) ? 'VIDEO' : 'ASSET'}
                    </span>
                    <span className="text-[#e2e2ee] font-mono">{c.name}</span>
                    <span className="text-[#7e7e92]">{formatBytes(c.byteSize)}</span>
                    <button
                      type="button"
                      onClick={() => removeCompanion(c.name)}
                      className="text-[#88889c] hover:text-rose-400 cursor-pointer"
                      title="移除"
                    >
                      <Trash2 className="w-3 h-3" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-[11px] text-[#a0a0b4] mb-1">脚本名称 *</label>
              <input
                type="text"
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="例如：慢慢喜欢你 · 黑胶音乐可视化模板"
                className="w-full rounded-md bg-[#121216] border border-[#343442] px-3 py-2 text-xs text-white focus:outline-none focus:border-[#4f7cff]"
              />
            </div>
            <div>
              <label className="block text-[11px] text-[#a0a0b4] mb-1">署名（可选，默认 Anonymous）</label>
              <input
                type="text"
                value={author}
                onChange={(e) => setAuthor(e.target.value)}
                placeholder="你的昵称"
                className="w-full rounded-md bg-[#121216] border border-[#343442] px-3 py-2 text-xs text-white focus:outline-none focus:border-[#4f7cff]"
              />
            </div>
          </div>

          <div>
            <label className="block text-[11px] text-[#a0a0b4] mb-1">简短说明（留空将由 Workers AI 自动生成）</label>
            <input
              type="text"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="脚本功能、所需依赖（如 Node.js）或 AE 版本说明"
              className="w-full rounded-md bg-[#121216] border border-[#343442] px-3 py-2 text-xs text-white focus:outline-none focus:border-[#4f7cff]"
            />
          </div>

          <div>
            <div className="flex items-center justify-between mb-1">
              <label className="text-[11px] text-[#a0a0b4]">主 ExtendScript 源码 (.jsx) *</label>
              <span className="font-mono text-[10px] text-[#7a7a8e]">{filename}</span>
            </div>
            <textarea
              required
              rows={7}
              value={source}
              onChange={(e) => setSource(e.target.value)}
              placeholder='// 粘贴主 .jsx 脚本代码，或通过上方文件选择器导入'
              className="w-full rounded-md bg-[#101014] border border-[#343442] p-3 font-mono text-[11px] text-[#dfe3f2] focus:outline-none focus:border-[#4f7cff]"
            />
          </div>

          {/* Instant Client-side Joint AST Pre-scan */}
          {previewScan && badge && (
            <div className={`rounded-lg border p-3 flex items-start gap-2.5 ${badge.box}`}>
              {badge.icon}
              <div className="space-y-1 text-[11px]">
                <p className="font-semibold">
                  联合预检（已扫 {previewScan.scannedFiles.length} 个代码文件）：{badge.title}
                </p>
                {previewScan.requirements.length > 0 && (
                  <p className="opacity-90">
                    运行环境要求：{previewScan.requirements.join(' · ')}
                  </p>
                )}
                {previewScan.findings.length > 0 && (
                  <p className="opacity-85">
                    命中 {previewScan.findings.length} 项权限特征（例如 [{previewScan.findings[0].file}] {previewScan.findings[0].title}）
                  </p>
                )}
              </div>
            </div>
          )}

          {/* Cloudflare Turnstile & Rate Limit Notice */}
          <TurnstileWidget
            siteKey={turnstileSiteKey}
            resetKey={turnstileResetKey}
            onToken={setTurnstileToken}
          />

          {error && (
            <div className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-rose-300">
              {error}
            </div>
          )}

          <div className="flex items-center justify-end gap-2 pt-2 border-t border-[#282832]">
            <button
              type="button"
              onClick={onClose}
              className="px-3.5 py-2 rounded-md border border-[#343440] text-[#b8b8c8] hover:text-white cursor-pointer"
            >
              取消
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="px-4 py-2 rounded-md bg-[#4f7cff] hover:bg-[#3f6ef7] text-white font-medium disabled:opacity-50 cursor-pointer"
            >
              {submitting
                ? '正在打包入库并联合 AI 审毒...'
                : companions.length > 0
                  ? `保存脚本包 (${companions.length + 1} 个文件)`
                  : '保存并提交审核'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
