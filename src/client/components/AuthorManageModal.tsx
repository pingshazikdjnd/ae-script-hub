import React, { useEffect, useRef, useState } from 'react';
import { KeyRound, Save, Trash2, Upload, X } from 'lucide-react';
import type { ScriptDetail } from '../../shared/types.ts';

interface AuthorManageModalProps {
  open: boolean;
  script: ScriptDetail;
  currentEditorSource: string;
  onClose: () => void;
  onUpdated: (script: ScriptDetail) => void;
  onDeleted: (deletedId: string) => void;
}

const STORAGE_KEY = 'aesh_manage_tokens';
const MAX_REPLACEMENT_FILE_BYTES = 1024 * 1024;

export function saveLocalManageToken(scriptId: string, token: string): void {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    const map = raw ? (JSON.parse(raw) as Record<string, string>) : {};
    map[scriptId] = token;
    localStorage.setItem(STORAGE_KEY, JSON.stringify(map));
  } catch {
    // Ignore storage quota errors
  }
}

export function getLocalManageToken(scriptId: string): string {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    const map = raw ? (JSON.parse(raw) as Record<string, string>) : {};
    return map[scriptId] || '';
  } catch {
    return '';
  }
}

export const AuthorManageModal: React.FC<AuthorManageModalProps> = ({
  open,
  script,
  currentEditorSource,
  onClose,
  onUpdated,
  onDeleted,
}) => {
  const [token, setToken] = useState('');
  const [title, setTitle] = useState(script.title);
  const [description, setDescription] = useState(script.description);
  const [updateCode, setUpdateCode] = useState(false);
  const [newSource, setNewSource] = useState(currentEditorSource);
  const [versionLabel, setVersionLabel] = useState('');
  const [changelog, setChangelog] = useState('');
  const [busy, setBusy] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const prevOpenRef = useRef(false);
  const prevScriptIdRef = useRef<string | null>(null);

  useEffect(() => {
    if (!open) {
      prevOpenRef.current = false;
      prevScriptIdRef.current = null;
      return;
    }
    if (prevOpenRef.current && prevScriptIdRef.current === script.id) {
      return;
    }
    prevOpenRef.current = true;
    prevScriptIdRef.current = script.id;
    setToken(getLocalManageToken(script.id));
    setTitle(script.title);
    setDescription(script.description);
    setNewSource(currentEditorSource);
    setUpdateCode(false);
    setVersionLabel('');
    setChangelog('');
    setConfirmDelete(false);
    setError(null);
  }, [open, script.id, script.title, script.description, currentEditorSource]);

  if (!open) return null;

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!token.trim()) {
      setError('请输入上传时获得的作者管理口令（aesh_...）。');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const payload: {
        title: string;
        description: string;
        source?: string;
        versionLabel?: string;
        changelog?: string;
      } = {
        title: title.trim(),
        description: description.trim(),
      };
      if (updateCode) {
        const sourceBytes = new TextEncoder().encode(newSource).byteLength;
        if (sourceBytes > MAX_REPLACEMENT_FILE_BYTES) {
          setError(
            `主脚本 UTF-8 体积不能超过 1 MB（当前 ${(sourceBytes / (1024 * 1024)).toFixed(2)} MB）。`,
          );
          setBusy(false);
          return;
        }
        payload.source = newSource;
        if (versionLabel.trim()) payload.versionLabel = versionLabel.trim();
        if (changelog.trim()) payload.changelog = changelog.trim();
      }

      const res = await fetch(`/api/scripts/${encodeURIComponent(script.id)}`, {
        method: 'PATCH',
        headers: {
          'Content-Type': 'application/json',
          'X-Manage-Token': token.trim(),
        },
        body: JSON.stringify(payload),
      });
      const data = (await res.json().catch(() => ({}))) as { script?: ScriptDetail; error?: string };
      if (!res.ok || !data.script) throw new Error(data.error || '更新失败');

      saveLocalManageToken(script.id, token.trim());
      onUpdated(data.script);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : '更新请求失败');
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async () => {
    if (!token.trim()) {
      setError('请先输入作者管理口令。');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`/api/scripts/${encodeURIComponent(script.id)}`, {
        method: 'DELETE',
        headers: { 'X-Manage-Token': token.trim() },
      });
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      if (!res.ok) throw new Error(data.error || '删除失败');
      onDeleted(script.id);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : '删除请求失败');
    } finally {
      setBusy(false);
    }
  };

  const handlePickReplacementFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    e.target.value = '';
    if (!f) return;
    if (f.size > MAX_REPLACEMENT_FILE_BYTES) {
      setError(`替换脚本文件体积不能超过 1 MB（当前 ${(f.size / (1024 * 1024)).toFixed(2)} MB）。`);
      return;
    }
    setError(null);
    try {
      const text = await f.text();
      if (new TextEncoder().encode(text).byteLength > MAX_REPLACEMENT_FILE_BYTES) {
        setError('替换脚本文件 UTF-8 体积不能超过 1 MB。');
        return;
      }
      setNewSource(text);
      setUpdateCode(true);
    } catch {
      setError('读取替换脚本文件失败，请重试。');
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-xs flex items-center justify-center p-4">
      <div className="w-full max-w-lg rounded-xl border border-[#343442] bg-[#1b1b21] shadow-2xl overflow-hidden text-xs">
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-[#2b2b36] bg-[#16161b]">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-[#6691ff]" />
            <h2 className="text-sm font-semibold text-white">作者口令管理（更新版本 / 删除）</h2>
          </div>
          <button type="button" onClick={onClose} className="text-[#8e8ea0] hover:text-white cursor-pointer">
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSave} className="p-5 space-y-4">
          <div>
            <label className="block text-[11px] text-[#a0a0b4] mb-1">
              作者管理口令（Manage Token）*
            </label>
            <input
              type="password"
              required
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="aesh_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
              className="w-full rounded-md bg-[#111116] border border-[#343442] px-3 py-2 font-mono text-xs text-white focus:outline-none focus:border-[#4f7cff]"
            />
            <p className="text-[10px] text-[#78788c] mt-1">
              同一浏览器上传的脚本会自动回填口令；服务端仅保存 SHA-256 哈希，不保存明文。
            </p>
          </div>

          <div>
            <label className="block text-[11px] text-[#a0a0b4] mb-1">脚本名称</label>
            <input
              type="text"
              required
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              className="w-full rounded-md bg-[#111116] border border-[#343442] px-3 py-2 text-xs text-white focus:outline-none focus:border-[#4f7cff]"
            />
          </div>

          <div>
            <label className="block text-[11px] text-[#a0a0b4] mb-1">简短说明</label>
            <input
              type="text"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              className="w-full rounded-md bg-[#111116] border border-[#343442] px-3 py-2 text-xs text-white focus:outline-none focus:border-[#4f7cff]"
            />
          </div>

          <div className="rounded-lg border border-[#2b2b38] bg-[#14141a] p-3 space-y-2">
            <div className="flex items-center justify-between">
              <label className="inline-flex items-center gap-2 text-[#d4d4e0] cursor-pointer">
                <input
                  type="checkbox"
                  checked={updateCode}
                  onChange={(e) => setUpdateCode(e.target.checked)}
                  className="accent-[#4f7cff]"
                />
                <span>同时用编辑器/新文件覆盖主 .jsx 源码（自动重新审毒）</span>
              </label>
              <label className="inline-flex items-center gap-1 px-2 py-1 rounded bg-[#232635] hover:bg-[#2d3247] text-[11px] text-[#9ebaff] cursor-pointer">
                <Upload className="w-3 h-3" />
                选新 .jsx
                <input type="file" accept=".jsx,.js" onChange={(e) => void handlePickReplacementFile(e)} className="hidden" />
              </label>
            </div>
            {updateCode && (
              <div className="space-y-2 pt-1">
                <p className="text-[11px] text-[#88889e]">
                  将提交 {newSource.split(/\r?\n/).length} 行新代码至 R2，自动生成新版本快照并重新审毒。
                </p>
                <div className="grid grid-cols-3 gap-2">
                  <input
                    type="text"
                    maxLength={32}
                    value={versionLabel}
                    onChange={(e) => setVersionLabel(e.target.value)}
                    placeholder="版本号 (如 v1.1)"
                    className="rounded bg-[#111116] border border-[#343442] px-2.5 py-1.5 text-[11px] text-white font-mono focus:outline-none focus:border-[#4f7cff]"
                  />
                  <input
                    type="text"
                    maxLength={400}
                    value={changelog}
                    onChange={(e) => setChangelog(e.target.value)}
                    placeholder="本次更新日志（选填）"
                    className="col-span-2 rounded bg-[#111116] border border-[#343442] px-2.5 py-1.5 text-[11px] text-white focus:outline-none focus:border-[#4f7cff]"
                  />
                </div>
              </div>
            )}
          </div>

          {error && (
            <div className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-rose-300">
              {error}
            </div>
          )}

          <div className="flex items-center justify-between pt-2 border-t border-[#282834]">
            {!confirmDelete ? (
              <button
                type="button"
                onClick={() => setConfirmDelete(true)}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md border border-rose-500/35 text-rose-300 hover:bg-rose-500/10 cursor-pointer"
              >
                <Trash2 className="w-3.5 h-3.5" />
                删除投稿
              </button>
            ) : (
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleDelete()}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-md bg-rose-600 hover:bg-rose-500 text-white font-medium cursor-pointer disabled:opacity-50"
              >
                <Trash2 className="w-3.5 h-3.5" />
                确认彻底删除
              </button>
            )}

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={onClose}
                className="px-3 py-2 rounded-md border border-[#343440] text-[#b8b8c8] hover:text-white cursor-pointer"
              >
                取消
              </button>
              <button
                type="submit"
                disabled={busy}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md bg-[#4f7cff] hover:bg-[#3f6ef7] text-white font-medium disabled:opacity-50 cursor-pointer"
              >
                <Save className="w-3.5 h-3.5" />
                {busy ? '保存中...' : '保存修改'}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
};
