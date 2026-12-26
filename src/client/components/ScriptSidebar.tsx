import React from 'react';
import {
  ArrowDownWideNarrow,
  Download,
  Eye,
  Heart,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  Wrench,
} from 'lucide-react';
import type { ScriptRecord, SecurityClassification } from '../../shared/types.ts';
import { getTier } from '../utils/bundle-assets.ts';

export type SidebarFilter = 'all' | 'safe' | 'privileged' | 'ui' | 'comp' | 'bundle';
export type SidebarSort = 'newest' | 'downloads' | 'likes';

export const TierIcon: React.FC<{ tier: SecurityClassification }> = ({ tier }) => {
  switch (tier) {
    case 'safe':
      return <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />;
    case 'privileged':
      return <Wrench className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />;
    case 'suspicious':
      return <ShieldQuestion className="w-3.5 h-3.5 text-orange-400 shrink-0 mt-0.5" />;
    case 'malicious':
      return <ShieldAlert className="w-3.5 h-3.5 text-rose-400 shrink-0 mt-0.5" />;
  }
};

interface ScriptSidebarProps {
  scripts: ScriptRecord[];
  selectedId: string;
  searchQuery: string;
  filter: SidebarFilter;
  sortBy: SidebarSort;
  onSearchChange: (q: string) => void;
  onFilterChange: (f: SidebarFilter) => void;
  onSortChange: (s: SidebarSort) => void;
  onSelect: (id: string) => void;
}

const FILTER_OPTIONS: { key: SidebarFilter; label: string }[] = [
  { key: 'all', label: '全部' },
  { key: 'safe', label: '纯安全' },
  { key: 'privileged', label: '高权限' },
  { key: 'ui', label: 'ScriptUI' },
  { key: 'comp', label: '动效' },
  { key: 'bundle', label: '脚本包' },
];

export const ScriptSidebar: React.FC<ScriptSidebarProps> = ({
  scripts,
  selectedId,
  searchQuery,
  filter,
  sortBy,
  onSearchChange,
  onFilterChange,
  onSortChange,
  onSelect,
}) => {
  return (
    <aside className="w-full lg:w-76 border-b lg:border-b-0 lg:border-r border-[#262630] bg-[#16161c] flex flex-col shrink-0">
      <div className="p-3 border-b border-[#24242d] space-y-2.5">
        <div className="relative">
          <Search className="w-3.5 h-3.5 text-[#78788a] absolute left-2.5 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="搜索脚本名、文件名或标签..."
            className="w-full rounded-md bg-[#101014] border border-[#2d2d39] pl-8 pr-3 py-1.5 text-xs text-[#e2e2ea] placeholder:text-[#666678] focus:outline-none focus:border-[#4f7cff]"
          />
        </div>

        {/* Category / Risk Filter Pills */}
        <div className="flex flex-wrap gap-1">
          {FILTER_OPTIONS.map((opt) => (
            <button
              key={opt.key}
              type="button"
              onClick={() => onFilterChange(opt.key)}
              className={`px-2 py-0.5 rounded text-[10px] border transition-colors cursor-pointer ${
                filter === opt.key
                  ? 'bg-[#262f4d] border-[#4f7cff] text-white font-medium'
                  : 'bg-[#121217] border-[#292935] text-[#8e8ea4] hover:text-[#d4d4e2]'
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>

        {/* Sort Bar */}
        <div className="flex items-center justify-between text-[10px] text-[#7c7c90]">
          <span>共 {scripts.length} 个脚本</span>
          <label className="inline-flex items-center gap-1">
            <ArrowDownWideNarrow className="w-3 h-3" />
            <select
              value={sortBy}
              onChange={(e) => onSortChange(e.target.value as SidebarSort)}
              className="bg-[#121217] border border-[#292935] rounded px-1.5 py-0.5 text-[10px] text-[#c8c8d8] focus:outline-none focus:border-[#4f7cff]"
            >
              <option value="newest">最新上传</option>
              <option value="downloads">最多下载</option>
              <option value="likes">最多点赞</option>
            </select>
          </label>
        </div>
      </div>

      <div className="flex-1 overflow-y-auto p-2 space-y-1.5 max-h-60 lg:max-h-none">
        {scripts.length === 0 ? (
          <div className="p-6 text-center text-[11px] text-[#747488]">
            当前筛选条件下暂无匹配的脚本。
          </div>
        ) : (
          scripts.map((item) => {
            const selected = item.id === selectedId;
            const tier = getTier(item);
            const fileCount = item.files?.length ?? 1;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelect(item.id)}
                className={`w-full text-left rounded-lg p-2.5 border transition-all cursor-pointer ${
                  selected
                    ? 'bg-[#222536] border-[#4f7cff]/70 shadow-sm'
                    : 'bg-[#1a1a21]/60 border-transparent hover:border-[#30303d] hover:bg-[#1e1e26]'
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <span className="text-xs font-medium text-[#ececf4] line-clamp-1">
                    {item.title}
                  </span>
                  {item.status === 'auditing' ? (
                    <span className="shrink-0 text-[10px] px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 animate-pulse">
                      AI 审毒中
                    </span>
                  ) : (
                    <TierIcon tier={tier} />
                  )}
                </div>
                <p className="text-[11px] text-[#8a8a9d] line-clamp-2 mt-1 leading-relaxed">
                  {item.description || item.filename}
                </p>
                <div className="flex items-center justify-between gap-2 mt-2">
                  <div className="flex items-center flex-wrap gap-1">
                    {item.isSample && (
                      <span className="px-1.5 py-0.5 rounded bg-[#272734] text-[10px] text-[#9b9bb0]">
                        示例
                      </span>
                    )}
                    {fileCount > 1 && (
                      <span className="px-1.5 py-0.5 rounded bg-violet-500/20 text-[10px] text-violet-300">
                        包·{fileCount}
                      </span>
                    )}
                    {tier === 'privileged' && (
                      <span className="px-1.5 py-0.5 rounded bg-amber-500/15 text-[10px] text-amber-300">
                        高权限
                      </span>
                    )}
                    {item.hasScriptUI && (
                      <span className="px-1.5 py-0.5 rounded bg-[#232b42] text-[10px] text-[#8db2ff]">
                        UI
                      </span>
                    )}
                    {item.hasCompPreview && (
                      <span className="px-1.5 py-0.5 rounded bg-emerald-500/15 text-[10px] text-emerald-300">
                        动效
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-2 text-[10px] font-mono text-[#76768a] shrink-0">
                    <span className="inline-flex items-center gap-0.5" title="浏览量">
                      <Eye className="w-2.5 h-2.5" />
                      {item.viewsCount ?? 0}
                    </span>
                    <span className="inline-flex items-center gap-0.5" title="下载量">
                      <Download className="w-2.5 h-2.5" />
                      {item.downloadsCount ?? 0}
                    </span>
                    <span className="inline-flex items-center gap-0.5" title="点赞数">
                      <Heart className="w-2.5 h-2.5" />
                      {item.likesCount ?? 0}
                    </span>
                  </div>
                </div>
              </button>
            );
          })
        )}
      </div>
    </aside>
  );
};
