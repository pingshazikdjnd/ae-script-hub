import React, { useState } from 'react';
import type { ScriptUINode, UIEventPayload } from '../../shared/types.ts';

interface ScriptUIRendererProps {
  root: ScriptUINode | null;
  onEvent: (ev: UIEventPayload) => void;
}

function NodeView({
  node,
  onEvent,
}: {
  node: ScriptUINode;
  onEvent: (ev: UIEventPayload) => void;
}) {
  const [activeTab, setActiveTab] = useState(0);

  if (!node.visible) return null;

  const isRow = node.orientation === 'row';
  const containerClass = isRow
    ? 'flex flex-row flex-wrap items-center gap-2'
    : 'flex flex-col items-stretch gap-2';

  switch (node.type) {
    case 'window':
      return (
        <div className="w-full rounded-md border border-[#3a3a45] bg-[#232329] shadow-xl overflow-hidden text-xs text-[#e2e2e8]">
          <div className="flex items-center justify-between px-3 py-1.5 bg-[#1b1b20] border-b border-[#34343f]">
            <div className="flex items-center gap-2">
              <span className="inline-block w-2 h-2 rounded-full bg-[#4f7cff]" />
              <span className="font-medium tracking-wide text-[#d4d4dc]">
                {node.title || node.text || 'ScriptUI Panel'}
              </span>
            </div>
            <span className="text-[10px] uppercase tracking-wider text-[#7c7c8c]">AE Panel Sim</span>
          </div>
          <div className={`p-3 ${containerClass}`}>
            {node.children.map((child) => (
              <NodeView key={child.id} node={child} onEvent={onEvent} />
            ))}
          </div>
        </div>
      );

    case 'panel':
      return (
        <fieldset className="rounded border border-[#3a3a46] bg-[#1e1e24]/80 px-3 pb-3 pt-1.5">
          {(node.text || node.title) && (
            <legend className="px-1.5 text-[11px] font-medium text-[#9aa4b8]">
              {node.text || node.title}
            </legend>
          )}
          <div className={containerClass}>
            {node.children.map((child) => (
              <NodeView key={child.id} node={child} onEvent={onEvent} />
            ))}
          </div>
        </fieldset>
      );

    case 'tabbedpanel': {
      const tabs = node.children.filter((c) => c.type === 'tab');
      const safeActiveTab = activeTab >= 0 && activeTab < tabs.length ? activeTab : 0;
      const current = tabs[safeActiveTab];
      return (
        <div className="rounded border border-[#3a3a46] bg-[#1e1e24]">
          <div className="flex border-b border-[#34343f] bg-[#19191f]">
            {tabs.map((tab, idx) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(idx)}
                className={`px-3 py-1.5 text-[11px] font-medium transition-colors ${
                  idx === safeActiveTab
                    ? 'bg-[#25252d] text-[#6691ff] border-b-2 border-[#4f7cff]'
                    : 'text-[#8e8e9e] hover:text-[#d4d4dc]'
                }`}
              >
                {tab.text || `Tab ${idx + 1}`}
              </button>
            ))}
          </div>
          {current && (
            <div className="p-3 flex flex-col gap-2">
              {current.children.map((child) => (
                <NodeView key={child.id} node={child} onEvent={onEvent} />
              ))}
            </div>
          )}
        </div>
      );
    }

    case 'tab':
    case 'group':
      return (
        <div className={containerClass}>
          {node.children.map((child) => (
            <NodeView key={child.id} node={child} onEvent={onEvent} />
          ))}
        </div>
      );

    case 'statictext':
      return (
        <span className="text-[11px] text-[#b8b8c6] leading-snug shrink-0">
          {node.text}
        </span>
      );

    case 'edittext':
      return node.multiline ? (
        <textarea
          disabled={!node.enabled}
          value={String(node.text ?? '')}
          onChange={(e) => onEvent({ type: 'change', nodeId: node.id, value: e.target.value })}
          rows={3}
          className="flex-1 min-w-[120px] rounded bg-[#141418] border border-[#3c3c48] px-2 py-1 text-xs text-[#f0f0f5] focus:outline-none focus:border-[#4f7cff]"
        />
      ) : (
        <input
          type="text"
          disabled={!node.enabled}
          value={String(node.text ?? '')}
          onChange={(e) => onEvent({ type: 'change', nodeId: node.id, value: e.target.value })}
          className="flex-1 min-w-[120px] rounded bg-[#141418] border border-[#3c3c48] px-2 py-1 text-xs text-[#f0f0f5] focus:outline-none focus:border-[#4f7cff]"
        />
      );

    case 'button':
      return (
        <button
          type="button"
          disabled={!node.enabled}
          onClick={() => onEvent({ type: 'click', nodeId: node.id })}
          className="flex-1 rounded bg-[#2f3342] hover:bg-[#3d4660] active:bg-[#4f7cff] border border-[#454b62] hover:border-[#5f89ff] px-3 py-1.5 text-xs font-medium text-[#eef2ff] transition-colors cursor-pointer disabled:opacity-50"
        >
          {node.text || 'Button'}
        </button>
      );

    case 'checkbox':
      return (
        <label className="inline-flex items-center gap-2 text-[11px] text-[#d2d2dc] cursor-pointer select-none">
          <input
            type="checkbox"
            disabled={!node.enabled}
            checked={Boolean(node.value)}
            onChange={() => onEvent({ type: 'click', nodeId: node.id })}
            className="rounded border-[#484857] bg-[#141418] accent-[#4f7cff]"
          />
          <span>{node.text}</span>
        </label>
      );

    case 'radiobutton':
      return (
        <label className="inline-flex items-center gap-2 text-[11px] text-[#d2d2dc] cursor-pointer select-none">
          <input
            type="radio"
            disabled={!node.enabled}
            checked={Boolean(node.value)}
            onChange={() => onEvent({ type: 'click', nodeId: node.id })}
            className="accent-[#4f7cff]"
          />
          <span>{node.text}</span>
        </label>
      );

    case 'slider': {
      const min = node.minvalue ?? 0;
      const max = node.maxvalue ?? 100;
      const step = max - min <= 5 ? 0.1 : 1;
      const val = typeof node.value === 'number' ? node.value : Number(node.value) || min;
      return (
        <input
          type="range"
          disabled={!node.enabled}
          min={min}
          max={max}
          step={step}
          value={val}
          onChange={(e) => onEvent({ type: 'change', nodeId: node.id, value: Number(e.target.value) })}
          className="flex-1 min-w-[90px] accent-[#4f7cff] cursor-pointer"
        />
      );
    }

    case 'dropdownlist':
      return (
        <select
          disabled={!node.enabled}
          value={node.selectionIndex ?? 0}
          onChange={(e) => onEvent({ type: 'select', nodeId: node.id, index: Number(e.target.value) })}
          className="flex-1 min-w-[120px] rounded bg-[#141418] border border-[#3c3c48] px-2 py-1 text-xs text-[#f0f0f5] focus:outline-none focus:border-[#4f7cff]"
        >
          {(node.items ?? []).map((item, idx) => (
            <option key={`${node.id}-${idx}`} value={idx}>
              {item}
            </option>
          ))}
        </select>
      );

    case 'listbox':
      return (
        <div className="w-full max-h-28 overflow-y-auto rounded bg-[#141418] border border-[#3c3c48] divide-y divide-[#25252d]">
          {(node.items ?? []).map((item, idx) => (
            <button
              key={`${node.id}-${idx}`}
              type="button"
              disabled={!node.enabled}
              onClick={() => onEvent({ type: 'select', nodeId: node.id, index: idx })}
              className={`w-full text-left px-2 py-1 text-xs disabled:opacity-50 disabled:cursor-not-allowed ${
                idx === node.selectionIndex ? 'bg-[#4f7cff]/25 text-white' : 'text-[#b4b4c4] hover:bg-[#23232c]'
              }`}
            >
              {item}
            </button>
          ))}
        </div>
      );

    case 'progressbar': {
      const max = node.maxvalue || 100;
      const val = Number(node.value) || 0;
      const pct = Math.max(0, Math.min(100, (val / max) * 100));
      return (
        <div className="w-full h-2 rounded-full bg-[#141418] overflow-hidden border border-[#34343f]">
          <div className="h-full bg-[#4f7cff] transition-all" style={{ width: `${pct}%` }} />
        </div>
      );
    }

    default:
      return null;
  }
}

export const ScriptUIRenderer: React.FC<ScriptUIRendererProps> = ({ root, onEvent }) => {
  if (!root) {
    return (
      <div className="h-full flex flex-col items-center justify-center text-center p-6 text-xs text-[#7c7c8c] border border-dashed border-[#2e2e38] rounded-lg bg-[#18181d]/60">
        <p className="font-medium text-[#a4a4b4] mb-1">未检测到 ScriptUI 面板控件</p>
        <p>当脚本调用 <code className="text-[#8ab0ff]">new Window(&quot;palette&quot;, ...)</code> 或使用可停靠 <code className="text-[#8ab0ff]">Panel</code> 时，将在此处实时渲染交互界面。</p>
      </div>
    );
  }

  return (
    <div className="w-full">
      <NodeView node={root} onEvent={onEvent} />
    </div>
  );
};
