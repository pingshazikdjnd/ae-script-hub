import React, { useMemo, useState } from 'react';
import {
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Eye,
  EyeOff,
  Focus,
  Layers,
  RotateCcw,
  Search,
  Sparkles,
  Wand2,
} from 'lucide-react';
import type { CompIR, LayerEffectIR, LayerIR } from '../../shared/types.ts';
import { sampleNumber, sampleVec2, type ExprContext } from '../renderer/comp-renderer.ts';

interface LayerInspectorProps {
  comp: CompIR;
  currentTime: number;
  hiddenLayerIds: ReadonlySet<string>;
  soloLayerId: string | null;
  selectedLayerId: string | null;
  onToggleHidden: (layerId: string) => void;
  onToggleSolo: (layerId: string) => void;
  onSelectLayer: (layerId: string | null) => void;
  onResetVisibility: () => void;
  onSeek: (time: number) => void;
}

const LAYER_KIND_COLOR: Record<LayerIR['kind'], string> = {
  solid: 'bg-indigo-500/80',
  shape: 'bg-sky-500/80',
  text: 'bg-rose-500/80',
  null: 'bg-amber-500/80',
  audio: 'bg-emerald-500/80',
  image: 'bg-violet-500/80',
  video: 'bg-cyan-500/80',
};

const LAYER_KIND_LABEL: Record<LayerIR['kind'], string> = {
  solid: '固态层',
  shape: '形状',
  text: '文字',
  null: '空对象',
  audio: '音频',
  image: '素材',
  video: '视频',
};

function collectKeyframeTimes(layer: LayerIR): number[] {
  const set = new Set<number>();
  const props = [
    layer.transform.position,
    layer.transform.scale,
    layer.transform.rotation,
    layer.transform.opacity,
    layer.transform.anchorPoint,
  ];
  for (const p of props) {
    for (const kf of p.keyframes) {
      set.add(Math.round(kf.time * 100) / 100);
    }
  }
  if (layer.textKeyframes) {
    for (const kf of layer.textKeyframes) {
      set.add(Math.round(kf.time * 100) / 100);
    }
  }
  return Array.from(set).sort((a, b) => a - b);
}

function collectLayerExpressions(layer: LayerIR): { propName: string; code: string }[] {
  const out: { propName: string; code: string }[] = [];
  if (layer.transform.position.expression) {
    out.push({ propName: 'Position', code: layer.transform.position.expression });
  }
  if (layer.transform.scale.expression) {
    out.push({ propName: 'Scale', code: layer.transform.scale.expression });
  }
  if (layer.transform.rotation.expression) {
    out.push({ propName: 'Rotation', code: layer.transform.rotation.expression });
  }
  if (layer.transform.opacity.expression) {
    out.push({ propName: 'Opacity', code: layer.transform.opacity.expression });
  }
  if (layer.transform.anchorPoint.expression) {
    out.push({ propName: 'Anchor Point', code: layer.transform.anchorPoint.expression });
  }
  return out;
}

function formatEffectSummary(eff: LayerEffectIR): string {
  if (eff.kind === 'gaussianBlur') return `模糊度 ${(eff.blurriness ?? 0).toFixed(1)}`;
  if (eff.kind === 'glow') {
    return `半径 ${(eff.glowRadius ?? 0).toFixed(0)} · 强度 ${(eff.glowIntensity ?? 1).toFixed(2)}`;
  }
  if (eff.kind === 'dropShadow') {
    return `角度 ${eff.shadowDirection ?? 135}° · 距离 ${eff.shadowDistance ?? 12} · 柔和 ${eff.shadowSoftness ?? 16}`;
  }
  if (eff.kind === 'fill') {
    const c = eff.fillColor ?? [1, 0, 0];
    return `RGB(${Math.round(c[0] * 255)}, ${Math.round(c[1] * 255)}, ${Math.round(c[2] * 255)}) · ${Math.round((eff.fillOpacity ?? 1) * 100)}%`;
  }
  return eff.matchName;
}

export const LayerInspector: React.FC<LayerInspectorProps> = ({
  comp,
  currentTime,
  hiddenLayerIds,
  soloLayerId,
  selectedLayerId,
  onToggleHidden,
  onToggleSolo,
  onSelectLayer,
  onResetVisibility,
  onSeek,
}) => {
  const [expanded, setExpanded] = useState(true);
  const [query, setQuery] = useState('');
  const [kindFilter, setKindFilter] = useState<'all' | LayerIR['kind']>('all');
  const [copiedExprKey, setCopiedExprKey] = useState<string | null>(null);

  const orderedLayers = useMemo(() => [...comp.layers].reverse(), [comp.layers]);

  const filteredLayers = useMemo(() => {
    const q = query.trim().toLowerCase();
    return orderedLayers.filter((l) => {
      if (kindFilter !== 'all' && l.kind !== kindFilter) return false;
      if (q && !l.name.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [orderedLayers, query, kindFilter]);

  const selectedLayer = useMemo(
    () => comp.layers.find((l) => l.id === selectedLayerId) ?? null,
    [comp.layers, selectedLayerId],
  );

  const exprCtx: ExprContext = useMemo(
    () => ({
      duration: comp.duration,
      width: comp.width,
      height: comp.height,
      frameDuration: 1 / (comp.frameRate || 30),
      freqBins: null,
      sampleRate: 44100,
    }),
    [comp.duration, comp.width, comp.height, comp.frameRate],
  );

  const hasVisibilityOverride = hiddenLayerIds.size > 0 || soloLayerId !== null;

  const selectedSnapshot = useMemo(() => {
    if (!selectedLayer) return null;
    const pos = sampleVec2(selectedLayer.transform.position, currentTime, exprCtx, selectedLayer.textKeyframes);
    const scale = sampleVec2(selectedLayer.transform.scale, currentTime, exprCtx, selectedLayer.textKeyframes);
    const rot = sampleNumber(selectedLayer.transform.rotation, currentTime, exprCtx, selectedLayer.textKeyframes);
    const opacity = sampleNumber(
      selectedLayer.transform.opacity,
      currentTime,
      exprCtx,
      selectedLayer.textKeyframes,
    );
    const expressions = collectLayerExpressions(selectedLayer);
    const keyframes = collectKeyframeTimes(selectedLayer);
    return { pos, scale, rot, opacity, expressions, keyframes };
  }, [selectedLayer, currentTime, exprCtx]);

  const handleTimelineClick = (e: React.MouseEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    if (rect.width <= 0) return;
    const frac = Math.max(0, Math.min(1, (e.clientX - rect.left) / rect.width));
    onSeek(frac * comp.duration);
  };

  return (
    <div className="rounded-lg border border-[#2b2b34] bg-[#18181d] overflow-hidden">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-1.5 border-b border-[#272730] bg-[#1d1d24] text-[11px] text-[#9c9cae]">
        <button
          type="button"
          onClick={() => setExpanded((v) => !v)}
          className="inline-flex items-center gap-1.5 font-medium text-[#d8d8e6] hover:text-white cursor-pointer"
        >
          <Layers className="w-3.5 h-3.5 text-[#6691ff]" />
          <span>图层检查器与迷你时间轴 ({comp.layers.length})</span>
          {expanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
        </button>

        <div className="flex items-center gap-1.5">
          {hasVisibilityOverride && (
            <button
              type="button"
              onClick={onResetVisibility}
              className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-amber-500/15 border border-amber-500/35 text-amber-200 text-[10px] hover:bg-amber-500/25 cursor-pointer"
              title="恢复所有图层可见状态"
            >
              <RotateCcw className="w-2.5 h-2.5" />
              重置显隐
            </button>
          )}
          <span className="hidden sm:inline text-[10px] text-[#6f6f80]">
            点图层高亮 · 👁️显隐 · 🎯独奏 · 点时间条跳转
          </span>
        </div>
      </div>

      {expanded && (
        <>
          {/* Filter bar */}
          <div className="flex flex-wrap items-center gap-1.5 px-2.5 py-1.5 border-b border-[#23232c] bg-[#15151a]">
            <div className="relative flex-1 min-w-[120px]">
              <Search className="w-3 h-3 text-[#6c6c80] absolute left-2 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="筛选图层名称..."
                className="w-full rounded bg-[#101014] border border-[#2a2a35] pl-6 pr-2 py-0.5 text-[11px] text-[#e0e0ec] placeholder:text-[#666678] focus:outline-none focus:border-[#4f7cff]"
              />
            </div>
            <div className="flex items-center gap-1 flex-wrap">
              {(['all', 'text', 'shape', 'video', 'solid', 'image', 'null'] as const).map((k) => (
                <button
                  key={k}
                  type="button"
                  onClick={() => setKindFilter(k)}
                  className={`px-1.5 py-0.5 rounded text-[10px] transition-colors cursor-pointer ${
                    kindFilter === k
                      ? 'bg-[#2a3350] text-[#9ec0ff] border border-[#455a94]'
                      : 'bg-[#1b1b22] text-[#808096] border border-[#282832] hover:text-white'
                  }`}
                >
                  {k === 'all' ? '全部' : LAYER_KIND_LABEL[k]}
                </button>
              ))}
            </div>
          </div>

          {/* Layer rows */}
          <div className="max-h-44 overflow-y-auto divide-y divide-[#22222a]">
            {filteredLayers.length === 0 ? (
              <div className="px-3 py-3 text-center text-[11px] text-[#6f6f80]">没有匹配的图层</div>
            ) : (
              filteredLayers.map((layer) => {
                const kfTimes = collectKeyframeTimes(layer);
                const exprs = collectLayerExpressions(layer);
                const activeEffects = (layer.effects ?? []).filter((e) => e.enabled);
                const isHidden = !layer.enabled || hiddenLayerIds.has(layer.id);
                const isSolo = soloLayerId === layer.id;
                const isSelected = selectedLayerId === layer.id;
                const barLeft = (layer.inPoint / comp.duration) * 100;
                const barWidth = Math.max(3, ((layer.outPoint - layer.inPoint) / comp.duration) * 100);

                return (
                  <div
                    key={layer.id}
                    className={`grid grid-cols-12 items-center px-2.5 py-1.5 text-[11px] gap-2 transition-colors ${
                      isSelected ? 'bg-[#232c45]/75' : 'hover:bg-[#1e1e26]'
                    } ${isHidden && !isSolo ? 'opacity-50' : ''}`}
                  >
                    {/* Eye + Solo + Name + Badges */}
                    <div className="col-span-7 flex items-center gap-1.5 min-w-0">
                      <button
                        type="button"
                        onClick={() => onToggleHidden(layer.id)}
                        className={`p-0.5 rounded transition-colors cursor-pointer shrink-0 ${
                          isHidden
                            ? 'text-[#5b5b6c] hover:text-[#a8a8ba]'
                            : 'text-[#9ab4ff] hover:text-white'
                        }`}
                        title={isHidden ? '显示图层' : '临时隐藏图层'}
                      >
                        {isHidden ? <EyeOff className="w-3 h-3" /> : <Eye className="w-3 h-3" />}
                      </button>
                      <button
                        type="button"
                        onClick={() => onToggleSolo(layer.id)}
                        className={`p-0.5 rounded transition-colors cursor-pointer shrink-0 ${
                          isSolo
                            ? 'text-amber-300 bg-amber-500/20'
                            : 'text-[#5b5b6c] hover:text-amber-200'
                        }`}
                        title={isSolo ? '取消独奏 (Solo)' : '独奏此图层 (Solo)'}
                      >
                        <Focus className="w-3 h-3" />
                      </button>
                      <button
                        type="button"
                        onClick={() => onSelectLayer(isSelected ? null : layer.id)}
                        className="flex items-center gap-1.5 min-w-0 flex-1 text-left cursor-pointer"
                      >
                        <span className="font-mono text-[9px] text-[#6d6d82] w-4 text-right shrink-0">
                          {layer.index}
                        </span>
                        <span className={`w-2 h-2 rounded-xs shrink-0 ${LAYER_KIND_COLOR[layer.kind]}`} />
                        <span className="text-[#d6d6e0] truncate">{layer.name}</span>
                      </button>
                      {kfTimes.length > 0 && (
                        <span className="px-1 rounded bg-[#4f7cff]/20 text-[#84a9ff] text-[9px] font-mono shrink-0">
                          KF:{kfTimes.length}
                        </span>
                      )}
                      {exprs.length > 0 && (
                        <span className="px-1 rounded bg-emerald-500/20 text-emerald-300 text-[9px] font-mono shrink-0">
                          FX
                        </span>
                      )}
                      {activeEffects.length > 0 && (
                        <span className="px-1 rounded bg-cyan-500/20 text-cyan-200 text-[9px] font-mono shrink-0">
                          EFX:{activeEffects.length}
                        </span>
                      )}
                      {layer.trackMatteType && layer.trackMatteType !== 'none' && (
                        <span className="px-1 rounded bg-amber-500/20 text-amber-200 text-[9px] font-mono uppercase shrink-0">
                          MATTE
                        </span>
                      )}
                      {layer.blendingMode && layer.blendingMode !== 'normal' && (
                        <span className="px-1 rounded bg-fuchsia-500/20 text-fuchsia-300 text-[9px] font-mono uppercase shrink-0">
                          {layer.blendingMode}
                        </span>
                      )}
                    </div>

                    {/* Interactive Mini Timeline */}
                    <div
                      onClick={handleTimelineClick}
                      className="col-span-5 h-3.5 rounded bg-[#111116] relative overflow-hidden cursor-ew-resize border border-[#22222b]"
                      title="点击跳转时间轴位置"
                    >
                      <div
                        className={`absolute top-0.5 bottom-0.5 rounded-xs opacity-70 ${LAYER_KIND_COLOR[layer.kind]}`}
                        style={{ left: `${barLeft}%`, width: `${barWidth}%` }}
                      />
                      {kfTimes.map((t, idx) => (
                        <span
                          key={idx}
                          className="absolute top-1/2 -translate-y-1/2 -translate-x-1/2 w-1.5 h-1.5 rotate-45 bg-amber-300 border border-[#121216] pointer-events-none"
                          style={{ left: `${Math.min(99, Math.max(1, (t / comp.duration) * 100))}%` }}
                        />
                      ))}
                      <div
                        className="absolute top-0 bottom-0 w-0.5 bg-[#6691ff] pointer-events-none"
                        style={{ left: `${(currentTime / comp.duration) * 100}%` }}
                      />
                    </div>
                  </div>
                );
              })
            )}
          </div>

          {/* Selected Layer Detail Drawer */}
          {selectedLayer && selectedSnapshot && (
            <div className="border-t border-[#2b3248] bg-[#141722] p-3 space-y-2.5 text-[11px]">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <span className={`w-2.5 h-2.5 rounded-xs ${LAYER_KIND_COLOR[selectedLayer.kind]}`} />
                  <span className="font-semibold text-white truncate">
                    #{selectedLayer.index} {selectedLayer.name}
                  </span>
                  <span className="px-1.5 py-0.5 rounded bg-[#212538] text-[#9ebaff] text-[10px]">
                    {LAYER_KIND_LABEL[selectedLayer.kind]}
                  </span>
                  {selectedLayer.trackMatteType && selectedLayer.trackMatteType !== 'none' && (
                    <span className="px-1.5 py-0.5 rounded bg-amber-500/20 text-amber-200 text-[10px] font-mono">
                      Track Matte: {selectedLayer.trackMatteType}
                    </span>
                  )}
                </div>
                <span className="font-mono text-[10px] text-[#858ca8]">
                  In {selectedLayer.inPoint.toFixed(2)}s → Out {selectedLayer.outPoint.toFixed(2)}s
                </span>
              </div>

              {/* Live Transform Values */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5 font-mono text-[10px]">
                <div className="rounded bg-[#0f111a] border border-[#24283a] px-2 py-1">
                  <span className="text-[#78809c] block">Position</span>
                  <span className="text-[#d8e3ff]">
                    [{selectedSnapshot.pos[0].toFixed(1)}, {selectedSnapshot.pos[1].toFixed(1)}]
                  </span>
                </div>
                <div className="rounded bg-[#0f111a] border border-[#24283a] px-2 py-1">
                  <span className="text-[#78809c] block">Scale</span>
                  <span className="text-[#d8e3ff]">
                    [{selectedSnapshot.scale[0].toFixed(1)}%, {selectedSnapshot.scale[1].toFixed(1)}%]
                  </span>
                </div>
                <div className="rounded bg-[#0f111a] border border-[#24283a] px-2 py-1">
                  <span className="text-[#78809c] block">Rotation</span>
                  <span className="text-[#d8e3ff]">{selectedSnapshot.rot.toFixed(1)}°</span>
                </div>
                <div className="rounded bg-[#0f111a] border border-[#24283a] px-2 py-1">
                  <span className="text-[#78809c] block">Opacity</span>
                  <span className="text-[#d8e3ff]">{selectedSnapshot.opacity.toFixed(1)}%</span>
                </div>
              </div>

              {/* Attached Effects */}
              {selectedLayer.effects && selectedLayer.effects.length > 0 && (
                <div className="space-y-1">
                  <div className="flex items-center gap-1 text-[10px] font-medium text-cyan-300">
                    <Sparkles className="w-3 h-3" />
                    <span>图层特效 ({selectedLayer.effects.length})</span>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {selectedLayer.effects.map((eff, idx) => (
                      <div
                        key={idx}
                        className="px-2 py-1 rounded bg-[#0f141d] border border-cyan-500/30 text-[10px] text-cyan-100 font-mono"
                      >
                        <span className="font-semibold">{eff.name}</span>
                        <span className="text-cyan-300/80 ml-1.5">{formatEffectSummary(eff)}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Attached Expressions */}
              {selectedSnapshot.expressions.length > 0 && (
                <div className="space-y-1.5">
                  <div className="flex items-center gap-1 text-[10px] font-medium text-emerald-300">
                    <Wand2 className="w-3 h-3" />
                    <span>AE 表达式源码 ({selectedSnapshot.expressions.length})</span>
                  </div>
                  {selectedSnapshot.expressions.map((expr) => {
                    const key = `${selectedLayer.id}:${expr.propName}`;
                    return (
                      <div
                        key={key}
                        className="rounded bg-[#0d1016] border border-emerald-500/25 p-2 space-y-1"
                      >
                        <div className="flex items-center justify-between">
                          <span className="text-[10px] font-mono text-emerald-300">{expr.propName}</span>
                          <button
                            type="button"
                            onClick={async () => {
                              await navigator.clipboard.writeText(expr.code).catch(() => {});
                              setCopiedExprKey(key);
                              setTimeout(() => setCopiedExprKey(null), 1500);
                            }}
                            className="inline-flex items-center gap-1 text-[10px] text-[#9aa8c8] hover:text-white cursor-pointer"
                          >
                            {copiedExprKey === key ? (
                              <>
                                <Check className="w-3 h-3 text-emerald-400" />
                                已复制
                              </>
                            ) : (
                              <>
                                <Copy className="w-3 h-3" />
                                复制表达式
                              </>
                            )}
                          </button>
                        </div>
                        <pre className="font-mono text-[10px] text-[#cfe8dc] whitespace-pre-wrap break-all overflow-x-auto">
                          {expr.code}
                        </pre>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
};
