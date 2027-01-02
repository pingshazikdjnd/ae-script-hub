import type {
  AnimatedPropIR,
  BlendingModeIR,
  CompIR,
  ConsoleEntry,
  EasingKind,
  KeyframeIR,
  LayerEffectIR,
  LayerIR,
  LayerTransformIR,
  SandboxSnapshot,
  ScriptUIControlType,
  ScriptUINode,
  ShapeGroupIR,
  ShapeItemIR,
  TextDataIR,
  TrackMatteIR,
  UIEventPayload,
  VirtualAssetsInput,
} from '../../shared/types.ts';
import { bootAeSandboxEngine } from './ae-engine.ts';

interface PendingRequest {
  resolve: (snap: SandboxSnapshot) => void;
  timer: ReturnType<typeof setTimeout>;
}

const EXECUTION_TIMEOUT_MS = 5000;
const SAFE_DATA_IMAGE_URL_RE = /^data:image\/(png|jpeg|webp|gif|bmp|avif);base64,/i;
const MAX_SNAPSHOT_COMPS = 16;
const MAX_COMP_LAYERS = 200;
const MAX_SNAPSHOT_LOGS = 200;
const MAX_UI_TREE_DEPTH = 32;
const MAX_UI_TREE_NODES = 500;
const MAX_SHAPE_GROUP_DEPTH = 12;
const MAX_SHAPE_GROUP_NODES = 256;
const MAX_SHAPE_ITEMS = 128;
const MAX_SHAPE_VERTICES = 512;
const MAX_LAYER_EFFECTS = 32;
const MAX_TEXT_KEYFRAMES = 200;
const MAX_TRANSFORM_KEYFRAMES = 256;
const MAX_TRANSFORM_EXPRESSION_LENGTH = 2000;
const MAX_TEXT_LENGTH = 8192;
const MAX_TEXT_LINES = 200;

const VALID_LAYER_KINDS = new Set<LayerIR['kind']>([
  'solid',
  'text',
  'shape',
  'null',
  'audio',
  'image',
  'video',
]);
const VALID_BLENDING_MODES = new Set<BlendingModeIR>([
  'normal',
  'add',
  'screen',
  'multiply',
  'overlay',
  'darken',
  'lighten',
]);
const VALID_TRACK_MATTE_TYPES = new Set<TrackMatteIR>([
  'none',
  'alpha',
  'alphaInverted',
  'luma',
  'lumaInverted',
]);
const VALID_EFFECT_KINDS = new Set<LayerEffectIR['kind']>([
  'gaussianBlur',
  'glow',
  'dropShadow',
  'fill',
  'other',
]);
const VALID_SHAPE_KINDS = new Set<ShapeItemIR['kind']>([
  'rect',
  'ellipse',
  'path',
  'fill',
  'stroke',
  'trim',
]);
const VALID_EASINGS = new Set<EasingKind>(['linear', 'easeIn', 'easeOut', 'easeInOut', 'hold']);

type ReadyStatus =
  | { status: 'ready' }
  | { status: 'cancelled' }
  | { status: 'timeout' }
  | { status: 'error'; snapshot: SandboxSnapshot };

function makeCancelledSnapshot(): SandboxSnapshot {
  return {
    uiRoot: null,
    comps: [],
    activeCompId: null,
    logs: [],
    executionMs: 0,
    isolationMode: 'iframe-worker-csp',
    cancelled: true,
  };
}

function makeTimeoutSnapshot(message: string, error: string): SandboxSnapshot {
  return {
    uiRoot: null,
    comps: [],
    activeCompId: null,
    logs: [
      {
        level: 'security',
        message,
        timestamp: Date.now(),
      },
    ],
    executionMs: EXECUTION_TIMEOUT_MS,
    isolationMode: 'iframe-worker-csp',
    error,
  };
}

function makeSanitizeErrorSnapshot(error: string): SandboxSnapshot {
  return {
    uiRoot: null,
    comps: [],
    activeCompId: null,
    logs: [
      {
        level: 'error',
        message: error,
        timestamp: Date.now(),
      },
    ],
    executionMs: 0,
    isolationMode: 'iframe-worker-csp',
    error,
  };
}

function safeCoerceString(value: unknown, fallback = ''): string {
  if (typeof value === 'string') return value;
  try {
    return String(value);
  } catch {
    return fallback;
  }
}

export interface AssetUrlWhitelist {
  imageUrls: ReadonlySet<string>;
  videoUrls: ReadonlySet<string>;
}

function isWhitelistedImageScheme(url: unknown): url is string {
  if (typeof url !== 'string' || !url) return false;
  if (/^data:image\/svg/i.test(url)) return false;
  if (/^(?:https?:|javascript:|\/\/|\.|\/)/i.test(url.trim())) return false;
  return (
    (SAFE_DATA_IMAGE_URL_RE.test(url.trim()) && !/[<>"']/.test(url)) ||
    url.startsWith('blob:')
  );
}

function hasVideoTraversalSegment(url: string): boolean {
  const pathname = url.split(/[?#]/, 1)[0];
  if (url.includes('\\') || pathname.includes('\\') || /%2e%2e/i.test(pathname)) {
    return true;
  }
  for (const seg of pathname.split('/')) {
    if (seg === '.' || seg === '..') return true;
    try {
      const dec = decodeURIComponent(seg);
      if (dec === '.' || dec === '..' || dec.includes('\\') || dec.includes('/')) {
        return true;
      }
    } catch {
      return true;
    }
  }
  return false;
}

function isWhitelistedVideoScheme(url: unknown): url is string {
  if (typeof url !== 'string' || !url) return false;
  return (
    url.startsWith('blob:') ||
    (/^\/api\/(?:vfx|scripts)\//.test(url) && !hasVideoTraversalSegment(url))
  );
}

export function collectVirtualAssetWhitelist(virtualAssets?: VirtualAssetsInput): AssetUrlWhitelist {
  const imageUrls = new Set<string>();
  const videoUrls = new Set<string>();
  if (virtualAssets) {
    if (isWhitelistedImageScheme(virtualAssets.coverDataUrl)) {
      imageUrls.add(virtualAssets.coverDataUrl);
    }
    if (isWhitelistedVideoScheme(virtualAssets.videoUrl)) {
      videoUrls.add(virtualAssets.videoUrl);
    }
    if (virtualAssets.videos) {
      for (const meta of Object.values(virtualAssets.videos)) {
        if (meta && isWhitelistedVideoScheme(meta.url)) {
          videoUrls.add(meta.url);
        }
      }
    }
  }
  return { imageUrls, videoUrls };
}

const DEFAULT_BG_COLOR: [number, number, number] = [0.06, 0.07, 0.1];

function isRecordObject(val: unknown): val is Record<string, unknown> {
  return Boolean(val && typeof val === 'object' && !Array.isArray(val));
}

function clampFiniteNumber(val: unknown, min: number, max: number, fallback: number): number {
  const n = typeof val === 'number' && Number.isFinite(val) ? val : fallback;
  return Math.max(min, Math.min(max, n));
}

function sanitizeBgColor(val: unknown): [number, number, number] {
  if (
    Array.isArray(val) &&
    val.length === 3 &&
    typeof val[0] === 'number' &&
    Number.isFinite(val[0]) &&
    typeof val[1] === 'number' &&
    Number.isFinite(val[1]) &&
    typeof val[2] === 'number' &&
    Number.isFinite(val[2])
  ) {
    return [val[0], val[1], val[2]];
  }
  return [...DEFAULT_BG_COLOR];
}

function sanitizeTransformExpression(raw: unknown): string | undefined {
  if (
    typeof raw !== 'string' ||
    raw.length === 0 ||
    raw.length > MAX_TRANSFORM_EXPRESSION_LENGTH
  ) {
    return undefined;
  }
  return raw;
}

function sanitizeAnimatedNumberProp(prop: unknown): AnimatedPropIR<number> | null {
  if (!isRecordObject(prop)) return null;
  const value = sanitizeFiniteNumber(prop.value);
  if (value === undefined || !Array.isArray(prop.keyframes)) return null;
  const keyframes: KeyframeIR<number>[] = [];
  const limit = Math.min(prop.keyframes.length, MAX_TRANSFORM_KEYFRAMES);
  for (let i = 0; i < limit; i++) {
    const kf = prop.keyframes[i];
    if (!isRecordObject(kf)) continue;
    const time = sanitizeFiniteNumber(kf.time);
    const kfValue = sanitizeFiniteNumber(kf.value);
    if (time === undefined || kfValue === undefined) continue;
    const easing: EasingKind =
      typeof kf.easing === 'string' && VALID_EASINGS.has(kf.easing as EasingKind)
        ? (kf.easing as EasingKind)
        : 'linear';
    keyframes.push({ time, value: kfValue, easing });
  }
  keyframes.sort((a, b) => a.time - b.time);
  const out: AnimatedPropIR<number> = { value, keyframes };
  const expression = sanitizeTransformExpression(prop.expression);
  if (expression !== undefined) out.expression = expression;
  return out;
}

function sanitizeAnimatedVec2Prop(prop: unknown): AnimatedPropIR<[number, number]> | null {
  if (!isRecordObject(prop)) return null;
  const value = sanitizeOptionalVec2(prop.value);
  if (!value || !Array.isArray(prop.keyframes)) return null;
  const keyframes: KeyframeIR<[number, number]>[] = [];
  const limit = Math.min(prop.keyframes.length, MAX_TRANSFORM_KEYFRAMES);
  for (let i = 0; i < limit; i++) {
    const kf = prop.keyframes[i];
    if (!isRecordObject(kf)) continue;
    const time = sanitizeFiniteNumber(kf.time);
    const kfValue = sanitizeOptionalVec2(kf.value);
    if (time === undefined || !kfValue) continue;
    const easing: EasingKind =
      typeof kf.easing === 'string' && VALID_EASINGS.has(kf.easing as EasingKind)
        ? (kf.easing as EasingKind)
        : 'linear';
    keyframes.push({ time, value: kfValue, easing });
  }
  keyframes.sort((a, b) => a.time - b.time);
  const out: AnimatedPropIR<[number, number]> = { value, keyframes };
  const expression = sanitizeTransformExpression(prop.expression);
  if (expression !== undefined) out.expression = expression;
  return out;
}

function sanitizeLayerTransform(raw: unknown): LayerTransformIR | null {
  if (!isRecordObject(raw)) return null;
  const anchorPoint = sanitizeAnimatedVec2Prop(raw.anchorPoint);
  if (!anchorPoint) return null;
  const position = sanitizeAnimatedVec2Prop(raw.position);
  if (!position) return null;
  const scale = sanitizeAnimatedVec2Prop(raw.scale);
  if (!scale) return null;
  const rotation = sanitizeAnimatedNumberProp(raw.rotation);
  if (!rotation) return null;
  const opacity = sanitizeAnimatedNumberProp(raw.opacity);
  if (!opacity) return null;
  return { anchorPoint, position, scale, rotation, opacity };
}

function sanitizeFiniteNumber(val: unknown): number | undefined {
  return typeof val === 'number' && Number.isFinite(val) ? val : undefined;
}

function sanitizeOptionalVec2(val: unknown): [number, number] | undefined {
  if (
    Array.isArray(val) &&
    val.length >= 2 &&
    typeof val[0] === 'number' &&
    Number.isFinite(val[0]) &&
    typeof val[1] === 'number' &&
    Number.isFinite(val[1])
  ) {
    return [val[0], val[1]];
  }
  return undefined;
}

function sanitizeOptionalRgb(val: unknown): [number, number, number] | undefined {
  if (
    Array.isArray(val) &&
    val.length >= 3 &&
    typeof val[0] === 'number' &&
    Number.isFinite(val[0]) &&
    typeof val[1] === 'number' &&
    Number.isFinite(val[1]) &&
    typeof val[2] === 'number' &&
    Number.isFinite(val[2])
  ) {
    return [val[0], val[1], val[2]];
  }
  return undefined;
}

function sanitizeVec2List(val: unknown): [number, number][] | undefined {
  if (!Array.isArray(val)) return undefined;
  const out: [number, number][] = [];
  const limit = Math.min(val.length, MAX_SHAPE_VERTICES);
  for (let i = 0; i < limit; i++) {
    const pt = sanitizeOptionalVec2(val[i]);
    if (pt) out.push(pt);
  }
  return out;
}

function sanitizeAlignValue(val: unknown): string | [string, string] | undefined {
  if (typeof val === 'string') return val;
  if (Array.isArray(val) && val.length >= 2 && typeof val[0] === 'string' && typeof val[1] === 'string') {
    return [val[0], val[1]];
  }
  return undefined;
}

function sanitizeShapeItem(raw: unknown): ShapeItemIR | null {
  if (!isRecordObject(raw)) return null;
  if (typeof raw.kind !== 'string' || !VALID_SHAPE_KINDS.has(raw.kind as ShapeItemIR['kind'])) {
    return null;
  }
  const item: ShapeItemIR = { kind: raw.kind as ShapeItemIR['kind'] };
  if (raw.name !== undefined) item.name = safeCoerceString(raw.name);
  const size = sanitizeOptionalVec2(raw.size);
  if (size) item.size = size;
  const pos = sanitizeOptionalVec2(raw.position);
  if (pos) item.position = pos;
  const roundness = sanitizeFiniteNumber(raw.roundness);
  if (roundness !== undefined) item.roundness = roundness;
  const vertices = sanitizeVec2List(raw.vertices);
  if (vertices) item.vertices = vertices;
  const inTangents = sanitizeVec2List(raw.inTangents);
  if (inTangents) item.inTangents = inTangents;
  const outTangents = sanitizeVec2List(raw.outTangents);
  if (outTangents) item.outTangents = outTangents;
  if (typeof raw.closed === 'boolean') item.closed = raw.closed;
  const color = sanitizeOptionalRgb(raw.color);
  if (color) item.color = color;
  const opacity = sanitizeFiniteNumber(raw.opacity);
  if (opacity !== undefined) item.opacity = opacity;
  const strokeWidth = sanitizeFiniteNumber(raw.strokeWidth);
  if (strokeWidth !== undefined) item.strokeWidth = strokeWidth;
  const trimStart = sanitizeFiniteNumber(raw.trimStart);
  if (trimStart !== undefined) item.trimStart = trimStart;
  const trimEnd = sanitizeFiniteNumber(raw.trimEnd);
  if (trimEnd !== undefined) item.trimEnd = trimEnd;
  const trimOffset = sanitizeFiniteNumber(raw.trimOffset);
  if (trimOffset !== undefined) item.trimOffset = trimOffset;
  return item;
}

function sanitizeShapeItems(raw: unknown): ShapeItemIR[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const out: ShapeItemIR[] = [];
  const limit = Math.min(raw.length, MAX_SHAPE_ITEMS);
  for (let i = 0; i < limit; i++) {
    const item = sanitizeShapeItem(raw[i]);
    if (item) out.push(item);
  }
  return out;
}

function sanitizeShapeGroups(raw: unknown): ShapeGroupIR[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  let totalNodes = 0;
  const activeStack = new WeakSet<object>();

  const cloneGroup = (node: unknown, depth: number): ShapeGroupIR | null => {
    if (!isRecordObject(node)) return null;
    if (depth > MAX_SHAPE_GROUP_DEPTH || totalNodes >= MAX_SHAPE_GROUP_NODES) return null;
    if (activeStack.has(node)) return null;
    activeStack.add(node);
    totalNodes++;
    try {
      const items = sanitizeShapeItems(node.items) ?? [];
      let subgroups: ShapeGroupIR[] | undefined;
      if (Array.isArray(node.subgroups) && depth < MAX_SHAPE_GROUP_DEPTH) {
        const nextSubs: ShapeGroupIR[] = [];
        for (const sub of node.subgroups) {
          if (totalNodes >= MAX_SHAPE_GROUP_NODES) break;
          const cloned = cloneGroup(sub, depth + 1);
          if (cloned) nextSubs.push(cloned);
        }
        if (nextSubs.length > 0) subgroups = nextSubs;
      }
      const group: ShapeGroupIR = { items };
      if (node.name !== undefined) group.name = safeCoerceString(node.name);
      if (subgroups) group.subgroups = subgroups;
      return group;
    } finally {
      activeStack.delete(node);
    }
  };

  const out: ShapeGroupIR[] = [];
  for (const g of raw) {
    if (totalNodes >= MAX_SHAPE_GROUP_NODES) break;
    const cloned = cloneGroup(g, 1);
    if (cloned) out.push(cloned);
  }
  return out;
}

function sanitizeEffects(raw: unknown): LayerEffectIR[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const out: LayerEffectIR[] = [];
  const limit = Math.min(raw.length, MAX_LAYER_EFFECTS);
  for (let i = 0; i < limit; i++) {
    const ef = raw[i];
    if (!isRecordObject(ef)) continue;
    const kind: LayerEffectIR['kind'] =
      typeof ef.kind === 'string' && VALID_EFFECT_KINDS.has(ef.kind as LayerEffectIR['kind'])
        ? (ef.kind as LayerEffectIR['kind'])
        : 'other';
    const next: LayerEffectIR = {
      kind,
      name: ef.name !== undefined ? safeCoerceString(ef.name, 'Effect') : 'Effect',
      matchName: ef.matchName !== undefined ? safeCoerceString(ef.matchName, '') : '',
      enabled: typeof ef.enabled === 'boolean' ? ef.enabled : true,
    };
    const blurriness = sanitizeFiniteNumber(ef.blurriness);
    if (blurriness !== undefined) next.blurriness = blurriness;
    const glowRadius = sanitizeFiniteNumber(ef.glowRadius);
    if (glowRadius !== undefined) next.glowRadius = glowRadius;
    const glowIntensity = sanitizeFiniteNumber(ef.glowIntensity);
    if (glowIntensity !== undefined) next.glowIntensity = glowIntensity;
    const glowColor = sanitizeOptionalRgb(ef.glowColor);
    if (glowColor) next.glowColor = glowColor;
    const shadowColor = sanitizeOptionalRgb(ef.shadowColor);
    if (shadowColor) next.shadowColor = shadowColor;
    const shadowOpacity = sanitizeFiniteNumber(ef.shadowOpacity);
    if (shadowOpacity !== undefined) next.shadowOpacity = shadowOpacity;
    const shadowDirection = sanitizeFiniteNumber(ef.shadowDirection);
    if (shadowDirection !== undefined) next.shadowDirection = shadowDirection;
    const shadowDistance = sanitizeFiniteNumber(ef.shadowDistance);
    if (shadowDistance !== undefined) next.shadowDistance = shadowDistance;
    const shadowSoftness = sanitizeFiniteNumber(ef.shadowSoftness);
    if (shadowSoftness !== undefined) next.shadowSoftness = shadowSoftness;
    const fillColor = sanitizeOptionalRgb(ef.fillColor);
    if (fillColor) next.fillColor = fillColor;
    const fillOpacity = sanitizeFiniteNumber(ef.fillOpacity);
    if (fillOpacity !== undefined) next.fillOpacity = fillOpacity;
    out.push(next);
  }
  return out;
}

function sanitizeBoundedText(raw: unknown): string {
  const rawStr = raw !== undefined ? safeCoerceString(raw, '') : '';
  const clamped = rawStr.length > MAX_TEXT_LENGTH ? rawStr.slice(0, MAX_TEXT_LENGTH) : rawStr;
  const lines = clamped.split(/\r?\n/, MAX_TEXT_LINES + 1);
  if (lines.length <= MAX_TEXT_LINES) {
    return clamped;
  }
  return lines.slice(0, MAX_TEXT_LINES).join('\n');
}

function sanitizeTextData(raw: unknown): TextDataIR | undefined {
  if (!isRecordObject(raw)) return undefined;
  const text = sanitizeBoundedText(raw.text);
  const fontSize = clampFiniteNumber(raw.fontSize, 1, 1000, 48);
  const fillColor = sanitizeOptionalRgb(raw.fillColor) ?? [1, 1, 1];
  const out: TextDataIR = { text, fontSize, fillColor };
  if (raw.font !== undefined) out.font = safeCoerceString(raw.font).slice(0, 128);
  if (raw.justification === 'left' || raw.justification === 'center' || raw.justification === 'right') {
    out.justification = raw.justification;
  }
  if (typeof raw.applyStroke === 'boolean') out.applyStroke = raw.applyStroke;
  const strokeColor = sanitizeOptionalRgb(raw.strokeColor);
  if (strokeColor) out.strokeColor = strokeColor;
  const strokeWidth = sanitizeFiniteNumber(raw.strokeWidth);
  if (strokeWidth !== undefined) out.strokeWidth = Math.max(0, strokeWidth);
  return out;
}

function sanitizeTextKeyframes(raw: unknown): KeyframeIR<TextDataIR>[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const out: KeyframeIR<TextDataIR>[] = [];
  const limit = Math.min(raw.length, MAX_TEXT_KEYFRAMES);
  for (let i = 0; i < limit; i++) {
    const kf = raw[i];
    if (!isRecordObject(kf)) continue;
    const time = sanitizeFiniteNumber(kf.time);
    const value = sanitizeTextData(kf.value);
    if (time === undefined || !value) continue;
    const easing: EasingKind =
      typeof kf.easing === 'string' && VALID_EASINGS.has(kf.easing as EasingKind)
        ? (kf.easing as EasingKind)
        : 'hold';
    out.push({ time, value, easing });
  }
  out.sort((a, b) => a.time - b.time);
  return out;
}

function sanitizeUiTree(root: ScriptUINode | null | undefined): ScriptUINode | null {
  if (!isRecordObject(root)) return null;
  let nodeCount = 0;

  const cloneBounded = (node: unknown, level: number): ScriptUINode | null => {
    if (!isRecordObject(node)) return null;
    if (level > MAX_UI_TREE_DEPTH || nodeCount >= MAX_UI_TREE_NODES) return null;
    nodeCount++;
    const nextChildren: ScriptUINode[] = [];
    if (Array.isArray(node.children) && level < MAX_UI_TREE_DEPTH) {
      for (const child of node.children) {
        if (nodeCount >= MAX_UI_TREE_NODES) break;
        const cloned = cloneBounded(child, level + 1);
        if (cloned) nextChildren.push(cloned);
      }
    }
    const safeId =
      typeof node.id === 'string' && node.id ? node.id : `ui_${nodeCount}`;
    const safeType: ScriptUIControlType =
      typeof node.type === 'string' && node.type
        ? (node.type as ScriptUIControlType)
        : 'group';
    const out: ScriptUINode = {
      id: safeId,
      type: safeType,
      visible: typeof node.visible === 'boolean' ? node.visible : true,
      enabled: typeof node.enabled === 'boolean' ? node.enabled : true,
      children: nextChildren,
    };
    if (node.text !== undefined) out.text = safeCoerceString(node.text);
    if (node.title !== undefined) out.title = safeCoerceString(node.title);
    if (node.helpTip !== undefined) out.helpTip = safeCoerceString(node.helpTip);
    if (
      typeof node.value === 'boolean' ||
      typeof node.value === 'string' ||
      (typeof node.value === 'number' && Number.isFinite(node.value))
    ) {
      out.value = node.value;
    }
    const minvalue = sanitizeFiniteNumber(node.minvalue);
    if (minvalue !== undefined) out.minvalue = minvalue;
    const maxvalue = sanitizeFiniteNumber(node.maxvalue);
    if (maxvalue !== undefined) out.maxvalue = maxvalue;
    const selectionIndex = sanitizeFiniteNumber(node.selectionIndex);
    if (selectionIndex !== undefined) out.selectionIndex = Math.trunc(selectionIndex);
    if (Array.isArray(node.items)) {
      out.items = node.items.slice(0, 200).map((item) => safeCoerceString(item));
    }
    if (node.orientation === 'row' || node.orientation === 'column' || node.orientation === 'stack') {
      out.orientation = node.orientation;
    }
    const alignChildren = sanitizeAlignValue(node.alignChildren);
    if (alignChildren !== undefined) out.alignChildren = alignChildren;
    const alignment = sanitizeAlignValue(node.alignment);
    if (alignment !== undefined) out.alignment = alignment;
    const spacing = sanitizeFiniteNumber(node.spacing);
    if (spacing !== undefined) out.spacing = spacing;
    if (typeof node.margins === 'number' && Number.isFinite(node.margins)) {
      out.margins = node.margins;
    } else if (Array.isArray(node.margins)) {
      const m = node.margins
        .slice(0, 4)
        .filter((v): v is number => typeof v === 'number' && Number.isFinite(v));
      if (m.length > 0) out.margins = m;
    }
    const preferredSize = sanitizeOptionalVec2(node.preferredSize);
    if (preferredSize) out.preferredSize = preferredSize;
    if (typeof node.multiline === 'boolean') out.multiline = node.multiline;
    if (typeof node.hasOnClick === 'boolean') out.hasOnClick = node.hasOnClick;
    if (typeof node.hasOnChange === 'boolean') out.hasOnChange = node.hasOnChange;
    return out;
  };

  return cloneBounded(root, 1);
}

export function sanitizeSnapshotAssets(
  snapshot: SandboxSnapshot,
  whitelist: AssetUrlWhitelist,
): SandboxSnapshot {
  if (!isRecordObject(snapshot)) {
    return {
      uiRoot: null,
      comps: [],
      activeCompId: null,
      logs: [],
      executionMs: 0,
      isolationMode: 'iframe-worker-csp',
    };
  }

  const safeUiRoot = sanitizeUiTree(snapshot.uiRoot);
  const safeLogs: ConsoleEntry[] = Array.isArray(snapshot.logs)
    ? snapshot.logs
        .filter((entry): entry is ConsoleEntry => isRecordObject(entry))
        .slice(-MAX_SNAPSHOT_LOGS)
        .map((entry) => ({
          level:
            entry.level === 'info' ||
            entry.level === 'warn' ||
            entry.level === 'error' ||
            entry.level === 'security'
              ? entry.level
              : 'info',
          message: safeCoerceString(entry.message ?? ''),
          timestamp:
            typeof entry.timestamp === 'number' && Number.isFinite(entry.timestamp)
              ? entry.timestamp
              : 0,
        }))
    : [];

  const safeComps: CompIR[] = Array.isArray(snapshot.comps)
    ? snapshot.comps
        .filter((comp): comp is CompIR => isRecordObject(comp))
        .slice(0, MAX_SNAPSHOT_COMPS)
        .map((comp) => {
          const safeDuration = clampFiniteNumber(comp.duration, 0.5, 360, 10);
          const safeLayers: LayerIR[] = [];
          if (Array.isArray(comp.layers)) {
            const inspectedLimit = Math.min(comp.layers.length, MAX_COMP_LAYERS);
            for (let li = 0; li < inspectedLimit; li++) {
              const layer = comp.layers[li];
              if (!isRecordObject(layer)) continue;
              const safeTransform = sanitizeLayerTransform(layer.transform);
              if (!safeTransform) continue;
              const idx = safeLayers.length;
              let safeImage: string | undefined = undefined;
              if (typeof layer.imageDataUrl === 'string' && layer.imageDataUrl) {
                if (
                  isWhitelistedImageScheme(layer.imageDataUrl) &&
                  (SAFE_DATA_IMAGE_URL_RE.test(layer.imageDataUrl.trim()) ||
                    whitelist.imageUrls.has(layer.imageDataUrl))
                ) {
                  safeImage = layer.imageDataUrl;
                }
              }
              const safeVideo =
                typeof layer.videoUrl === 'string' && whitelist.videoUrls.has(layer.videoUrl)
                  ? layer.videoUrl
                  : undefined;
              const safeKind: LayerIR['kind'] =
                typeof layer.kind === 'string' && VALID_LAYER_KINDS.has(layer.kind as LayerIR['kind'])
                  ? (layer.kind as LayerIR['kind'])
                  : 'null';
              const out: LayerIR = {
                id: typeof layer.id === 'string' && layer.id ? layer.id : `layer_${idx + 1}`,
                index:
                  typeof layer.index === 'number' && Number.isFinite(layer.index)
                    ? Math.trunc(layer.index)
                    : idx + 1,
                name: typeof layer.name === 'string' ? layer.name : 'Layer',
                kind: safeKind,
                enabled: typeof layer.enabled === 'boolean' ? layer.enabled : true,
                inPoint:
                  typeof layer.inPoint === 'number' && Number.isFinite(layer.inPoint)
                    ? layer.inPoint
                    : 0,
                outPoint:
                  typeof layer.outPoint === 'number' && Number.isFinite(layer.outPoint)
                    ? layer.outPoint
                    : safeDuration,
                transform: safeTransform,
              };
              if (
                typeof layer.blendingMode === 'string' &&
                VALID_BLENDING_MODES.has(layer.blendingMode as BlendingModeIR)
              ) {
                out.blendingMode = layer.blendingMode as BlendingModeIR;
              }
              if (
                typeof layer.trackMatteType === 'string' &&
                VALID_TRACK_MATTE_TYPES.has(layer.trackMatteType as TrackMatteIR)
              ) {
                out.trackMatteType = layer.trackMatteType as TrackMatteIR;
              }
              if (typeof layer.trackMatteLayerId === 'string' && layer.trackMatteLayerId) {
                out.trackMatteLayerId = layer.trackMatteLayerId;
              }
              const effects = sanitizeEffects(layer.effects);
              if (effects && effects.length > 0) out.effects = effects;
              const startTime = sanitizeFiniteNumber(layer.startTime);
              if (startTime !== undefined) out.startTime = startTime;
              if (typeof layer.parentId === 'string' && layer.parentId) {
                out.parentId = layer.parentId;
              }
              const color = sanitizeOptionalRgb(layer.color);
              if (color) out.color = color;
              if (layer.width !== undefined) {
                out.width = clampFiniteNumber(layer.width, 1, 8192, 100);
              }
              if (layer.height !== undefined) {
                out.height = clampFiniteNumber(layer.height, 1, 8192, 100);
              }
              if (safeImage !== undefined) out.imageDataUrl = safeImage;
              if (safeVideo !== undefined) out.videoUrl = safeVideo;
              const videoDuration = sanitizeFiniteNumber(layer.videoDuration);
              if (videoDuration !== undefined && videoDuration > 0) {
                out.videoDuration = videoDuration;
              }
              if (typeof layer.videoLoop === 'boolean') out.videoLoop = layer.videoLoop;
              const textData = sanitizeTextData(layer.textData);
              if (textData) out.textData = textData;
              const textKeyframes = sanitizeTextKeyframes(layer.textKeyframes);
              if (textKeyframes && textKeyframes.length > 0) out.textKeyframes = textKeyframes;
              const shapes = sanitizeShapeItems(layer.shapes);
              if (shapes && shapes.length > 0) out.shapes = shapes;
              const shapeGroups = sanitizeShapeGroups(layer.shapeGroups);
              if (shapeGroups && shapeGroups.length > 0) out.shapeGroups = shapeGroups;
              safeLayers.push(out);
            }
          }
          return {
            id: typeof comp.id === 'string' && comp.id ? comp.id : 'comp',
            name: typeof comp.name === 'string' ? comp.name : 'Comp',
            width: Math.round(clampFiniteNumber(comp.width, 160, 3840, 1920)),
            height: Math.round(clampFiniteNumber(comp.height, 90, 2160, 1080)),
            duration: safeDuration,
            frameRate: clampFiniteNumber(comp.frameRate, 12, 60, 30),
            bgColor: sanitizeBgColor(comp.bgColor),
            layers: safeLayers,
          };
        })
    : [];

  let safeError: string | undefined;
  if (snapshot.error !== undefined && snapshot.error !== null) {
    safeError = safeCoerceString(snapshot.error, '沙箱返回了无效错误对象');
  }

  return {
    uiRoot: safeUiRoot,
    comps: safeComps,
    activeCompId: typeof snapshot.activeCompId === 'string' ? snapshot.activeCompId : null,
    logs: safeLogs,
    executionMs:
      typeof snapshot.executionMs === 'number' && Number.isFinite(snapshot.executionMs)
        ? snapshot.executionMs
        : 0,
    isolationMode: 'iframe-worker-csp',
    ...(safeError !== undefined ? { error: safeError } : {}),
  };
}

/**
 * Null-origin `<iframe sandbox="allow-scripts">` host document.
 * - Omitting `allow-same-origin` places execution in an opaque `null` origin
 *   with ZERO access to parent DOM, localStorage, sessionStorage, cookies, or `/api/admin/*`.
 * - Strict CSP (`connect-src 'none'`, `img-src 'none'`) enforces browser-level network egress blocking.
 * - Spawns an inner Blob Web Worker when permitted by the browser (double-layer isolation),
 *   gracefully falling back to in-iframe execution while preserving null-origin + CSP isolation.
 */
export function buildSandboxIframeSrcdoc(): string {
  return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline' 'unsafe-eval' blob:; worker-src blob:; connect-src 'none'; img-src 'none'; media-src 'none'; frame-src 'none';"></head><body><script>
(function() {
  var worker = null;
  var workerUrl = null;
  var workerBooted = false;
  var fallbackHandler = null;
  var ready = false;

  function revokeWorkerUrl() {
    if (workerUrl) {
      try { URL.revokeObjectURL(workerUrl); } catch (e) {}
      workerUrl = null;
    }
  }

  function sendToParent(data) {
    window.parent.postMessage({ __aeshSandbox: true, payload: data }, '*');
  }

  window.addEventListener('message', function(ev) {
    if (ev.source !== window.parent) return;
    var msg = ev.data;
    if (!msg || !msg.__aeshHost) return;

    if (msg.kind === 'dispose') {
      revokeWorkerUrl();
      if (worker) {
        try { worker.terminate(); } catch (e) {}
        worker = null;
      }
      fallbackHandler = null;
      return;
    }

    if (msg.kind === 'init' && !ready) {
      ready = true;
      var engineSrc = msg.engineSrc;
      var nonce = '';
      try {
        var arr = new Uint32Array(4);
        crypto.getRandomValues(arr);
        nonce = Array.prototype.map.call(arr, function(n){ return n.toString(36); }).join('_');
      } catch (e) {
        nonce = Math.random().toString(36).slice(2) + '_' + Date.now().toString(36) + '_' + Math.random().toString(36).slice(2);
      }
      var workerBootstrap =
        '(function(){\\n' +
        '  var __nonce = ' + JSON.stringify(nonce) + ';\\n' +
        '  var __postMessage = self.postMessage.bind(self);\\n' +
        '  var __addEventListener = self.addEventListener.bind(self);\\n' +
        '  var __engine = ' + engineSrc + ';\\n' +
        '  try {\\n' +
        '    var __proto = Object.getPrototypeOf(self);\\n' +
        '    if (__proto && "postMessage" in __proto) { try { delete __proto.postMessage; } catch(e) {} }\\n' +
        '    try { Object.defineProperty(self, "postMessage", { value: undefined, writable: false, configurable: false }); } catch(e) { self.postMessage = undefined; }\\n' +
        '    self.fetch = undefined; self.XMLHttpRequest = undefined; self.WebSocket = undefined; self.importScripts = undefined; self.EventSource = undefined;\\n' +
        '  } catch(e) {}\\n' +
        '  __engine(function(out){ __postMessage({ __nonce: __nonce, payload: out }); }, function(cb){ __addEventListener("message", function(e){ cb(e.data); }); }, "iframe-worker-csp");\\n' +
        '  __postMessage({ __nonce: __nonce, __workerBooted: true });\\n' +
        '})();';

      try {
        var blob = new Blob([workerBootstrap], { type: 'text/javascript' });
        workerUrl = URL.createObjectURL(blob);
        worker = new Worker(workerUrl);
        worker.onmessage = function(we) {
          var d = we.data;
          if (!d || typeof d !== 'object' || d.__nonce !== nonce) return;
          if (d.__workerBooted) {
            revokeWorkerUrl();
            if (!workerBooted) {
              workerBooted = true;
              sendToParent({ kind: 'ready' });
            }
            return;
          }
          sendToParent(d.payload);
        };
        worker.onerror = function(err) {
          revokeWorkerUrl();
          sendToParent({
            requestId: -1,
            snapshot: {
              uiRoot: null, comps: [], activeCompId: null,
              logs: [{ level: 'error', message: (err && err.message) || 'Worker error', timestamp: Date.now() }],
              executionMs: 0, isolationMode: 'iframe-worker-csp', error: (err && err.message) || 'Worker error'
            }
          });
        };
      } catch (e) {
        revokeWorkerUrl();
        // Fallback: run directly inside this null-origin CSP-locked iframe
        try {
          var bootFn = new Function('return (' + engineSrc + ')')();
          bootFn(
            function(out) { sendToParent(out); },
            function(cb) { fallbackHandler = cb; },
            'iframe-worker-csp'
          );
          sendToParent({ kind: 'ready' });
        } catch (fallbackInitErr) {
          var initMsg = String((fallbackInitErr && fallbackInitErr.message) || fallbackInitErr || 'Sandbox fallback init error');
          sendToParent({
            requestId: -1,
            snapshot: {
              uiRoot: null, comps: [], activeCompId: null,
              logs: [{ level: 'error', message: initMsg, timestamp: Date.now() }],
              executionMs: 0, isolationMode: 'iframe-worker-csp', error: initMsg
            }
          });
        }
      }
      return;
    }

    if (msg.kind === 'exec') {
      if (worker) {
        worker.postMessage(msg.payload);
      } else if (fallbackHandler) {
        try {
          fallbackHandler(msg.payload);
        } catch (err) {
          var errMsg = String((err && err.message) || err || 'Sandbox fallback error');
          sendToParent({
            requestId: msg.payload && msg.payload.requestId != null ? msg.payload.requestId : -1,
            snapshot: {
              uiRoot: null, comps: [], activeCompId: null,
              logs: [{ level: 'error', message: errMsg, timestamp: Date.now() }],
              executionMs: 0, isolationMode: 'iframe-worker-csp', error: errMsg
            }
          });
        }
      }
    }
  });

  sendToParent({ kind: 'boot' });
})();
</script></body></html>`;
}

export class AeSandboxClient {
  private iframe: HTMLIFrameElement | null = null;
  private sandboxEpoch = 0;
  private readyPromise: Promise<ReadyStatus> | null = null;
  private resolveReady: ((status: ReadyStatus) => void) | null = null;
  private readyTimer: ReturnType<typeof setTimeout> | null = null;
  private reqId = 1;
  private pending = new Map<number, PendingRequest>();
  private messageListener: ((ev: MessageEvent) => void) | null = null;
  private activeWhitelist: AssetUrlWhitelist = {
    imageUrls: new Set<string>(),
    videoUrls: new Set<string>(),
  };

  private ensureSandbox(expectedEpoch: number): Promise<ReadyStatus> {
    if (this.iframe && this.readyPromise) {
      return this.readyPromise;
    }

    this.readyPromise = new Promise<ReadyStatus>((resolve) => {
      this.resolveReady = resolve;
    });

    const iframe = document.createElement('iframe');
    iframe.setAttribute('sandbox', 'allow-scripts');
    iframe.style.display = 'none';
    iframe.setAttribute('aria-hidden', 'true');
    iframe.srcdoc = buildSandboxIframeSrcdoc();

    this.readyTimer = setTimeout(() => {
      this.readyTimer = null;
      if (expectedEpoch !== this.sandboxEpoch) return;
      if (this.resolveReady) {
        const res = this.resolveReady;
        this.resolveReady = null;
        res({ status: 'timeout' });
      }
      this.resetSandbox();
    }, EXECUTION_TIMEOUT_MS);

    const listener = (ev: MessageEvent) => {
      if (expectedEpoch !== this.sandboxEpoch) return;
      if (!this.iframe || this.iframe !== iframe || ev.source !== iframe.contentWindow) return;
      const msg = ev.data as { __aeshSandbox?: boolean; payload?: Record<string, unknown> } | null;
      if (!msg || !msg.__aeshSandbox || !msg.payload) return;

      const payload = msg.payload;
      if (payload.kind === 'boot') {
        iframe.contentWindow?.postMessage(
          {
            __aeshHost: true,
            kind: 'init',
            engineSrc: bootAeSandboxEngine.toString(),
          },
          '*',
        );
        return;
      }

      if (payload.kind === 'ready') {
        if (this.readyTimer) {
          clearTimeout(this.readyTimer);
          this.readyTimer = null;
        }
        this.resolveReady?.({ status: 'ready' });
        this.resolveReady = null;
        return;
      }

      const requestId = Number(payload.requestId);
      const snapshot = payload.snapshot as SandboxSnapshot | undefined;
      if (!snapshot) return;

      const entry = this.pending.get(requestId);
      if (entry) {
        clearTimeout(entry.timer);
        this.pending.delete(requestId);
        let sanitized: SandboxSnapshot;
        try {
          sanitized = sanitizeSnapshotAssets(snapshot, this.activeWhitelist);
        } catch {
          sanitized = makeSanitizeErrorSnapshot('沙箱快照解析失败');
        }
        entry.resolve(sanitized);
      } else if (requestId === -1) {
        let sanitized: SandboxSnapshot;
        try {
          sanitized = sanitizeSnapshotAssets(snapshot, this.activeWhitelist);
        } catch {
          sanitized = makeSanitizeErrorSnapshot('沙箱启动快照解析失败');
        }
        if (this.resolveReady) {
          const resolve = this.resolveReady;
          this.resolveReady = null;
          resolve({ status: 'error', snapshot: sanitized });
        }
        for (const [, p] of this.pending) {
          clearTimeout(p.timer);
          p.resolve(sanitized);
        }
        this.pending.clear();
        this.resetSandbox();
      }
    };

    this.messageListener = listener;
    window.addEventListener('message', listener);
    document.body.appendChild(iframe);
    this.iframe = iframe;

    return this.readyPromise;
  }

  private resetSandbox(terminalSnapshot?: SandboxSnapshot): void {
    this.sandboxEpoch += 1;
    if (this.readyTimer) {
      clearTimeout(this.readyTimer);
      this.readyTimer = null;
    }
    if (this.pending.size > 0) {
      const settlement = terminalSnapshot ?? makeCancelledSnapshot();
      for (const [, p] of this.pending) {
        clearTimeout(p.timer);
        p.resolve(settlement);
      }
      this.pending.clear();
    }
    if (this.resolveReady) {
      const resolve = this.resolveReady;
      this.resolveReady = null;
      resolve({ status: 'cancelled' });
    }
    this.readyPromise = null;
    if (this.messageListener) {
      window.removeEventListener('message', this.messageListener);
      this.messageListener = null;
    }
    if (this.iframe) {
      try {
        this.iframe.contentWindow?.postMessage({ __aeshHost: true, kind: 'dispose' }, '*');
      } catch {
        // Ignore teardown postMessage failure
      }
      this.iframe.remove();
      this.iframe = null;
    }
  }

  private async dispatch(
    payload:
      | { kind: 'run'; source: string; virtualAssets?: VirtualAssetsInput }
      | { kind: 'ui_event'; event: UIEventPayload },
  ): Promise<SandboxSnapshot> {
    const epoch = this.sandboxEpoch;
    const readyResult = await this.ensureSandbox(epoch);
    if (readyResult.status === 'timeout') {
      return makeTimeoutSnapshot(
        `双层强隔离沙箱初始化超过 ${EXECUTION_TIMEOUT_MS}ms，已自动销毁容器并取消执行。`,
        '沙箱初始化超时',
      );
    }
    if (readyResult.status === 'error') {
      return readyResult.snapshot;
    }
    if (readyResult.status === 'cancelled' || epoch !== this.sandboxEpoch) {
      return makeCancelledSnapshot();
    }

    const iframeWin = this.iframe?.contentWindow;
    if (!iframeWin) {
      return makeCancelledSnapshot();
    }

    const requestId = this.reqId++;

    return new Promise<SandboxSnapshot>((resolve) => {
      const timer = setTimeout(() => {
        this.pending.delete(requestId);
        if (epoch !== this.sandboxEpoch) {
          resolve(makeCancelledSnapshot());
          return;
        }
        const timeoutSnapshot = makeTimeoutSnapshot(
          `双层强隔离沙箱执行超过 ${EXECUTION_TIMEOUT_MS}ms（疑似死循环或重度阻塞），已自动强制销毁隔离容器。`,
          '执行超时，沙箱已强制终止',
        );
        this.resetSandbox(timeoutSnapshot);
        resolve(timeoutSnapshot);
      }, EXECUTION_TIMEOUT_MS);

      this.pending.set(requestId, { resolve, timer });
      iframeWin.postMessage(
        {
          __aeshHost: true,
          kind: 'exec',
          payload: { ...payload, requestId },
        },
        '*',
      );
    });
  }

  run(source: string, virtualAssets?: VirtualAssetsInput): Promise<SandboxSnapshot> {
    // Always spin up a fresh null-origin iframe + worker to prevent cross-script state leaks
    this.resetSandbox();
    this.activeWhitelist = collectVirtualAssetWhitelist(virtualAssets);
    return this.dispatch({ kind: 'run', source, virtualAssets });
  }

  sendUiEvent(event: UIEventPayload): Promise<SandboxSnapshot> {
    return this.dispatch({ kind: 'ui_event', event });
  }

  dispose(): void {
    this.resetSandbox();
  }
}
