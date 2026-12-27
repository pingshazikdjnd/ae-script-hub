export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';

export type SecurityClassification = 'safe' | 'privileged' | 'suspicious' | 'malicious';

export type ScriptStatus = 'auditing' | 'published' | 'flagged' | 'rejected';

export type PermissionCategory =
  | 'system_exec'
  | 'network'
  | 'filesystem'
  | 'dynamic_eval'
  | 'obfuscation'
  | 'binary_jsxbin'
  | 'ae_dom'
  | 'script_ui';

export interface StaticFinding {
  id: string;
  file?: string;
  category: PermissionCategory;
  severity: RiskLevel;
  title: string;
  detail: string;
  line: number;
  snippet: string;
}

export interface StaticScanReport {
  classification: SecurityClassification;
  riskLevel: RiskLevel;
  score: number; // 0 (safe) - 100 (critical)
  parserMode: 'ast' | 'regex-fallback';
  isJsxbin: boolean;
  permissions: PermissionCategory[];
  requirements: string[];
  scannedFiles: string[];
  findings: StaticFinding[];
  stats: {
    lines: number;
    bytes: number;
    hasScriptUI: boolean;
    hasCompOps: boolean;
    directives: string[];
  };
}

export interface AiAuditResult {
  verdict: SecurityClassification;
  confidence: number; // 0 - 1
  summary: string;
  tags: string[];
  reasons: string[];
  model: string;
  mode: 'workers-ai' | 'local-fallback';
  auditedAt: string;
}

export interface BundleFileMeta {
  name: string;
  role: 'entry' | 'companion_js' | 'asset';
  mimeType: string;
  byteSize: number;
  r2Key?: string;
}

export interface ScriptRecord {
  id: string;
  title: string;
  description: string;
  author: string;
  filename: string;
  byteSize: number;
  tags: string[];
  status: ScriptStatus;
  riskLevel: RiskLevel;
  staticReport: StaticScanReport;
  aiAudit: AiAuditResult | null;
  hasScriptUI: boolean;
  hasCompPreview: boolean;
  viewsCount: number;
  downloadsCount: number;
  likesCount: number;
  files?: BundleFileMeta[];
  isSample?: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface ScriptDetail extends ScriptRecord {
  source: string;
  companionSources?: Record<string, string>;
}

// ---------- ScriptUI IR ----------
export type ScriptUIControlType =
  | 'window'
  | 'panel'
  | 'group'
  | 'tabbedpanel'
  | 'tab'
  | 'statictext'
  | 'edittext'
  | 'button'
  | 'checkbox'
  | 'radiobutton'
  | 'slider'
  | 'dropdownlist'
  | 'listbox'
  | 'progressbar';

export interface ScriptUINode {
  id: string;
  type: ScriptUIControlType;
  text?: string;
  title?: string;
  value?: number | boolean | string;
  minvalue?: number;
  maxvalue?: number;
  selectionIndex?: number;
  items?: string[];
  orientation?: 'row' | 'column' | 'stack';
  alignChildren?: string | [string, string];
  alignment?: string | [string, string];
  spacing?: number;
  margins?: number | number[];
  preferredSize?: [number, number];
  enabled: boolean;
  visible: boolean;
  helpTip?: string;
  multiline?: boolean;
  hasOnClick?: boolean;
  hasOnChange?: boolean;
  children: ScriptUINode[];
}

// ---------- AE Composition & Scene IR ----------
export type EasingKind = 'linear' | 'easeIn' | 'easeOut' | 'easeInOut' | 'hold';

export interface KeyframeIR<T> {
  time: number;
  value: T;
  easing: EasingKind;
}

export interface AnimatedPropIR<T> {
  value: T;
  keyframes: KeyframeIR<T>[];
  expression?: string;
}

export type BlendingModeIR =
  | 'normal'
  | 'add'
  | 'screen'
  | 'multiply'
  | 'overlay'
  | 'darken'
  | 'lighten';

export type TrackMatteIR = 'none' | 'alpha' | 'alphaInverted' | 'luma' | 'lumaInverted';

export interface LayerEffectIR {
  kind: 'gaussianBlur' | 'glow' | 'dropShadow' | 'fill' | 'other';
  name: string;
  matchName: string;
  enabled: boolean;
  blurriness?: number;
  glowRadius?: number;
  glowIntensity?: number;
  glowColor?: [number, number, number];
  shadowColor?: [number, number, number];
  shadowOpacity?: number; // 0 - 1
  shadowDirection?: number; // degrees (AE convention: 0=up, 135=bottom-right)
  shadowDistance?: number;
  shadowSoftness?: number;
  fillColor?: [number, number, number];
  fillOpacity?: number; // 0 - 1
}

export interface ShapeItemIR {
  kind: 'rect' | 'ellipse' | 'path' | 'fill' | 'stroke' | 'trim';
  name?: string;
  size?: [number, number];
  position?: [number, number];
  roundness?: number;
  vertices?: [number, number][];
  inTangents?: [number, number][];
  outTangents?: [number, number][];
  closed?: boolean;
  color?: [number, number, number];
  opacity?: number;
  strokeWidth?: number;
  trimStart?: number;
  trimEnd?: number;
  trimOffset?: number;
}

export interface ShapeGroupIR {
  name?: string;
  items: ShapeItemIR[];
  subgroups?: ShapeGroupIR[];
}

export interface TextDataIR {
  text: string;
  fontSize: number;
  fillColor: [number, number, number];
  font?: string;
  justification?: 'left' | 'center' | 'right';
  applyStroke?: boolean;
  strokeColor?: [number, number, number];
  strokeWidth?: number;
}

export interface LayerTransformIR {
  anchorPoint: AnimatedPropIR<[number, number]>;
  position: AnimatedPropIR<[number, number]>;
  scale: AnimatedPropIR<[number, number]>;
  rotation: AnimatedPropIR<number>;
  opacity: AnimatedPropIR<number>;
}

export interface LayerIR {
  id: string;
  index: number;
  name: string;
  kind: 'solid' | 'text' | 'shape' | 'null' | 'audio' | 'image' | 'video';
  enabled: boolean;
  blendingMode?: BlendingModeIR;
  trackMatteType?: TrackMatteIR;
  trackMatteLayerId?: string;
  effects?: LayerEffectIR[];
  inPoint: number;
  outPoint: number;
  startTime?: number;
  parentId?: string;
  color?: [number, number, number];
  width?: number;
  height?: number;
  imageDataUrl?: string;
  videoUrl?: string;
  videoDuration?: number;
  videoLoop?: boolean;
  textData?: TextDataIR;
  textKeyframes?: KeyframeIR<TextDataIR>[];
  shapes?: ShapeItemIR[];
  shapeGroups?: ShapeGroupIR[];
  transform: LayerTransformIR;
}

export interface VirtualVideoAssetMeta {
  url: string;
  name: string;
  width: number;
  height: number;
  duration: number;
}

export interface VirtualAssetsInput {
  coverDataUrl?: string;
  coverName?: string;
  coverWidth?: number;
  coverHeight?: number;
  lrcText?: string;
  lrcName?: string;
  audioName?: string;
  audioDuration?: number;
  videoUrl?: string;
  videoName?: string;
  videoWidth?: number;
  videoHeight?: number;
  videoDuration?: number;
  videos?: Record<string, VirtualVideoAssetMeta>;
}

export interface CompIR {
  id: string;
  name: string;
  width: number;
  height: number;
  duration: number;
  frameRate: number;
  bgColor: [number, number, number];
  layers: LayerIR[];
}

export interface ConsoleEntry {
  level: 'info' | 'warn' | 'error' | 'security';
  message: string;
  timestamp: number;
}

export interface SandboxSnapshot {
  uiRoot: ScriptUINode | null;
  comps: CompIR[];
  activeCompId: string | null;
  logs: ConsoleEntry[];
  executionMs: number;
  isolationMode?: 'iframe-worker-csp' | 'worker';
  error?: string;
  cancelled?: boolean;
}

export type UIEventPayload =
  | { type: 'click'; nodeId: string }
  | { type: 'change'; nodeId: string; value: string | number | boolean }
  | { type: 'select'; nodeId: string; index: number };

// ---------- Versions, Diff & Community Feedback ----------
export interface ScriptVersionRecord {
  id: string;
  scriptId: string;
  versionNumber: number;
  versionLabel: string;
  changelog: string;
  filename: string;
  byteSize: number;
  riskLevel: RiskLevel;
  createdAt: string;
  isCurrent?: boolean;
}

export interface DiffLine {
  type: 'equal' | 'add' | 'remove';
  oldLine?: number;
  newLine?: number;
  text: string;
}

export interface DiffResult {
  lines: DiffLine[];
  added: number;
  removed: number;
  unchanged: number;
}

export type FeedbackVerdict = 'works' | 'issue' | 'comment';

export interface ScriptFeedbackRecord {
  id: string;
  scriptId: string;
  authorName: string;
  aeVersion: string;
  osPlatform: string;
  verdict: FeedbackVerdict;
  content: string;
  isPinned: boolean;
  authorReply?: string | null;
  authorRepliedAt?: string | null;
  createdAt: string;
}

// ---------- VFX Short Effect Clips Library ----------
export type VfxBlendHint = 'screen_add' | 'luma_matte' | 'alpha' | 'normal';

export type VfxClipStatus = 'published' | 'hidden';

export interface VfxClipRecord {
  id: string;
  title: string;
  description: string;
  author: string;
  filename: string;
  mimeType: string;
  byteSize: number;
  durationSec: number;
  width: number;
  height: number;
  blendHint: VfxBlendHint;
  tags: string[];
  hasPoster: boolean;
  status: VfxClipStatus;
  downloadsCount: number;
  likesCount: number;
  createdAt: string;
  updatedAt: string;
}
