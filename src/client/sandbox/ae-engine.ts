import type {
  AnimatedPropIR,
  BlendingModeIR,
  CompIR,
  ConsoleEntry,
  EasingKind,
  LayerEffectIR,
  LayerIR,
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

/**
 * Self-contained AE ExtendScript + ScriptUI + AE DOM simulation engine.
 * IMPORTANT: Keep this function 100% self-contained (zero outer runtime imports/closures)
 * because sandbox-client.ts serializes `bootAeSandboxEngine.toString()` to run inside
 * a null-origin `<iframe sandbox="allow-scripts">` + strict CSP + Blob Worker.
 */
export function bootAeSandboxEngine(
  postOut: (msg: unknown) => void,
  onIn: (handler: (data: unknown) => void) => void,
  isolationMode: 'iframe-worker-csp' | 'worker',
): void {
  type SandboxRequest =
    | { kind: 'run'; requestId: number; source: string; virtualAssets?: VirtualAssetsInput }
    | { kind: 'ui_event'; requestId: number; event: UIEventPayload };

  const VALID_CONTROL_TYPES = new Set<string>([
    'window',
    'panel',
    'group',
    'tabbedpanel',
    'tab',
    'statictext',
    'edittext',
    'button',
    'checkbox',
    'radiobutton',
    'slider',
    'dropdownlist',
    'listbox',
    'progressbar',
  ]);

  const VIRTUAL_DEMO_LRC = `[ti:慢慢喜欢你]
[ar:奶绿]
[00:00.00]书里总爱写到喜出望外的傍晚
[00:03.20]骑的单车还有他和她的对谈
[00:06.50]女孩的白色衣裳 男孩爱看她穿
[00:10.00]好多桥段 好多都浪漫
[00:13.50]慢慢喜欢你 慢慢的亲密
[00:17.20]慢慢聊自己 慢慢和你走在一起
[00:21.00]慢慢我想配合你 慢慢把我给你
[00:25.00]慢慢喜欢你 慢慢的回忆
`;

  function preprocessExtendScript(source: string) {
    const isJsxbin = /@jsxbin@/i.test(source.slice(0, 256));
    const directives: string[] = [];
    const transformed = source.split(/\r?\n/).map((line) => {
      const trimmed = line.trim();
      if (/^#(target|targetengine|script|include|includepath|strict)\b/i.test(trimmed)) {
        directives.push(trimmed);
        return `/* directive: ${trimmed.replace(/\*\//g, '* /')} */`;
      }
      return line;
    });
    return { code: transformed.join('\n'), directives, isJsxbin };
  }

  function utf8ToBinaryString(str: string): string {
    const bytes = new TextEncoder().encode(str);
    let out = '';
    for (let i = 0; i < bytes.length; i++) {
      out += String.fromCharCode(bytes[i]);
    }
    return out;
  }

  function normalizeControlType(raw: string): ScriptUIControlType {
    const lower = String(raw || 'group').toLowerCase().trim();
    if (lower === 'palette' || lower === 'dialog') return 'window';
    if (VALID_CONTROL_TYPES.has(lower)) return lower as ScriptUIControlType;
    return 'group';
  }

  function normalizeBlendMode(raw: unknown): BlendingModeIR {
    const s = String(raw || 'normal').toLowerCase();
    if (s === 'add' || s === 'classic_color_dodge' || s === 'linear_dodge') return 'add';
    if (s === 'screen') return 'screen';
    if (s === 'multiply') return 'multiply';
    if (s === 'overlay' || s === 'soft_light' || s === 'hard_light') return 'overlay';
    if (s === 'darken') return 'darken';
    if (s === 'lighten') return 'lighten';
    return 'normal';
  }

  function normalizeTrackMatte(raw: unknown): TrackMatteIR {
    const s = String(raw || 'none').toLowerCase().replace(/[^a-z]/g, '');
    if (s === 'alpha') return 'alpha';
    if (s === 'alphainverted') return 'alphaInverted';
    if (s === 'luma') return 'luma';
    if (s === 'lumainverted') return 'lumaInverted';
    return 'none';
  }

  function clampColor(c: unknown, fallback: [number, number, number]): [number, number, number] {
    if (Array.isArray(c) && c.length >= 3) {
      return [
        Math.max(0, Math.min(1, Number(c[0]) || 0)),
        Math.max(0, Math.min(1, Number(c[1]) || 0)),
        Math.max(0, Math.min(1, Number(c[2]) || 0)),
      ];
    }
    return fallback;
  }

  // ---------- ScriptUI Resource String Recursive-Descent Parser ----------
  interface ParsedResNode {
    typeName: string;
    props: Record<string, unknown>;
    children: { key: string; node: ParsedResNode }[];
  }

  function isResourceString(raw: unknown): raw is string {
    return typeof raw === 'string' && raw.indexOf('{') !== -1 && raw.indexOf('}') !== -1;
  }

  function parseResourceString(input: string): ParsedResNode | null {
    let i = 0;
    const len = input.length;
    const MAX_DEPTH = 64;
    const MAX_NODES = 2000;
    let nodeCount = 0;
    const FORBIDDEN_RES_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

    function skipWs() {
      while (i < len) {
        const ch = input[i];
        if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
          i++;
        } else if (ch === '/' && input[i + 1] === '/') {
          i += 2;
          while (i < len && input[i] !== '\n') i++;
        } else if (ch === '/' && input[i + 1] === '*') {
          i += 2;
          while (i < len && !(input[i] === '*' && input[i + 1] === '/')) i++;
          i += 2;
        } else {
          break;
        }
      }
    }

    function readIdent(): string {
      skipWs();
      const start = i;
      while (i < len && /[A-Za-z0-9_$]/.test(input[i])) i++;
      return input.slice(start, i);
    }

    function readString(): string {
      const quote = input[i++];
      let out = '';
      while (i < len && input[i] !== quote) {
        if (input[i] === '\\' && i + 1 < len) {
          const next = input[i + 1];
          out += next === 'n' ? '\n' : next === 't' ? '\t' : next;
          i += 2;
        } else {
          out += input[i++];
        }
      }
      if (input[i] === quote) i++;
      return out;
    }

    function readValue(depth: number): unknown {
      if (depth > MAX_DEPTH || ++nodeCount > MAX_NODES) return undefined;
      skipWs();
      if (i >= len) return undefined;
      const ch = input[i];
      if (ch === "'" || ch === '"') return readString();
      if (ch === '[') {
        i++;
        const arr: unknown[] = [];
        while (i < len) {
          if (++nodeCount > MAX_NODES) break;
          const iterStart = i;
          skipWs();
          if (i >= len) break;
          if (input[i] === ']') {
            i++;
            break;
          }
          const valStart = i;
          const val = readValue(depth + 1);
          if (i > valStart) {
            arr.push(val);
          }
          skipWs();
          if (input[i] === ',') i++;
          if (i <= iterStart) i++;
        }
        return arr;
      }
      if (ch === '{') {
        i++;
        const obj: Record<string, unknown> = {};
        while (i < len) {
          if (++nodeCount > MAX_NODES) break;
          const iterStart = i;
          skipWs();
          if (i >= len) break;
          if (input[i] === '}') {
            i++;
            break;
          }
          const k = input[i] === "'" || input[i] === '"' ? readString() : readIdent();
          if (!k) {
            i++;
            continue;
          }
          skipWs();
          if (input[i] === ':') i++;
          const val = readValue(depth + 1);
          if (!FORBIDDEN_RES_KEYS.has(k)) {
            obj[k] = val;
          }
          skipWs();
          if (input[i] === ',') i++;
          if (i <= iterStart) i++;
        }
        return obj;
      }
      if (/[-0-9.]/.test(ch)) {
        const start = i;
        while (i < len && /[-0-9.eE+]/.test(input[i])) i++;
        return Number(input.slice(start, i));
      }
      const word = readIdent();
      if (word === 'true') return true;
      if (word === 'false') return false;
      if (word === 'null') return null;
      return word;
    }

    function readNode(typeName: string, depth: number): ParsedResNode {
      skipWs();
      const props: Record<string, unknown> = {};
      const children: { key: string; node: ParsedResNode }[] = [];
      if (depth > MAX_DEPTH || ++nodeCount > MAX_NODES || input[i] !== '{') {
        return { typeName, props, children };
      }
      i++; // consume '{'
      while (i < len) {
        if (++nodeCount > MAX_NODES) break;
        const iterStart = i;
        skipWs();
        if (i >= len) break;
        if (input[i] === '}') {
          i++;
          break;
        }
        const key = input[i] === "'" || input[i] === '"' ? readString() : readIdent();
        if (!key) {
          i++;
          continue;
        }
        skipWs();
        if (input[i] === ':') {
          i++;
          skipWs();
          // Lookahead: is this a child control (`ChildType { ... }`) or a plain property?
          const savePos = i;
          const maybeType = readIdent();
          skipWs();
          if (maybeType && input[i] === '{') {
            const childNode = readNode(maybeType, depth + 1);
            children.push({ key, node: childNode });
          } else {
            i = savePos;
            const propVal = readValue(depth + 1);
            if (!FORBIDDEN_RES_KEYS.has(key)) {
              props[key] = propVal;
            }
          }
        }
        skipWs();
        if (input[i] === ',') i++;
        if (i <= iterStart) i++;
      }
      return { typeName, props, children };
    }

    skipWs();
    const rootType = readIdent();
    if (!rootType) return null;
    skipWs();
    if (input[i] !== '{') return null;
    return readNode(rootType, 0);
  }

  // ---------- Runtime State ----------
  let logs: ConsoleEntry[] = [];
  let nodeSeq = 1;
  let compSeq = 1;
  let layerSeq = 1;
  let uiRegistry = new Map<string, MockScriptUINode>();
  let activeUiRoot: MockScriptUINode | null = null;
  let comps: MockComp[] = [];
  let activeComp: MockComp | null = null;
  let activeAllowedImageUrl: ((u: unknown) => string | undefined) = () => undefined;
  let activeAllowedVideoUrl: ((u: unknown) => string | undefined) = () => undefined;

  const MAX_IR_DEPTH = 64;

  function safeTextString(val: unknown): string {
    if (typeof val === 'string') return val;
    if (val === null || val === undefined) return '';
    try {
      return String(val);
    } catch {
      return '';
    }
  }

  function pushLog(level: ConsoleEntry['level'], message: string) {
    logs.push({ level, message: String(message), timestamp: Date.now() });
    if (logs.length > 140) logs.shift();
  }

  class MockScriptUINode {
    [dynamicChild: string]: unknown;
    __id: string;
    __type: ScriptUIControlType;
    text: string;
    title: string;
    value: number | boolean | string;
    minvalue: number;
    maxvalue: number;
    items: { text: string; index: number }[];
    private _selectionIndex: number;
    orientation: 'row' | 'column' | 'stack';
    alignChildren: string | [string, string];
    alignment: string | [string, string];
    spacing: number;
    margins: number | number[];
    preferredSize?: [number, number];
    size?: [number, number];
    enabled: boolean;
    visible: boolean;
    helpTip?: string;
    multiline: boolean;
    children: MockScriptUINode[];
    onClick?: () => void;
    onChange?: () => void;
    onChanging?: () => void;
    layout: { layout: () => void; resize: () => void };
    graphics: Record<string, unknown>;

    constructor(
      type: ScriptUIControlType,
      textOrTitle = '',
      extra?: {
        value?: number | boolean | string;
        min?: number;
        max?: number;
        items?: string[];
        multiline?: boolean;
      },
    ) {
      this.__id = `ui-${nodeSeq++}`;
      this.__type = type;
      this.text = textOrTitle;
      this.title = textOrTitle;
      this.value =
        extra?.value ??
        (type === 'checkbox' || type === 'radiobutton'
          ? false
          : type === 'slider' || type === 'progressbar'
            ? 0
            : textOrTitle);
      this.minvalue = extra?.min ?? 0;
      this.maxvalue = extra?.max ?? 100;
      this.items = (extra?.items ?? []).map((t, index) => ({ text: String(t), index }));
      this._selectionIndex = this.items.length > 0 ? 0 : -1;
      this.orientation = type === 'group' ? 'row' : 'column';
      this.alignChildren = ['fill', 'top'];
      this.alignment = ['fill', 'top'];
      this.spacing = 8;
      this.margins = type === 'window' ? 12 : 8;
      this.enabled = true;
      this.visible = true;
      this.multiline = Boolean(extra?.multiline);
      this.children = [];
      this.layout = { layout: () => {}, resize: () => {} };
      this.graphics = {
        BrushType: { SOLID_COLOR: 0 },
        PenType: { SOLID_COLOR: 0 },
        newBrush: () => ({}),
        newPen: () => ({}),
        backgroundColor: null,
        foregroundColor: null,
      };
      uiRegistry.set(this.__id, this);
    }

    get selection(): { text: string; index: number } | null {
      if (this._selectionIndex < 0 || this._selectionIndex >= this.items.length) return null;
      return this.items[this._selectionIndex] ?? null;
    }

    set selection(val: number | { index: number } | null) {
      if (typeof val === 'number') {
        this._selectionIndex = val;
      } else if (val && typeof val === 'object' && typeof val.index === 'number') {
        this._selectionIndex = val.index;
      } else {
        this._selectionIndex = -1;
      }
    }

    applyResourceTree(res: ParsedResNode): void {
      const p = res.props;
      if (typeof p.text === 'string') {
        this.text = p.text;
        this.title = p.text;
      }
      if (typeof p.title === 'string') this.title = p.title;
      if (p.orientation === 'row' || p.orientation === 'column' || p.orientation === 'stack') {
        this.orientation = p.orientation;
      }
      if (p.alignChildren !== undefined) this.alignChildren = p.alignChildren as string | [string, string];
      if (p.alignment !== undefined) this.alignment = p.alignment as string | [string, string];
      if (typeof p.spacing === 'number') this.spacing = p.spacing;
      if (p.margins !== undefined) this.margins = p.margins as number | number[];
      if (Array.isArray(p.preferredSize) && p.preferredSize.length >= 2) {
        this.preferredSize = [Number(p.preferredSize[0]) || 100, Number(p.preferredSize[1]) || 24];
      }
      if (typeof p.value === 'number' || typeof p.value === 'boolean' || typeof p.value === 'string') {
        this.value = p.value;
      }
      if (typeof p.minvalue === 'number') this.minvalue = p.minvalue;
      if (typeof p.maxvalue === 'number') this.maxvalue = p.maxvalue;
      if (typeof p.enabled === 'boolean') this.enabled = p.enabled;
      if (typeof p.visible === 'boolean') this.visible = p.visible;
      if (typeof p.helpTip === 'string') this.helpTip = p.helpTip;

      const propsObj = (p.properties && typeof p.properties === 'object' ? p.properties : {}) as Record<string, unknown>;
      if (propsObj.multiline) this.multiline = true;
      const itemsRaw = Array.isArray(propsObj.items) ? propsObj.items : Array.isArray(p.items) ? p.items : null;
      if (itemsRaw) {
        this.items = itemsRaw.map((t, index) => ({ text: String(t), index }));
        this._selectionIndex = this.items.length > 0 ? 0 : -1;
      }
      if (typeof p.selection === 'number') {
        this._selectionIndex = p.selection;
      }

      const RESERVED_UI_NODE_KEYS = new Set([
        '__proto__',
        'constructor',
        'prototype',
        'children',
        'toIR',
        'add',
        'layout',
        '__id',
        '__type',
        'items',
        'selection',
      ]);

      for (const ch of res.children) {
        const childType = normalizeControlType(ch.node.typeName);
        const childNode = new MockScriptUINode(childType);
        childNode.applyResourceTree(ch.node);
        this.children.push(childNode);
        if (!RESERVED_UI_NODE_KEYS.has(ch.key) && !(ch.key in this)) {
          this[ch.key] = childNode;
        }
      }
    }

    add(
      typeRaw: string,
      bounds?: unknown,
      arg3?: unknown,
      arg4?: unknown,
      arg5?: unknown,
    ): MockScriptUINode | { text: string; index: number } {
      if (isResourceString(typeRaw)) {
        const parsed = parseResourceString(typeRaw);
        if (parsed) {
          const node = new MockScriptUINode(normalizeControlType(parsed.typeName));
          node.applyResourceTree(parsed);
          this.children.push(node);
          return node;
        }
      }

      if (String(typeRaw).toLowerCase() === 'item') {
        const item = { text: String(bounds ?? arg3 ?? ''), index: this.items.length };
        this.items.push(item);
        if (this._selectionIndex === -1) this._selectionIndex = 0;
        return item;
      }

      const type = normalizeControlType(typeRaw);
      let node: MockScriptUINode;

      if (type === 'slider') {
        const val = typeof arg3 === 'number' ? arg3 : 50;
        const min = typeof arg4 === 'number' ? arg4 : 0;
        const max = typeof arg5 === 'number' ? arg5 : 100;
        node = new MockScriptUINode('slider', '', { value: val, min, max });
      } else if (type === 'progressbar') {
        const val = typeof arg3 === 'number' ? arg3 : 0;
        const max = typeof arg4 === 'number' ? arg4 : 100;
        node = new MockScriptUINode('progressbar', '', { value: val, min: 0, max });
      } else if (type === 'dropdownlist' || type === 'listbox') {
        const items = Array.isArray(arg3) ? arg3.map(String) : [];
        node = new MockScriptUINode(type, '', { items });
      } else if (type === 'edittext') {
        const props = (arg4 && typeof arg4 === 'object' ? arg4 : {}) as Record<string, unknown>;
        node = new MockScriptUINode('edittext', typeof arg3 === 'string' ? arg3 : '', {
          multiline: Boolean(props.multiline),
        });
      } else {
        const label = typeof arg3 === 'string' ? arg3 : '';
        node = new MockScriptUINode(type, label);
      }

      if (Array.isArray(bounds) && bounds.length === 4) {
        const w = Number(bounds[2]) - Number(bounds[0]);
        const h = Number(bounds[3]) - Number(bounds[1]);
        if (w > 0 && h > 0) node.preferredSize = [w, h];
      }

      this.children.push(node);
      return node;
    }

    center(): void {}
    show(): void {
      activeUiRoot = this;
    }
    close(): void {}

    toIR(visited: WeakSet<object> = new WeakSet(), depth = 0): ScriptUINode {
      visited.add(this);
      const childIRs: ScriptUINode[] = [];
      if (depth < MAX_IR_DEPTH && Array.isArray(this.children)) {
        for (let i = 0; i < this.children.length; i++) {
          const c = this.children[i];
          if (c && typeof c === 'object' && typeof c.toIR === 'function' && !visited.has(c)) {
            childIRs.push(c.toIR(visited, depth + 1));
          }
        }
      }
      return {
        id: this.__id,
        type: this.__type,
        text: this.text,
        title: this.title,
        value: this.value,
        minvalue: this.minvalue,
        maxvalue: this.maxvalue,
        selectionIndex: this._selectionIndex,
        items: Array.isArray(this.items)
          ? this.items.map((i) => (i && typeof i === 'object' ? safeTextString(i.text) : safeTextString(i)))
          : [],
        orientation: this.orientation,
        alignChildren: this.alignChildren,
        alignment: this.alignment,
        spacing: this.spacing,
        margins: this.margins,
        preferredSize: this.preferredSize ?? this.size,
        enabled: this.enabled,
        visible: this.visible,
        helpTip: this.helpTip,
        multiline: this.multiline,
        hasOnClick: typeof this.onClick === 'function',
        hasOnChange: typeof this.onChange === 'function' || typeof this.onChanging === 'function',
        children: childIRs,
      };
    }
  }

  function coerceTextDocument(val: unknown, template?: MockTextDocument): MockTextDocument {
    if (val instanceof MockTextDocument) {
      return val.clone();
    }
    const base = template instanceof MockTextDocument ? template.clone() : new MockTextDocument();
    if (val && typeof val === 'object') {
      const obj = val as Record<string, unknown>;
      base.text = 'text' in obj ? safeTextString(obj.text) : safeTextString(val);
      if (typeof obj.fontSize === 'number' && Number.isFinite(obj.fontSize)) {
        base.fontSize = obj.fontSize;
      }
      if (Array.isArray(obj.fillColor)) {
        base.fillColor = clampColor(obj.fillColor, base.fillColor);
      }
      if (typeof obj.font === 'string') {
        base.font = obj.font;
      }
      if (obj.justification === 'left' || obj.justification === 'center' || obj.justification === 'right') {
        base.justification = obj.justification;
      }
      if (typeof obj.applyStroke === 'boolean') {
        base.applyStroke = obj.applyStroke;
      }
      if (Array.isArray(obj.strokeColor)) {
        base.strokeColor = clampColor(obj.strokeColor, base.strokeColor);
      }
      if (typeof obj.strokeWidth === 'number' && Number.isFinite(obj.strokeWidth)) {
        base.strokeWidth = obj.strokeWidth;
      }
      return base;
    }
    base.text = safeTextString(val);
    return base;
  }

  class MockShape {
    vertices: [number, number][];
    inTangents: [number, number][];
    outTangents: [number, number][];
    closed: boolean;

    constructor() {
      this.vertices = [];
      this.inTangents = [];
      this.outTangents = [];
      this.closed = true;
    }
  }

  class MockTextDocument {
    text: string;
    fontSize: number;
    fillColor: [number, number, number];
    font: string;
    justification: 'left' | 'center' | 'right';
    applyFill: boolean;
    applyStroke: boolean;
    strokeOverFill: boolean;
    strokeColor: [number, number, number];
    strokeWidth: number;
    tracking: number;

    constructor(init?: string | Partial<MockTextDocument>) {
      const obj = typeof init === 'string' ? undefined : init;
      this.text = typeof init === 'string' ? init : (obj?.text ?? 'Text Layer');
      this.fontSize = obj?.fontSize ?? 56;
      this.fillColor = obj?.fillColor ? [...obj.fillColor] : [1, 1, 1];
      this.font = obj?.font ?? 'Inter';
      this.justification = obj?.justification ?? 'center';
      this.applyFill = obj?.applyFill ?? true;
      this.applyStroke = obj?.applyStroke ?? false;
      this.strokeOverFill = obj?.strokeOverFill ?? false;
      this.strokeColor = obj?.strokeColor ? [...obj.strokeColor] : [1, 1, 1];
      this.strokeWidth = obj?.strokeWidth ?? 0;
      this.tracking = obj?.tracking ?? 0;
    }

    resetCharStyle(): void {
      this.applyStroke = false;
      this.strokeWidth = 0;
      this.tracking = 0;
    }

    clone(): MockTextDocument {
      return new MockTextDocument(this);
    }

    toIR(): TextDataIR {
      return {
        text: safeTextString(this.text),
        fontSize: Number(this.fontSize) || 32,
        fillColor: clampColor(this.fillColor, [1, 1, 1]),
        font: this.font,
        justification: this.justification,
        applyStroke: this.applyStroke,
        strokeColor: clampColor(this.strokeColor, [1, 1, 1]),
        strokeWidth: Number(this.strokeWidth) || 0,
      };
    }
  }

  class MockProperty<T> {
    name: string;
    protected _value: T;
    private _isTextDoc: boolean;
    keyframes: { time: number; value: T; easing: EasingKind }[];
    expression?: string;

    constructor(name: string, initialValue: T) {
      this.name = name;
      this._value = initialValue;
      this._isTextDoc = initialValue instanceof MockTextDocument;
      this.keyframes = [];
    }

    private normalizeValue(v: T): T {
      if (this._isTextDoc) {
        const template = this._value instanceof MockTextDocument ? this._value : undefined;
        return coerceTextDocument(v, template) as unknown as T;
      }
      return v instanceof MockTextDocument ? (v.clone() as unknown as T) : v;
    }

    get value(): T {
      if (this._value instanceof MockTextDocument) {
        return this._value.clone() as unknown as T;
      }
      return this._value;
    }

    set value(v: T) {
      this._value = this.normalizeValue(v);
    }

    get numKeys(): number {
      return this.keyframes.length;
    }

    setValue(v: T): void {
      this.value = v;
    }

    setValueAtTime(time: number, v: T): void {
      const t = Number(time) || 0;
      const stored = this.normalizeValue(v);
      const existing = this.keyframes.find((k) => Math.abs(k.time - t) < 0.0001);
      if (existing) {
        existing.value = stored;
      } else {
        this.keyframes.push({ time: t, value: stored, easing: 'easeInOut' });
        this.keyframes.sort((a, b) => a.time - b.time);
      }
      this._value = stored;
    }

    setValuesAtTimes(times: number[], values: T[]): void {
      const len = Math.min(times.length, values.length);
      for (let i = 0; i < len; i++) {
        this.setValueAtTime(times[i], values[i]);
      }
    }

    setInterpolationTypeAtKey(keyIndex: number, inType?: unknown): void {
      const k = this.keyframes[keyIndex - 1];
      if (k && inType === 'HOLD') k.easing = 'hold';
      if (k && inType === 'LINEAR') k.easing = 'linear';
    }

    setTemporalEaseAtKey(): void {}

    toIR(): AnimatedPropIR<T> {
      return {
        value: this._value,
        keyframes: this.keyframes.map((k) => ({ ...k })),
        expression: this.expression,
      };
    }
  }

  class MockShapePropertyGroup {
    matchName: string;
    name: string;
    enabled: boolean;
    private children: MockShapePropertyGroup[];
    private props: Map<string, MockProperty<unknown>>;

    constructor(matchName: string) {
      this.matchName = matchName;
      this.name = matchName;
      this.enabled = true;
      this.children = [];
      this.props = new Map();
      const lower = matchName.toLowerCase();
      if (matchName.includes('Rect')) {
        this.props.set('Size', new MockProperty('Size', [200, 100]));
        this.props.set('Position', new MockProperty('Position', [0, 0]));
        this.props.set('Roundness', new MockProperty('Roundness', 0));
      } else if (matchName.includes('Ellipse')) {
        this.props.set('Size', new MockProperty('Size', [160, 160]));
        this.props.set('Position', new MockProperty('Position', [0, 0]));
      } else if (matchName === 'ADBE Vector Shape - Group' || lower === 'path') {
        this.props.set('Path', new MockProperty('Path', new MockShape()));
      } else if (matchName === 'ADBE Fill' || lower === 'fill') {
        this.props.set('Color', new MockProperty('Color', [1, 0, 0]));
        this.props.set('Opacity', new MockProperty('Opacity', 1));
      } else if (matchName.includes('Fill')) {
        this.props.set('Color', new MockProperty('Color', [0.35, 0.62, 1]));
        this.props.set('Opacity', new MockProperty('Opacity', 100));
      } else if (matchName.includes('Stroke')) {
        this.props.set('Color', new MockProperty('Color', [1, 1, 1]));
        this.props.set('Opacity', new MockProperty('Opacity', 100));
        this.props.set('Stroke Width', new MockProperty('Stroke Width', 3));
      } else if (matchName.includes('Trim')) {
        this.props.set('Start', new MockProperty('Start', 0));
        this.props.set('End', new MockProperty('End', 100));
        this.props.set('Offset', new MockProperty('Offset', 0));
      } else if (lower.includes('blur')) {
        this.props.set('Blurriness', new MockProperty('Blurriness', 0));
      } else if (matchName === 'ADBE Glo2' || lower.includes('glow')) {
        this.props.set('Glow Threshold', new MockProperty('Glow Threshold', 60));
        this.props.set('Glow Radius', new MockProperty('Glow Radius', 16));
        this.props.set('Glow Intensity', new MockProperty('Glow Intensity', 1.2));
      } else if (matchName === 'ADBE Drop Shadow' || lower.includes('drop shadow')) {
        this.props.set('Shadow Color', new MockProperty('Shadow Color', [0, 0, 0]));
        this.props.set('Opacity', new MockProperty('Opacity', 153));
        this.props.set('Direction', new MockProperty('Direction', 135));
        this.props.set('Distance', new MockProperty('Distance', 12));
        this.props.set('Softness', new MockProperty('Softness', 16));
      }
    }

    get numProperties(): number {
      return this.children.length;
    }

    addProperty(matchName: string): MockShapePropertyGroup {
      const child = new MockShapePropertyGroup(matchName);
      this.children.push(child);
      return child;
    }

    property(nameOrIdx: string | number): MockShapePropertyGroup | MockProperty<unknown> {
      if (typeof nameOrIdx === 'number') {
        return this.children[nameOrIdx - 1] ?? new MockProperty(String(nameOrIdx), 0);
      }
      const name = String(nameOrIdx);
      if (name === 'Contents' || name === 'ADBE Vectors Group') return this;

      const matchMap: Record<string, string> = {
        'ADBE Vector Ellipse Size': 'Size',
        'ADBE Vector Ellipse Position': 'Position',
        'ADBE Vector Rect Size': 'Size',
        'ADBE Vector Rect Position': 'Position',
        'ADBE Vector Rect Roundness': 'Roundness',
        'ADBE Vector Shape': 'Path',
        'ADBE Vector Fill Color': 'Color',
        'ADBE Vector Fill Opacity': 'Opacity',
        'ADBE Vector Stroke Color': 'Color',
        'ADBE Vector Stroke Width': 'Stroke Width',
        'ADBE Vector Stroke Opacity': 'Opacity',
        'ADBE Vector Trim Start': 'Start',
        'ADBE Vector Trim End': 'End',
        'ADBE Vector Trim Offset': 'Offset',
        'ADBE Gaussian Blur 2-0001': 'Blurriness',
        'ADBE Gaussian Blur-0001': 'Blurriness',
        'ADBE Box Blur2-0001': 'Blurriness',
        'Blur Radius': 'Blurriness',
        'Blur': 'Blurriness',
        'ADBE Glo2-0002': 'Glow Threshold',
        'ADBE Glo2-0003': 'Glow Radius',
        'ADBE Glo2-0004': 'Glow Intensity',
        'ADBE Glo2-0010': 'Glow Color',
        'Color A': 'Glow Color',
        'Radius': 'Glow Radius',
        'Intensity': 'Glow Intensity',
        'ADBE Drop Shadow-0001': 'Shadow Color',
        'ADBE Drop Shadow-0002': 'Opacity',
        'ADBE Drop Shadow-0003': 'Direction',
        'ADBE Drop Shadow-0004': 'Distance',
        'ADBE Drop Shadow-0005': 'Softness',
        'ADBE Fill-0002': 'Color',
        'ADBE Fill-0007': 'Opacity',
      };

      const canonical = matchMap[name] ?? name;
      const found = this.props.get(canonical);
      if (found) return found;
      const fallback = new MockProperty<unknown>(canonical, 0);
      this.props.set(canonical, fallback);
      return fallback;
    }

    private toSelfItem(): ShapeItemIR | null {
      const m = this.matchName;
      if (m.includes('Rect')) {
        const size = this.props.get('Size')?.value;
        const pos = this.props.get('Position')?.value;
        const roundness = Number(this.props.get('Roundness')?.value ?? 0);
        return {
          kind: 'rect',
          size: Array.isArray(size) ? [Number(size[0]) || 100, Number(size[1]) || 100] : [100, 100],
          position: Array.isArray(pos) ? [Number(pos[0]) || 0, Number(pos[1]) || 0] : [0, 0],
          roundness,
        };
      }
      if (m.includes('Ellipse')) {
        const size = this.props.get('Size')?.value;
        const pos = this.props.get('Position')?.value;
        return {
          kind: 'ellipse',
          size: Array.isArray(size) ? [Number(size[0]) || 100, Number(size[1]) || 100] : [100, 100],
          position: Array.isArray(pos) ? [Number(pos[0]) || 0, Number(pos[1]) || 0] : [0, 0],
        };
      }
      if (m === 'ADBE Vector Shape - Group' || m.toLowerCase() === 'path') {
        const shape = this.props.get('Path')?.value as MockShape | undefined;
        if (shape && Array.isArray(shape.vertices) && shape.vertices.length >= 2) {
          return {
            kind: 'path',
            vertices: shape.vertices.map((v) => [Number(v[0]) || 0, Number(v[1]) || 0]),
            inTangents: Array.isArray(shape.inTangents)
              ? shape.inTangents.map((v) => [Number(v[0]) || 0, Number(v[1]) || 0])
              : [],
            outTangents: Array.isArray(shape.outTangents)
              ? shape.outTangents.map((v) => [Number(v[0]) || 0, Number(v[1]) || 0])
              : [],
            closed: shape.closed !== false,
          };
        }
        return null;
      }
      if (m.includes('Fill')) {
        return {
          kind: 'fill',
          color: clampColor(this.props.get('Color')?.value, [0.35, 0.62, 1]),
          opacity: Number(this.props.get('Opacity')?.value ?? 100),
        };
      }
      if (m.includes('Stroke')) {
        return {
          kind: 'stroke',
          color: clampColor(this.props.get('Color')?.value, [1, 1, 1]),
          opacity: Number(this.props.get('Opacity')?.value ?? 100),
          strokeWidth: Number(this.props.get('Stroke Width')?.value ?? 2),
        };
      }
      if (m.includes('Trim')) {
        return {
          kind: 'trim',
          trimStart: Number(this.props.get('Start')?.value ?? 0),
          trimEnd: Number(this.props.get('End')?.value ?? 100),
          trimOffset: Number(this.props.get('Offset')?.value ?? 0),
        };
      }
      return null;
    }

    toGroupIR(visited: WeakSet<object> = new WeakSet(), depth = 0): ShapeGroupIR {
      visited.add(this);
      const items: ShapeItemIR[] = [];
      const subgroups: ShapeGroupIR[] = [];
      if (depth < MAX_IR_DEPTH && Array.isArray(this.children)) {
        for (let i = 0; i < this.children.length; i++) {
          const child = this.children[i];
          if (!child || typeof child !== 'object') continue;
          if (child.matchName === 'ADBE Vector Group') {
            if (!visited.has(child) && typeof child.toGroupIR === 'function') {
              subgroups.push(child.toGroupIR(visited, depth + 1));
            }
          } else if (typeof child.toSelfItem === 'function') {
            const item = child.toSelfItem();
            if (item) items.push(item);
          }
        }
      }
      return {
        name: this.name,
        items,
        subgroups: subgroups.length > 0 ? subgroups : undefined,
      };
    }

    toEffectsIR(): LayerEffectIR[] {
      const out: LayerEffectIR[] = [];
      for (const child of this.children) {
        const m = child.matchName;
        const lower = m.toLowerCase();
        if (lower.includes('blur')) {
          out.push({
            kind: 'gaussianBlur',
            name: child.name || 'Gaussian Blur',
            matchName: m,
            enabled: child.enabled,
            blurriness: Math.max(0, Number(child.props.get('Blurriness')?.value ?? 0) || 0),
          });
        } else if (m === 'ADBE Glo2' || lower.includes('glow')) {
          const glowCol = child.props.get('Glow Color')?.value;
          out.push({
            kind: 'glow',
            name: child.name || 'Glow',
            matchName: m,
            enabled: child.enabled,
            glowRadius: Math.max(0, Number(child.props.get('Glow Radius')?.value ?? 16) || 0),
            glowIntensity: Math.max(0, Number(child.props.get('Glow Intensity')?.value ?? 1.2) || 0),
            glowColor: Array.isArray(glowCol) ? clampColor(glowCol, [0.5, 0.75, 1]) : undefined,
          });
        } else if (m === 'ADBE Drop Shadow' || lower.includes('drop shadow')) {
          const rawOp = Number(child.props.get('Opacity')?.value ?? 153);
          const normOp = rawOp <= 1 ? Math.max(0, rawOp) : Math.max(0, Math.min(1, rawOp / 255));
          out.push({
            kind: 'dropShadow',
            name: child.name || 'Drop Shadow',
            matchName: m,
            enabled: child.enabled,
            shadowColor: clampColor(child.props.get('Shadow Color')?.value, [0, 0, 0]),
            shadowOpacity: normOp,
            shadowDirection: Number(child.props.get('Direction')?.value ?? 135) || 0,
            shadowDistance: Number(child.props.get('Distance')?.value ?? 12) || 0,
            shadowSoftness: Math.max(0, Number(child.props.get('Softness')?.value ?? 16) || 0),
          });
        } else if (m === 'ADBE Fill' || lower === 'fill') {
          const rawOp = Number(child.props.get('Opacity')?.value ?? 1);
          const normOp = rawOp <= 1 ? Math.max(0, rawOp) : Math.max(0, Math.min(1, rawOp / 100));
          out.push({
            kind: 'fill',
            name: child.name || 'Fill',
            matchName: m,
            enabled: child.enabled,
            fillColor: clampColor(child.props.get('Color')?.value, [1, 0, 0]),
            fillOpacity: normOp,
          });
        } else {
          out.push({
            kind: 'other',
            name: child.name || m,
            matchName: m,
            enabled: child.enabled,
          });
        }
      }
      return out;
    }
  }

  interface MockAvSource {
    kind: 'solid' | 'audio' | 'image' | 'video';
    name: string;
    color?: [number, number, number];
    imageDataUrl?: string;
    videoUrl?: string;
    width: number;
    height: number;
    duration: number;
    mainSource?: { loop: number; hasAlpha?: boolean };
    parentFolder: unknown;
    remove: () => void;
  }

  class MockLayer {
    id: string;
    index: number;
    name: string;
    kind: 'solid' | 'text' | 'shape' | 'null' | 'audio' | 'image' | 'video';
    enabled: boolean;
    blendingMode: BlendingModeIR;
    trackMatteType: TrackMatteIR;
    trackMatteLayer: MockLayer | null;
    audioEnabled: boolean;
    locked: boolean;
    selected: boolean;
    inPoint: number;
    outPoint: number;
    startTime: number;
    timeRemapEnabled: boolean;
    threeDLayer: boolean;
    parent: MockLayer | null;
    color?: [number, number, number];
    width?: number;
    height?: number;
    imageDataUrl?: string;
    videoUrl?: string;
    videoDuration?: number;
    source?: MockAvSource;

    anchorPoint: MockProperty<[number, number]>;
    position: MockProperty<[number, number]>;
    scale: MockProperty<[number, number]>;
    rotation: MockProperty<number>;
    opacity: MockProperty<number>;
    sourceText?: MockProperty<MockTextDocument>;
    contents?: MockShapePropertyGroup;
    effects: MockShapePropertyGroup;
    transform: Record<string, MockProperty<unknown>>;
    private ownerComp: MockComp;

    constructor(
      ownerComp: MockComp,
      kind: 'solid' | 'text' | 'shape' | 'null' | 'audio' | 'image' | 'video',
      name: string,
      index: number,
      compWidth: number,
      compHeight: number,
      duration: number,
      opts?: {
        color?: [number, number, number];
        imageDataUrl?: string;
        videoUrl?: string;
        videoDuration?: number;
        width?: number;
        height?: number;
        text?: string;
        source?: MockAvSource;
      },
    ) {
      this.ownerComp = ownerComp;
      this.id = `layer-${layerSeq++}`;
      this.kind = kind;
      this.name = name;
      this.index = index;
      this.enabled = true;
      this.blendingMode = 'normal';
      this.trackMatteType = 'none';
      this.trackMatteLayer = null;
      this.audioEnabled = false;
      this.locked = false;
      this.selected = false;
      this.inPoint = 0;
      this.outPoint = duration;
      this.startTime = 0;
      this.timeRemapEnabled = false;
      this.threeDLayer = false;
      this.parent = null;
      this.color = opts?.color;
      this.imageDataUrl = opts?.imageDataUrl;
      this.videoUrl = opts?.videoUrl;
      this.videoDuration = opts?.videoDuration;
      this.width = opts?.width;
      this.height = opts?.height;
      this.source = opts?.source;
      this.effects = new MockShapePropertyGroup('ADBE Effect Parade');

      const anchor: [number, number] =
        kind === 'solid' || kind === 'image' || kind === 'video'
          ? [(opts?.width ?? compWidth) / 2, (opts?.height ?? compHeight) / 2]
          : [0, 0];

      this.anchorPoint = new MockProperty('Anchor Point', anchor);
      this.position = new MockProperty('Position', [compWidth / 2, compHeight / 2]);
      this.scale = new MockProperty('Scale', [100, 100]);
      this.rotation = new MockProperty('Rotation', 0);
      this.opacity = new MockProperty('Opacity', 100);

      this.transform = {
        anchorPoint: this.anchorPoint as MockProperty<unknown>,
        position: this.position as MockProperty<unknown>,
        scale: this.scale as MockProperty<unknown>,
        rotation: this.rotation as MockProperty<unknown>,
        opacity: this.opacity as MockProperty<unknown>,
      };

      if (kind === 'text') {
        this.sourceText = new MockProperty<MockTextDocument>(
          'Source Text',
          new MockTextDocument({ text: opts?.text ?? 'Text Layer' }),
        );
      }
      if (kind === 'shape') {
        this.contents = new MockShapePropertyGroup('ADBE Root Vectors Group');
      }
    }

    setTrackMatte(matteLayer: MockLayer | null, matteType?: unknown): void {
      this.trackMatteLayer = matteLayer;
      this.trackMatteType = matteLayer ? normalizeTrackMatte(matteType ?? 'alpha') : 'none';
      if (matteLayer) {
        matteLayer.enabled = false;
      }
    }

    removeTrackMatte(): void {
      this.trackMatteLayer = null;
      this.trackMatteType = 'none';
    }

    moveToEnd(): void {
      this.ownerComp.__moveLayerToEnd(this);
    }

    moveBefore(other: MockLayer): void {
      this.ownerComp.__moveLayerBefore(this, other);
    }

    moveAfter(other: MockLayer): void {
      this.ownerComp.__moveLayerAfter(this, other);
    }

    remove(): void {
      this.ownerComp.__removeLayer(this);
    }

    property(name: string): unknown {
      const key = String(name).toLowerCase();
      if (key === 'transform' || key === 'adbe transform group') {
        return { property: (sub: string) => this.property(sub) };
      }
      if (key === 'anchor point' || key === 'adbe anchor point') return this.anchorPoint;
      if (key === 'position' || key === 'adbe position') return this.position;
      if (key === 'scale' || key === 'adbe scale') return this.scale;
      if (key === 'rotation' || key === 'adbe rotate z') return this.rotation;
      if (key === 'opacity' || key === 'adbe opacity') return this.opacity;
      if (key === 'source text' || key === 'adbe text document') return this.sourceText;
      if (key === 'text' || key === 'adbe text properties') {
        return { property: () => this.sourceText };
      }
      if (key === 'contents' || key === 'adbe root vectors group') {
        if (!this.contents) this.contents = new MockShapePropertyGroup('ADBE Root Vectors Group');
        return this.contents;
      }
      if (key === 'effects' || key === 'adbe effect parade') return this.effects;
      return new MockProperty(name, 0);
    }

    toIR(): LayerIR {
      const rootGroup = this.contents ? this.contents.toGroupIR() : undefined;
      const shapeGroups =
        rootGroup && ((rootGroup.subgroups && rootGroup.subgroups.length > 0) || rootGroup.items.length > 0)
          ? rootGroup.subgroups && rootGroup.subgroups.length > 0
            ? rootGroup.subgroups
            : [rootGroup]
          : undefined;

      const toSafeTextIR = (val: unknown): TextDataIR => {
        if (val && typeof (val as MockTextDocument).toIR === 'function') {
          return (val as MockTextDocument).toIR();
        }
        return coerceTextDocument(val).toIR();
      };
      const textData = this.sourceText ? toSafeTextIR(this.sourceText.value) : undefined;
      const textKeyframes =
        this.sourceText && Array.isArray(this.sourceText.keyframes) && this.sourceText.keyframes.length > 0
          ? this.sourceText.keyframes.map((k) => ({
              time: Number(k?.time) || 0,
              easing: k?.easing ?? 'hold',
              value: toSafeTextIR(k?.value),
            }))
          : undefined;

      const effectsList = this.effects.toEffectsIR();
      const normMatte = normalizeTrackMatte(this.trackMatteType);
      const srcLoopCount = this.source?.mainSource?.loop ?? 1;
      const vidDur = this.videoDuration ?? this.source?.duration;
      const videoLoop =
        this.kind === 'video'
          ? srcLoopCount > 1 ||
            this.timeRemapEnabled ||
            Boolean(vidDur && this.outPoint - this.inPoint > vidDur + 0.25)
          : undefined;

      return {
        id: this.id,
        index: this.index,
        name: this.name,
        kind: this.kind,
        enabled: this.enabled,
        blendingMode: normalizeBlendMode(this.blendingMode),
        trackMatteType: normMatte !== 'none' ? normMatte : undefined,
        trackMatteLayerId: this.trackMatteLayer?.id,
        effects: effectsList.length > 0 ? effectsList : undefined,
        inPoint: this.inPoint,
        outPoint: this.outPoint,
        startTime: this.startTime !== 0 ? this.startTime : undefined,
        parentId: this.parent?.id,
        color: this.color,
        width: this.width,
        height: this.height,
        imageDataUrl: activeAllowedImageUrl(this.imageDataUrl),
        videoUrl: activeAllowedVideoUrl(this.videoUrl),
        videoDuration: vidDur,
        videoLoop,
        textData,
        textKeyframes,
        shapeGroups,
        transform: {
          anchorPoint: this.anchorPoint.toIR(),
          position: this.position.toIR(),
          scale: this.scale.toIR(),
          rotation: this.rotation.toIR(),
          opacity: this.opacity.toIR(),
        },
      };
    }
  }

  class MockComp {
    id: string;
    name: string;
    width: number;
    height: number;
    pixelAspect: number;
    duration: number;
    frameRate: number;
    bgColor: [number, number, number];
    parentFolder: unknown;
    private _layers: MockLayer[];
    layers: {
      length: number;
      numLayers: number;
      add: (avItem: MockAvSource) => MockLayer;
      addSolid: (
        color: [number, number, number],
        name: string,
        width?: number,
        height?: number,
        pixelAspect?: number,
        duration?: number,
      ) => MockLayer;
      addText: (text?: string) => MockLayer;
      addShape: () => MockLayer;
      addNull: (duration?: number) => MockLayer;
      byName: (name: string) => MockLayer | null;
    };

    constructor(name: string, width = 1280, height = 720, pixelAspect = 1, duration = 5, frameRate = 30) {
      this.id = `comp-${compSeq++}`;
      this.name = name || `Comp ${compSeq}`;
      this.width = Math.max(160, Math.min(3840, Number(width) || 1280));
      this.height = Math.max(90, Math.min(2160, Number(height) || 720));
      this.pixelAspect = Number(pixelAspect) || 1;
      this.duration = Math.max(0.5, Math.min(360, Number(duration) || 5));
      this.frameRate = Math.max(12, Math.min(60, Number(frameRate) || 30));
      this.bgColor = [0.06, 0.07, 0.1];
      this.parentFolder = null;
      this._layers = [];

      const selfComp = this;
      this.layers = {
        get length() {
          return selfComp._layers.length;
        },
        get numLayers() {
          return selfComp._layers.length;
        },
        add(avItem: MockAvSource) {
          if (avItem && avItem.kind === 'solid') {
            const layer = new MockLayer(
              selfComp,
              'solid',
              avItem.name || 'Solid',
              selfComp._layers.length + 1,
              selfComp.width,
              selfComp.height,
              avItem.duration || selfComp.duration,
              { color: avItem.color, width: avItem.width, height: avItem.height, source: avItem },
            );
            selfComp._layers.push(layer);
            selfComp.__reindex();
            return layer;
          }
          const kind =
            avItem?.kind === 'audio'
              ? 'audio'
              : avItem?.kind === 'image'
                ? 'image'
                : avItem?.kind === 'video'
                  ? 'video'
                  : 'solid';
          const layerDur =
            kind === 'video' && avItem?.duration && avItem.duration > 0
              ? Math.min(selfComp.duration, avItem.duration * Math.max(1, avItem.mainSource?.loop ?? 1))
              : avItem?.duration || selfComp.duration;
          const rawImageUrl = activeAllowedImageUrl(avItem?.imageDataUrl);
          const rawVideoUrl = activeAllowedVideoUrl(avItem?.videoUrl);
          const layer = new MockLayer(
            selfComp,
            kind,
            avItem?.name || 'Footage',
            selfComp._layers.length + 1,
            selfComp.width,
            selfComp.height,
            layerDur,
            {
              color: [0.22, 0.25, 0.23],
              imageDataUrl: rawImageUrl,
              videoUrl: rawVideoUrl,
              videoDuration: avItem?.duration,
              width: avItem?.width || (kind === 'video' ? selfComp.width : 720),
              height: avItem?.height || (kind === 'video' ? selfComp.height : 720),
              source: avItem,
            },
          );
          selfComp._layers.push(layer);
          selfComp.__reindex();
          return layer;
        },
        addSolid(color, layerName, w, h, _pa, dur) {
          const clamped = clampColor(color, [0.1, 0.1, 0.15]);
          const sw = w ?? selfComp.width;
          const sh = h ?? selfComp.height;
          const sdur = dur ?? selfComp.duration;
          const source: MockAvSource = {
            kind: 'solid',
            name: layerName || 'Solid',
            color: clamped,
            width: sw,
            height: sh,
            duration: sdur,
            parentFolder: null,
            remove: () => {},
          };
          const layer = new MockLayer(
            selfComp,
            'solid',
            layerName || 'Solid',
            selfComp._layers.length + 1,
            selfComp.width,
            selfComp.height,
            sdur,
            { color: clamped, width: sw, height: sh, source },
          );
          selfComp._layers.push(layer);
          selfComp.__reindex();
          return layer;
        },
        addText(text) {
          const layer = new MockLayer(
            selfComp,
            'text',
            String(text || 'Text Layer').slice(0, 28),
            selfComp._layers.length + 1,
            selfComp.width,
            selfComp.height,
            selfComp.duration,
            { text: String(text ?? '') },
          );
          selfComp._layers.push(layer);
          selfComp.__reindex();
          return layer;
        },
        addShape() {
          const layer = new MockLayer(
            selfComp,
            'shape',
            `Shape Layer ${selfComp._layers.length + 1}`,
            selfComp._layers.length + 1,
            selfComp.width,
            selfComp.height,
            selfComp.duration,
          );
          selfComp._layers.push(layer);
          selfComp.__reindex();
          return layer;
        },
        addNull(dur) {
          const layer = new MockLayer(
            selfComp,
            'null',
            `Null ${selfComp._layers.length + 1}`,
            selfComp._layers.length + 1,
            selfComp.width,
            selfComp.height,
            dur ?? selfComp.duration,
          );
          selfComp._layers.push(layer);
          selfComp.__reindex();
          return layer;
        },
        byName(name) {
          return selfComp._layers.find((l) => l.name === name) ?? null;
        },
      };
    }

    __reindex(): void {
      const n = this._layers.length;
      for (let i = 0; i < n; i++) {
        this._layers[i].index = n - i;
      }
    }

    __moveLayerToEnd(layer: MockLayer): void {
      const idx = this._layers.indexOf(layer);
      if (idx > 0) {
        this._layers.splice(idx, 1);
        this._layers.unshift(layer);
        this.__reindex();
      }
    }

    __moveLayerAfter(layer: MockLayer, target: MockLayer): void {
      const from = this._layers.indexOf(layer);
      const to = this._layers.indexOf(target);
      if (from >= 0 && to >= 0) {
        this._layers.splice(from, 1);
        const newTo = this._layers.indexOf(target);
        this._layers.splice(Math.max(0, newTo), 0, layer);
        this.__reindex();
      }
    }

    __moveLayerBefore(layer: MockLayer, target: MockLayer): void {
      const from = this._layers.indexOf(layer);
      const to = this._layers.indexOf(target);
      if (from >= 0 && to >= 0) {
        this._layers.splice(from, 1);
        const newTo = this._layers.indexOf(target);
        this._layers.splice(newTo + 1, 0, layer);
        this.__reindex();
      }
    }

    __removeLayer(layer: MockLayer): void {
      const idx = this._layers.indexOf(layer);
      if (idx >= 0) {
        this._layers.splice(idx, 1);
        this.__reindex();
      }
    }

    openInViewer(): void {
      activeComp = this;
    }

    get numLayers(): number {
      return this._layers.length;
    }

    layer(idxOrName: number | string): MockLayer | null {
      if (typeof idxOrName === 'string') {
        return this._layers.find((l) => l.name === idxOrName) ?? null;
      }
      const pos = this._layers.length - idxOrName;
      return this._layers[pos] ?? null;
    }

    toIR(): CompIR {
      return {
        id: this.id,
        name: this.name,
        width: this.width,
        height: this.height,
        duration: this.duration,
        frameRate: this.frameRate,
        bgColor: this.bgColor,
        layers: this._layers.map((l) => l.toIR()),
      };
    }
  }

  function buildSnapshot(executionMs: number, error?: string): SandboxSnapshot {
    return {
      uiRoot: activeUiRoot ? activeUiRoot.toIR() : null,
      comps: comps.map((c) => c.toIR()),
      activeCompId: activeComp?.id ?? comps[comps.length - 1]?.id ?? null,
      logs: [...logs],
      executionMs,
      isolationMode,
      error,
    };
  }

  function buildSafeSnapshot(executionMs: number, error?: string): SandboxSnapshot {
    try {
      return buildSnapshot(executionMs, error);
    } catch (snapErr) {
      let snapMsg = error;
      if (!snapMsg) {
        try {
          const rawMsg = snapErr instanceof Error ? snapErr.message : undefined;
          snapMsg = typeof rawMsg === 'string' ? rawMsg : String(snapErr);
        } catch {
          snapMsg = '快照序列化失败';
        }
      }
      return {
        uiRoot: null,
        comps: [],
        activeCompId: null,
        logs: [...logs],
        executionMs,
        isolationMode,
        error: snapMsg,
      };
    }
  }

  function runScript(source: string, virtualAssets?: VirtualAssetsInput): SandboxSnapshot {
    const start = performance.now();
    logs = [];
    nodeSeq = 1;
    compSeq = 1;
    layerSeq = 1;
    uiRegistry = new Map();
    activeUiRoot = null;
    comps = [];
    activeComp = null;

    const allowedVideoSet = new Set<string>();
    const isSafeVid = (u: string) => {
      if (u.indexOf('blob:') === 0) return true;
      if (u.indexOf('/api/vfx/') !== 0 && u.indexOf('/api/scripts/') !== 0) return false;
      const pathname = u.split(/[?#]/, 1)[0];
      if (u.indexOf('\\') !== -1 || /%2e%2e/i.test(pathname)) return false;
      const parts = pathname.split('/');
      for (let pi = 0; pi < parts.length; pi++) {
        const seg = parts[pi];
        if (seg === '.' || seg === '..') return false;
        try {
          const dec = decodeURIComponent(seg);
          if (dec === '.' || dec === '..' || dec.indexOf('\\') !== -1 || dec.indexOf('/') !== -1) {
            return false;
          }
        } catch {
          return false;
        }
      }
      return true;
    };
    if (typeof virtualAssets?.videoUrl === 'string' && isSafeVid(virtualAssets.videoUrl)) {
      allowedVideoSet.add(virtualAssets.videoUrl);
    }
    if (virtualAssets?.videos) {
      const vals = Object.values(virtualAssets.videos);
      for (let vi = 0; vi < vals.length; vi++) {
        const vUrl = vals[vi]?.url;
        if (typeof vUrl === 'string' && isSafeVid(vUrl)) allowedVideoSet.add(vUrl);
      }
    }
    activeAllowedImageUrl = (u: unknown) => {
      if (typeof u !== 'string' || !u) return undefined;
      if (/^data:image\/svg/i.test(u) || /^(?:https?:|javascript:|\/\/|\.|\/)/i.test(u.trim())) return undefined;
      if (/^data:image\/(png|jpeg|webp|gif|bmp|avif);base64,/i.test(u.trim()) && !/[<>"']/.test(u)) return u;
      if (virtualAssets?.coverDataUrl && u === virtualAssets.coverDataUrl && u.indexOf('blob:') === 0) return u;
      return undefined;
    };
    activeAllowedVideoUrl = (u: unknown) => {
      if (typeof u !== 'string' || !u) return undefined;
      return allowedVideoSet.has(u) ? u : undefined;
    };

    const { code, directives, isJsxbin } = preprocessExtendScript(source);
    if (directives.length > 0) {
      pushLog('info', `检测到指令: ${directives.join(', ')}`);
    }
    if (isJsxbin) {
      pushLog('warn', '检测到 @jsxbin@ 编译字节码，浏览器沙箱无法直接执行专有二进制，仅支持明文 .jsx 源码模拟。');
      return buildSnapshot(Math.round(performance.now() - start));
    }

    class MockWindow extends MockScriptUINode {
      constructor(typeOrRes = 'palette', title = 'ScriptUI Panel', _bounds?: unknown, _props?: unknown) {
        if (isResourceString(typeOrRes)) {
          super('window', 'ScriptUI Panel');
          const parsed = parseResourceString(typeOrRes);
          if (parsed) {
            this.applyResourceTree(parsed);
            pushLog('info', `已解析 ScriptUI 资源字符串面板: ${this.title || 'Window'}`);
          }
          activeUiRoot = this;
          return;
        }
        super('window', String(title || typeOrRes || 'ScriptUI Panel'));
        activeUiRoot = this;
      }
    }

    class MockPanel extends MockScriptUINode {
      constructor(title = 'AE Dockable Panel') {
        super('panel', title);
      }
    }

    const rootDockPanel = new MockPanel('AE Dockable Panel');

    function resolveVirtualVideoMeta(filename: string) {
      const lower = filename.toLowerCase();
      if (virtualAssets?.videos) {
        for (const [k, v] of Object.entries(virtualAssets.videos)) {
          if (k.toLowerCase() === lower || v.name.toLowerCase() === lower) {
            return v;
          }
        }
      }
      if (virtualAssets?.videoUrl) {
        return {
          url: virtualAssets.videoUrl,
          name: virtualAssets.videoName || filename,
          width: virtualAssets.videoWidth || 1920,
          height: virtualAssets.videoHeight || 1080,
          duration: virtualAssets.videoDuration || 5,
        };
      }
      return null;
    }

    class MockFile {
      fsName: string;
      name: string;
      exists: boolean;
      encoding: string;
      isVirtualImage: boolean;
      isVirtualVideo: boolean;
      private virtualContent?: string;

      constructor(path?: string, virtualContent?: string, isVirtualImage = false, isVirtualVideo = false) {
        this.fsName = String(path ?? '/sandbox/untitled');
        const parts = this.fsName.split(/[\\/]/);
        this.name = parts[parts.length - 1] || 'file';
        this.encoding = 'UTF-8';
        this.virtualContent = virtualContent;
        this.isVirtualImage = isVirtualImage;
        this.isVirtualVideo = isVirtualVideo;

        if (
          !isVirtualImage &&
          !isVirtualVideo &&
          virtualContent === undefined &&
          virtualAssets?.coverDataUrl &&
          /\.(png|jpg|jpeg|webp|bmp|gif)$/i.test(this.name)
        ) {
          this.isVirtualImage = true;
          this.exists = true;
          pushLog('info', `[虚拟素材槽] 已将 ${this.name} 映射为用户载入的封面图 (${virtualAssets.coverName || 'cover'})`);
          return;
        }

        if (
          !isVirtualVideo &&
          !isVirtualImage &&
          virtualContent === undefined &&
          /\.(mp4|webm|mov|m4v|ogv)$/i.test(this.name)
        ) {
          const vMeta = resolveVirtualVideoMeta(this.name);
          this.isVirtualVideo = true;
          this.exists = true;
          if (vMeta) {
            pushLog('info', `[虚拟素材槽] 已将 ${this.name} 映射为视频素材 (${vMeta.name})`);
          } else {
            pushLog('info', `[虚拟素材槽] 脚本引用视频素材 ${this.name}（可在画布上方载入本地 .mp4/.webm 预览）`);
          }
          return;
        }

        this.exists = virtualContent !== undefined || isVirtualImage || isVirtualVideo;
        if (virtualContent === undefined && !isVirtualImage && !isVirtualVideo) {
          pushLog('security', `[沙箱拦截] 脚本引用本地文件对象: new File(${JSON.stringify(this.fsName)})`);
        }
      }

      get parent(): MockFolder {
        const idx = Math.max(this.fsName.lastIndexOf('/'), this.fsName.lastIndexOf('\\'));
        return new MockFolder(idx > 0 ? this.fsName.slice(0, idx) : '/sandbox', true);
      }

      open(mode?: string) {
        if (mode === 'r' && this.virtualContent !== undefined) return true;
        pushLog('security', `[沙箱拦截] 已阻止 File.open(${JSON.stringify(mode)}) -> ${this.fsName}`);
        return false;
      }
      write() {
        pushLog('security', `[沙箱拦截] 已阻止写入本地文件 -> ${this.fsName}`);
        return false;
      }
      read() {
        if (this.virtualContent !== undefined) {
          return this.encoding === 'BINARY' ? utf8ToBinaryString(this.virtualContent) : this.virtualContent;
        }
        return '';
      }
      close() {}
      remove() {
        pushLog('security', `[沙箱拦截] 已阻止删除本地文件 -> ${this.fsName}`);
        return false;
      }
      execute() {
        pushLog('security', `[沙箱拦截] 已阻止执行外部文件 -> ${this.fsName}`);
        return false;
      }

      static openDialog(title?: string): MockFile | null {
        const promptTitle = String(title || '');
        if (/伴奏|inst|skip|可跳过/i.test(promptTitle) && !/歌词|lrc|srt/i.test(promptTitle)) {
          pushLog('info', `[虚拟文件对话框] "${promptTitle}" -> 跳过可选项`);
          return null;
        }
        if (/歌词|lrc|srt/i.test(promptTitle)) {
          if (virtualAssets?.lrcText) {
            const lrcName = virtualAssets.lrcName || 'custom.lrc';
            pushLog('info', `[虚拟素材槽] "${promptTitle}" -> 已注入自定义歌词 ${lrcName}`);
            return new MockFile(`/sandbox/${lrcName}`, virtualAssets.lrcText);
          }
          pushLog('info', `[虚拟文件对话框] "${promptTitle}" -> 自动载入内置示例歌词 Demo.lrc`);
          return new MockFile('/sandbox/慢慢喜欢你_Demo.lrc', VIRTUAL_DEMO_LRC);
        }
        if (/封面|图|cover|png|jpg/i.test(promptTitle)) {
          if (virtualAssets?.coverDataUrl) {
            const coverName = virtualAssets.coverName || 'cover.png';
            pushLog('info', `[虚拟素材槽] "${promptTitle}" -> 已注入自定义封面 ${coverName}`);
            return new MockFile(`/sandbox/${coverName}`, undefined, true);
          }
          pushLog('info', `[虚拟文件对话框] "${promptTitle}" -> 使用默认占位封面`);
          return null;
        }
        if (/视频|短片|粒子|特效|overlay|matte|footage|video|mp4|mov|webm/i.test(promptTitle)) {
          const vName = virtualAssets?.videoName || 'effect_overlay.mp4';
          if (virtualAssets?.videoUrl) {
            pushLog('info', `[虚拟素材槽] "${promptTitle}" -> 已注入特效短片 ${vName}`);
          } else {
            pushLog('info', `[虚拟文件对话框] "${promptTitle}" -> 创建视频占位层（可在素材槽载入 .mp4/.webm）`);
          }
          return new MockFile(`/sandbox/${vName}`, undefined, false, true);
        }
        const audioName = virtualAssets?.audioName || '慢慢喜欢你_Demo.mp3';
        const audioDur = Math.round(virtualAssets?.audioDuration || 30);
        pushLog('info', `[虚拟文件对话框] "${promptTitle}" -> 自动载入音频 ${audioName} (${audioDur}s)`);
        return new MockFile(`/sandbox/${audioName}`, 'MOCK_AUDIO_STREAM');
      }
    }

    class MockFolder extends MockFile {
      static myDocuments = { fsName: '/sandbox/Documents' };
      static temp = { fsName: '/sandbox/tmp' };

      constructor(path?: string, silent = false) {
        super(path, silent ? '' : undefined);
      }
      create() {
        pushLog('security', `[沙箱拦截] 已阻止创建本地目录 -> ${this.fsName}`);
        return false;
      }
      getFiles() {
        return [];
      }
    }

    class MockImportOptions {
      file: MockFile;
      constructor(file: MockFile) {
        this.file = file;
      }
    }

    class MockSocket {
      constructor() {
        pushLog('security', '[沙箱拦截] 已阻止创建外部网络 Socket 连接');
      }
      open(host?: string) {
        pushLog('security', `[沙箱拦截] 已阻止 Socket.open(${JSON.stringify(host ?? '')})`);
        return false;
      }
      write() {}
      read() {
        return '';
      }
      close() {}
    }

    const projectObj = {
      get activeItem() {
        return activeComp;
      },
      get numItems() {
        return comps.length;
      },
      item(idx: number) {
        return comps[idx - 1] ?? null;
      },
      importFile(opts: MockImportOptions): MockAvSource {
        const file = opts?.file;
        const fname = file?.name || 'Demo_Audio.mp3';
        if (file?.isVirtualImage && virtualAssets?.coverDataUrl) {
          const w = virtualAssets.coverWidth || 720;
          const h = virtualAssets.coverHeight || 720;
          pushLog('info', `[沙箱虚拟导入] 封面图 ${virtualAssets.coverName || fname} (${w}×${h})`);
          return {
            kind: 'image',
            name: virtualAssets.coverName || fname,
            imageDataUrl: virtualAssets.coverDataUrl,
            width: w,
            height: h,
            duration: 0,
            parentFolder: null,
            remove: () => {},
          };
        }
        const isVideo = Boolean(file?.isVirtualVideo) || /\.(mp4|webm|mov|m4v|ogv)$/i.test(fname);
        if (isVideo) {
          const vMeta = resolveVirtualVideoMeta(fname);
          const vw = vMeta?.width || 1920;
          const vh = vMeta?.height || 1080;
          const vdur = Math.max(0.5, vMeta?.duration || 6);
          pushLog(
            'info',
            `[沙箱虚拟导入] 视频素材 ${vMeta?.name || fname} (${vw}×${vh} · ${vdur.toFixed(1)}s${vMeta ? '' : ' · 占位'})`,
          );
          return {
            kind: 'video',
            name: vMeta?.name || fname,
            videoUrl: vMeta?.url,
            width: vw,
            height: vh,
            duration: vdur,
            mainSource: { loop: 1, hasAlpha: /\.webm$/i.test(fname) },
            parentFolder: null,
            remove: () => {},
          };
        }
        const isAudio = /\.(mp3|wav|flac|m4a|aac|ogg)$/i.test(fname);
        const dur = isAudio ? Math.max(3, Math.min(360, virtualAssets?.audioDuration || 30)) : 0;
        pushLog('info', `[沙箱虚拟导入] ${fname} (${isAudio ? `音频 ${dur.toFixed(1)}s` : '图片 720×720'})`);
        return {
          kind: isAudio ? 'audio' : 'solid',
          name: fname,
          width: 720,
          height: 720,
          duration: dur,
          parentFolder: null,
          remove: () => {},
        };
      },
      items: {
        get length() {
          return comps.length;
        },
        addFolder(name: string) {
          return { name, parentFolder: null };
        },
        addComp(name: string, width = 1280, height = 720, pixelAspect = 1, duration = 5, frameRate = 30) {
          const existingIdx = comps.findIndex((c) => c.name === name);
          const comp = new MockComp(name, width, height, pixelAspect, duration, frameRate);
          if (existingIdx >= 0) {
            comps[existingIdx] = comp;
          } else {
            comps.push(comp);
          }
          activeComp = comp;
          return comp;
        },
      },
    };

    const app = {
      version: '24.6.0 (Double-Isolated Sandbox)',
      project: projectObj,
      newProject: () => projectObj,
      beginUndoGroup: (name?: string) => {
        if (name) pushLog('info', `UndoGroup: ${name}`);
      },
      endUndoGroup: () => {},
      findMenuCommandId: () => 0,
      executeCommand: () => {},
    };

    const system = {
      callSystem: (cmd: string) => {
        pushLog(
          'security',
          `[沙箱拦截] 已阻止本地命令执行: system.callSystem(${JSON.stringify(String(cmd).slice(0, 120))})（脚本将自动回退到内置降级模式）`,
        );
        return '';
      },
      osName: 'WebSandbox',
      userName: 'sandbox',
    };

    const dollar = {
      os: 'Windows/WebSandbox',
      version: '4.5.6',
      fileName: '/sandbox/script.jsx',
      writeln: (...args: unknown[]) => pushLog('info', args.map(String).join(' ')),
      write: (...args: unknown[]) => pushLog('info', args.map(String).join(' ')),
    };

    const alert = (msg: unknown) => pushLog('info', `[alert] ${String(msg)}`);
    const confirm = (msg: unknown) => {
      pushLog('info', `[confirm -> true] ${String(msg)}`);
      return true;
    };
    const prompt = (msg: unknown, def?: unknown) => {
      pushLog('info', `[prompt] ${String(msg)}`);
      return String(def ?? '');
    };

    const ParagraphJustification = {
      LEFT_JUSTIFY: 'left',
      CENTER_JUSTIFY: 'center',
      RIGHT_JUSTIFY: 'right',
    };

    const KeyframeInterpolationType = {
      LINEAR: 'LINEAR',
      BEZIER: 'BEZIER',
      HOLD: 'HOLD',
    };

    const BlendingMode = {
      NORMAL: 'normal',
      ADD: 'add',
      SCREEN: 'screen',
      MULTIPLY: 'multiply',
      OVERLAY: 'overlay',
      DARKEN: 'darken',
      LIGHTEN: 'lighten',
      CLASSIC_COLOR_DODGE: 'add',
      SOFT_LIGHT: 'overlay',
      HARD_LIGHT: 'overlay',
    };

    const TrackMatteType = {
      NO_TRACK_MATTE: 'none',
      ALPHA: 'alpha',
      ALPHA_INVERTED: 'alphaInverted',
      LUMA: 'luma',
      LUMA_INVERTED: 'lumaInverted',
    };

    class KeyframeEase {
      speed: number;
      influence: number;
      constructor(speed = 0, influence = 33.33) {
        this.speed = speed;
        this.influence = influence;
      }
    }

    try {
      const fn = new Function(
        'app',
        'Window',
        'Panel',
        'CompItem',
        'ImportOptions',
        'TextDocument',
        'Shape',
        'system',
        'File',
        'Folder',
        'Socket',
        '$',
        'alert',
        'confirm',
        'prompt',
        'ParagraphJustification',
        'KeyframeInterpolationType',
        'BlendingMode',
        'TrackMatteType',
        'KeyframeEase',
        'fetch',
        'XMLHttpRequest',
        'WebSocket',
        'importScripts',
        'self',
        'globalThis',
        'window',
        'document',
        'parent',
        'top',
        code,
      );

      fn.call(
        rootDockPanel,
        app,
        MockWindow,
        MockPanel,
        MockComp,
        MockImportOptions,
        MockTextDocument,
        MockShape,
        system,
        MockFile,
        MockFolder,
        MockSocket,
        dollar,
        alert,
        confirm,
        prompt,
        ParagraphJustification,
        KeyframeInterpolationType,
        BlendingMode,
        TrackMatteType,
        KeyframeEase,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
      );

      if (!activeUiRoot && rootDockPanel.children.length > 0) {
        activeUiRoot = rootDockPanel;
      }

      return buildSnapshot(Math.round(performance.now() - start));
    } catch (err) {
      let msg = '脚本运行时错误';
      try {
        const rawMsg = err instanceof Error ? err.message : undefined;
        msg = typeof rawMsg === 'string' ? rawMsg : String(err);
      } catch {
        msg = '脚本运行时错误';
      }
      pushLog('error', `运行时错误: ${msg}`);
      return buildSafeSnapshot(Math.round(performance.now() - start), msg);
    }
  }

  function handleUiEvent(event: UIEventPayload): SandboxSnapshot {
    const start = performance.now();
    const node = uiRegistry.get(event.nodeId);
    if (!node) {
      return buildSafeSnapshot(0, `未找到控件节点: ${event.nodeId}`);
    }

    try {
      if (event.type === 'click') {
        if (node.__type === 'checkbox' || node.__type === 'radiobutton') {
          node.value = !Boolean(node.value);
        }
        if (typeof node.onClick === 'function') node.onClick();
      } else if (event.type === 'change') {
        if (node.__type === 'edittext') {
          node.text = String(event.value);
          node.value = String(event.value);
        } else if (node.__type === 'slider') {
          node.value = Number(event.value);
          if (typeof node.onChanging === 'function') node.onChanging();
        } else if (node.__type === 'checkbox') {
          node.value = Boolean(event.value);
        }
        if (typeof node.onChange === 'function') node.onChange();
      } else if (event.type === 'select') {
        node.selection = event.index;
        if (typeof node.onChange === 'function') node.onChange();
      }
      return buildSnapshot(Math.round(performance.now() - start));
    } catch (err) {
      let msg = '交互回调错误';
      try {
        const rawMsg = err instanceof Error ? err.message : undefined;
        msg = typeof rawMsg === 'string' ? rawMsg : String(err);
      } catch {
        msg = '交互回调错误';
      }
      pushLog('error', `交互回调错误: ${msg}`);
      return buildSafeSnapshot(Math.round(performance.now() - start), msg);
    }
  }

  onIn((raw) => {
    const req = raw as SandboxRequest;
    if (!req || typeof req !== 'object') return;
    const snapshot =
      req.kind === 'run' ? runScript(req.source, req.virtualAssets) : handleUiEvent(req.event);
    postOut({ requestId: req.requestId, snapshot });
  });
}
