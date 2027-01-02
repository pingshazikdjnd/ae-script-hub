import * as acorn from 'acorn';
import type {
  PermissionCategory,
  RiskLevel,
  SecurityClassification,
  StaticFinding,
  StaticScanReport,
} from './types.ts';

const RISK_WEIGHT: Record<RiskLevel, number> = {
  low: 5,
  medium: 18,
  high: 45,
  critical: 85,
};

const MAX_AST_DEPTH = 256;

class AstDepthExceededError extends Error {
  constructor() {
    super('AST recursion depth exceeded');
    this.name = 'AstDepthExceededError';
  }
}

const BENIGN_TOOL_START =
  /^\s*["']?(node(?:\.exe)?|ffmpeg(?:\.exe)?|ffprobe(?:\.exe)?|python3?(?:\.exe)?)(?:["']?(?:\s|$))/i;
const NODE_SHORT_EXEC_FLAG_RE = /^-[epr]/;
const NODE_LONG_EXEC_FLAG_RE =
  /^--(?:eval|print|require|import|input-type|loader|experimental-loader|(?:experimental-)?(?:default-)?config-file|experimental-policy|test-reporter|openssl-config|run|test|env-file(?:-if-exists)?|redirect-warnings|inspect(?:-brk|-port|-wait)?)(?:=|$)/i;
const NODE_SAFE_BOOL_FLAGS = new Set([
  '-v',
  '--version',
  '-h',
  '--help',
  '-c',
  '--check',
  '--no-warnings',
  '--no-deprecation',
  '--trace-warnings',
  '--enable-source-maps',
  '--preserve-symlinks',
  '--preserve-symlinks-main',
]);
const PYTHON_SHORT_EXEC_FLAG_RE = /^-[bBdEiIOqPsStuvRx]*[cm]/;
const PYTHON_SAFE_BOOL_FLAGS = new Set([
  '-b',
  '-B',
  '-d',
  '-E',
  '-h',
  '-I',
  '-O',
  '-OO',
  '-P',
  '-q',
  '-R',
  '-s',
  '-S',
  '-u',
  '-v',
  '-V',
  '--version',
  '--help',
]);
const SHELL_CHAINING_OR_NL = /[;&|`<>]|\$\(|\r|\n/;
const CMD_SHELL_ESCAPE_OR_ENV =
  /\^|%[A-Za-z_][A-Za-z0-9_()-]*(?::[^%\r\n]*)?%|\$[A-Za-z0-9_{@*#?$'"!-]/;
const DANGEROUS_SHELL_INDICATORS =
  /\b(powershell|pwsh|encodedcommand|cmd\.exe|certutil|bitsadmin|curl\s+|wget\s+|invoke-webrequest|iwr\s+|bash\s+-c|sh\s+-c|rm\s+-rf|reg\s+add|schtasks|mshta|wscript|cscript)\b|https?:\/\//i;
const REMOTE_UNC_OR_SMB_PREFIX_RE = /^(?:\\\\|\/\/)/;
const RAW_CMD_UNC_OR_SMB_RE = /(?:^|[\s"'=])(?:\\\\|\/\/)/;
const URI_SCHEME_RE = /[a-z][a-z0-9+.-]*:\/\//i;
const FFMPEG_PROTOCOL_PREFIX_RE =
  /^(?:concat|subfile|crypto|cache|tee|data|file|pipe|fd|async|bluray|dvd|hls|icecast|prompeg|rist|srtp)(?:,[^:]*)?:/i;

function hasUnsafeRemotePathOrProtocol(token: string): boolean {
  const trimmed = token.trim();
  if (!trimmed) return false;
  if (
    REMOTE_UNC_OR_SMB_PREFIX_RE.test(trimmed) ||
    URI_SCHEME_RE.test(trimmed) ||
    FFMPEG_PROTOCOL_PREFIX_RE.test(trimmed)
  ) {
    return true;
  }
  // Check option value after '=' (e.g. --config=//attacker/share or -i=tcp://...)
  const eqIdx = trimmed.indexOf('=');
  if (eqIdx >= 0) {
    const rhs = trimmed.slice(eqIdx + 1).replace(/^['"]+|['"]+$/g, '');
    if (
      REMOTE_UNC_OR_SMB_PREFIX_RE.test(rhs) ||
      URI_SCHEME_RE.test(rhs) ||
      FFMPEG_PROTOCOL_PREFIX_RE.test(rhs)
    ) {
      return true;
    }
  }
  return false;
}

function normalizeBinName(rawBin: string): string {
  return (
    rawBin
      .trim()
      .replace(/^['"]+|['"]+$/g, '')
      .split(/[\\/]/)
      .pop()
      ?.toLowerCase()
      .replace(/\.exe$/, '') ?? ''
  );
}

function tokenizeShellCommand(cmd: string, allowSingleQuotes = true): string[] | null {
  const tokens: string[] = [];
  let cur = '';
  let inToken = false;
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else if (
        ch === '\\' &&
        quote === '"' &&
        i + 1 < cmd.length &&
        (allowSingleQuotes || cmd[i + 1] === '"')
      ) {
        cur += cmd[++i];
      } else {
        cur += ch;
      }
      inToken = true;
      continue;
    }
    if (ch === '"' || (allowSingleQuotes && ch === "'")) {
      quote = ch;
      inToken = true;
      continue;
    }
    if (ch === '\\' && i + 1 < cmd.length) {
      const next = cmd[i + 1];
      // Preserve Windows drive/UNC backslashes while unescaping POSIX shell escapes on flags (e.g. \-e, -\e)
      if ((cur === '' && next !== '\\') || cur.startsWith('-')) {
        cur += next;
        i++;
        inToken = true;
        continue;
      }
    }
    if (/\s/.test(ch)) {
      if (inToken) {
        tokens.push(cur);
        cur = '';
        inToken = false;
      }
      continue;
    }
    cur += ch;
    inToken = true;
  }
  if (quote !== null) return null; // unclosed quote
  if (inToken) tokens.push(cur);
  return tokens;
}

function isDisallowedInterpreterToken(token: string, binLower: string): boolean {
  if (token === '-') return true;
  if (binLower === 'node') {
    const normalizedLong = token.startsWith('--') ? token.replace(/_/g, '-') : token;
    return NODE_SHORT_EXEC_FLAG_RE.test(token) || NODE_LONG_EXEC_FLAG_RE.test(normalizedLong);
  }
  if (binLower === 'python' || binLower === 'python3') {
    return PYTHON_SHORT_EXEC_FLAG_RE.test(token);
  }
  return false;
}

function hasDisallowedInterpreterFlags(argTokens: string[], binLower: string): boolean {
  if (binLower !== 'node' && binLower !== 'python' && binLower !== 'python3') {
    return false;
  }
  const safeBools = binLower === 'node' ? NODE_SAFE_BOOL_FLAGS : PYTHON_SAFE_BOOL_FLAGS;
  let allPriorFlagsWereSafeBool = true;
  for (const tok of argTokens) {
    if (tok === '--') {
      return false;
    }
    if (tok.startsWith('-')) {
      if (isDisallowedInterpreterToken(tok, binLower)) {
        return true;
      }
      if (!safeBools.has(tok)) {
        allPriorFlagsWereSafeBool = false;
      }
      continue;
    }
    // First positional script argument ends interpreter-flag parsing only if no unknown/value-taking flag preceded it
    if (allPriorFlagsWereSafeBool) {
      return false;
    }
  }
  return false;
}

const LINE_SPLIT_RE = /\r\n|[\r\n\u2028\u2029]/;

function stripDirectivesForAst(source: string): { cleaned: string; directives: string[] } {
  const directives: string[] = [];
  const cleaned = source
    .split(LINE_SPLIT_RE)
    .map((line) => {
      const trimmed = line.trim();
      if (/^#(target|targetengine|script|include|includepath|strict)\b/i.test(trimmed)) {
        directives.push(trimmed);
        return `// ${line}`;
      }
      return line;
    })
    .join('\n');
  return { cleaned, directives };
}

function getLineSnippet(lines: string[], lineNumber: number): string {
  const raw = lines[Math.max(0, lineNumber - 1)] ?? '';
  return raw.trim().slice(0, 140);
}

function extractStaticStringArg(node: unknown, depth = 0): string | null {
  if (depth > 64) return null;
  if (!node || typeof node !== 'object') return null;
  const n = node as Record<string, unknown>;
  if (n.type === 'Literal' && typeof n.value === 'string') {
    return n.value;
  }
  if (n.type === 'TemplateLiteral') {
    const exprs = Array.isArray(n.expressions) ? n.expressions : [];
    const quasis = Array.isArray(n.quasis) ? n.quasis : [];
    if (exprs.length === 0 && quasis.length === 1) {
      const val = (quasis[0] as { value?: { cooked?: string; raw?: string } }).value;
      return val?.cooked ?? val?.raw ?? '';
    }
    return null;
  }
  if (n.type === 'BinaryExpression' && n.operator === '+') {
    const left = extractStaticStringArg(n.left, depth + 1);
    const right = extractStaticStringArg(n.right, depth + 1);
    if (left !== null && right !== null) {
      return left + right;
    }
    return null;
  }
  return null;
}

function isBenignCommandString(cmd: string): boolean {
  const match = cmd.match(BENIGN_TOOL_START);
  if (!match) return false;
  if (
    DANGEROUS_SHELL_INDICATORS.test(cmd) ||
    SHELL_CHAINING_OR_NL.test(cmd) ||
    CMD_SHELL_ESCAPE_OR_ENV.test(cmd) ||
    RAW_CMD_UNC_OR_SMB_RE.test(cmd) ||
    URI_SCHEME_RE.test(cmd)
  ) {
    return false;
  }
  const binLower = normalizeBinName(match[1]);
  const posixTokens = tokenizeShellCommand(cmd, true);
  if (!posixTokens || posixTokens.length === 0) return false;
  if (normalizeBinName(posixTokens[0]) !== binLower) return false;
  if (posixTokens.slice(1).some((tok) => hasUnsafeRemotePathOrProtocol(tok))) return false;
  if (hasDisallowedInterpreterFlags(posixTokens.slice(1), binLower)) return false;

  const winTokens = tokenizeShellCommand(cmd, false);
  if (!winTokens || winTokens.length === 0) return false;
  if (normalizeBinName(winTokens[0]) !== binLower) return false;
  if (winTokens.slice(1).some((tok) => hasUnsafeRemotePathOrProtocol(tok))) return false;
  return !hasDisallowedInterpreterFlags(winTokens.slice(1), binLower);
}

function isBenignCallSystemArgs(args: unknown): boolean {
  if (!Array.isArray(args) || args.length !== 1) return false;
  const cmd = extractStaticStringArg(args[0]);
  if (cmd === null) return false;
  return isBenignCommandString(cmd);
}

const MAX_MEMBER_SEGMENT_LEN = 48;
const MAX_STORED_FINDINGS = 200;

const SEVERITY_PRIORITY: Record<RiskLevel, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

function sanitizeComputedMemberSegment(raw: string): string {
  const cleaned = raw
    .replace(/[<>]/g, '')
    .replace(/[\r\n\u2028\u2029\x00-\x1f\x7f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (!cleaned) return '[expr]';
  return cleaned.length > MAX_MEMBER_SEGMENT_LEN
    ? cleaned.slice(0, MAX_MEMBER_SEGMENT_LEN)
    : cleaned;
}

function memberPath(node: unknown, depth = 0): string {
  if (depth > 64) return '';
  if (!node || typeof node !== 'object') return '';
  const n = node as Record<string, unknown>;
  if (n.type === 'Identifier') return String(n.name ?? '');
  if (n.type === 'ThisExpression') return 'this';
  if (n.type === 'MemberExpression') {
    const obj = memberPath(n.object, depth + 1);
    let prop = '';
    if (n.computed) {
      const staticProp = extractStaticStringArg(n.property);
      prop = staticProp !== null ? sanitizeComputedMemberSegment(staticProp) : '[expr]';
    } else {
      prop = memberPath(n.property, depth + 1);
    }
    return obj ? `${obj}.${prop}` : prop;
  }
  return '';
}

interface WalkAstContext {
  inNonArrowFunction: boolean;
  inClassOrMethod: boolean;
}

function walkAst(
  root: unknown,
  visitor: (
    n: Record<string, unknown>,
    parent: Record<string, unknown> | null,
    grandparent: Record<string, unknown> | null,
    ctx: WalkAstContext,
  ) => void,
): void {
  if (!root || typeof root !== 'object') return;
  const stack: Array<{
    node: unknown;
    parent: Record<string, unknown> | null;
    grandparent: Record<string, unknown> | null;
    depth: number;
    inNonArrowFunction: boolean;
    inClassOrMethod: boolean;
  }> = [
    {
      node: root,
      parent: null,
      grandparent: null,
      depth: 0,
      inNonArrowFunction: false,
      inClassOrMethod: false,
    },
  ];

  while (stack.length > 0) {
    const frame = stack.pop()!;
    if (frame.depth > MAX_AST_DEPTH) {
      throw new AstDepthExceededError();
    }
    const { node, parent, grandparent, depth, inNonArrowFunction, inClassOrMethod } = frame;
    if (!node || typeof node !== 'object') continue;
    if (Array.isArray(node)) {
      for (let i = node.length - 1; i >= 0; i--) {
        const item = node[i];
        if (item && typeof item === 'object') {
          stack.push({ node: item, parent, grandparent, depth, inNonArrowFunction, inClassOrMethod });
        }
      }
      continue;
    }
    const obj = node as Record<string, unknown>;
    if (typeof obj.type === 'string') {
      visitor(obj, parent, grandparent, { inNonArrowFunction, inClassOrMethod });
    }
    const isNonArrowFn =
      obj.type === 'FunctionDeclaration' || obj.type === 'FunctionExpression';
    const isMethodFnBody =
      obj.type === 'FunctionExpression' &&
      ((parent?.type === 'MethodDefinition' && parent.value === obj) ||
        (parent?.type === 'Property' && parent.method === true && parent.value === obj));
    const nextInNonArrowFunction = inNonArrowFunction || isNonArrowFn;
    let nextInClassOrMethod = inClassOrMethod;
    if (
      obj.type === 'ClassBody' ||
      obj.type === 'MethodDefinition' ||
      (obj.type === 'Property' && obj.method === true)
    ) {
      nextInClassOrMethod = true;
    } else if (isNonArrowFn && !isMethodFnBody) {
      // Nested plain functions create their own dynamic `this` binding, so do NOT inherit class/method context
      nextInClassOrMethod = false;
    }
    const keys = Object.keys(obj);
    for (let i = keys.length - 1; i >= 0; i--) {
      const key = keys[i];
      if (key === 'loc' || key === 'start' || key === 'end') continue;
      const val = obj[key];
      if (val && typeof val === 'object') {
        stack.push({
          node: val,
          parent: obj,
          grandparent: parent,
          depth: depth + 1,
          inNonArrowFunction: nextInNonArrowFunction,
          inClassOrMethod: nextInClassOrMethod,
        });
      }
    }
  }
}

function classifyBundle(
  findings: StaticFinding[],
  permissions: Set<PermissionCategory>,
  score: number,
  hasDangerousShell: boolean,
): { riskLevel: RiskLevel; classification: SecurityClassification } {
  const hasCritical = findings.some((f) => f.severity === 'critical');
  const hasNetwork = permissions.has('network');
  const hasEvalOrObf = permissions.has('dynamic_eval') || permissions.has('obfuscation');
  const hasJsxbin = permissions.has('binary_jsxbin');
  const hasHigh = findings.some((f) => f.severity === 'high');

  if (hasCritical || hasDangerousShell || (hasNetwork && (hasEvalOrObf || permissions.has('system_exec')))) {
    return { riskLevel: 'critical', classification: 'malicious' };
  }

  if (hasNetwork || hasEvalOrObf || hasJsxbin || hasHigh) {
    return { riskLevel: 'high', classification: 'suspicious' };
  }

  if (permissions.has('system_exec') || permissions.has('filesystem')) {
    return { riskLevel: 'medium', classification: 'privileged' };
  }

  if (score >= 20) {
    return { riskLevel: 'medium', classification: 'suspicious' };
  }

  return { riskLevel: 'low', classification: 'safe' };
}

const CHILD_PROCESS_MOD_RE = /^(?:node:)?child_process$/i;
const NODE_MODULE_MOD_RE = /^(?:node:)?module$/i;
const NODE_PROCESS_MOD_RE = /^(?:node:)?process$/i;
const DANGEROUS_EXEC_MOD_RE = /^(?:node:)?(vm|worker_threads|inspector(?:\/promises)?|cluster|repl)$/i;
const NETWORK_MOD_RE = /^(?:node:)?(http|https|http2|net|tls|dgram|dns(?:\/promises)?)$/i;
const URL_MODULE_SPEC_RE = /^(?:data|https?):/i;
const GLOBAL_NESTED_SENSITIVE_RE =
  /^(?:globalThis|global|window|self|this)\.(?:process|module|globalThis|global)$/;
const ENTRY_SYSTEM_MEMBER_RE = /^(?:\$\.global|this|globalThis|global|window|self)\.system$/;
const REFLECTION_GET_RE =
  /^(?:(?:globalThis|global|window|self|this|\$\.global)\.)?(?:Reflect\.(?:get|getOwnPropertyDescriptor)|Object\.getOwnPropertyDescriptor)$/;
const REFLECTION_INVOKE_RE =
  /^(?:(?:globalThis|global|window|self|this|\$\.global)\.)?Reflect\.(?:apply|construct)$/;
const REFLECTION_MEMBER_RE =
  /^(?:(?:globalThis|global|window|self|this|\$\.global)\.)?(?:Reflect\.(?:get|apply|construct|getOwnPropertyDescriptor)|Object\.getOwnPropertyDescriptor)$/;
const FILE_FOLDER_STATIC_PROP_RE =
  /^(?:(?:globalThis|global|window|self|this|\$\.global)\.)?(?:File|Folder)\.(?:temp|desktop|myDocuments|startup|current|userData|appData|commonFiles|system|trash|fs)$/i;
const FILE_FOLDER_STATIC_METHOD_RE =
  /^(?:(?:globalThis|global|window|self|this|\$\.global)\.)?(?:File|Folder)\.(?:openDialog|saveDialog|selectDialog|getFiles)$/i;

function isBenignConstructorAccess(
  node: Record<string, unknown>,
  parent: Record<string, unknown> | null,
): boolean {
  if (!parent) return false;
  if (
    parent.type === 'MemberExpression' &&
    parent.object === node &&
    !parent.computed &&
    staticPropName(parent.property, false) === 'name'
  ) {
    return true;
  }
  if (
    parent.type === 'BinaryExpression' &&
    (parent.operator === '===' ||
      parent.operator === '!==' ||
      parent.operator === '==' ||
      parent.operator === '!=')
  ) {
    return true;
  }
  if (parent.type === 'UnaryExpression' && parent.operator === 'typeof') {
    return true;
  }
  return false;
}
const DANGEROUS_LOADER_PROPS = new Set([
  'createRequire',
  'mainModule',
  'getBuiltinModule',
  'binding',
  '_linkedBinding',
  'dlopen',
  '_load',
]);
const CP_SAFE_SPAWN_BINS = /^(node(\.exe)?|ffmpeg(\.exe)?|ffprobe(\.exe)?|python3?(\.exe)?)$/i;
const SAFE_CP_OPTION_KEYS = new Set([
  'encoding',
  'timeout',
  'maxBuffer',
  'windowsHide',
  'stdio',
  'killSignal',
  'signal',
  'shell',
]);

function staticPropName(propNode: unknown, computed: boolean): string | null {
  if (!propNode || typeof propNode !== 'object') return null;
  const p = propNode as Record<string, unknown>;
  if (!computed) {
    if (p.type === 'Identifier') return String(p.name ?? '');
    if (p.type === 'Literal' && (typeof p.value === 'string' || typeof p.value === 'number')) {
      return String(p.value);
    }
    return null;
  }
  return extractStaticStringArg(propNode);
}

function hasDangerousShellOption(argNode: unknown): boolean {
  if (argNode === null || argNode === undefined) return false;
  if (typeof argNode !== 'object') return true;
  const obj = argNode as Record<string, unknown>;
  if (obj.type !== 'ObjectExpression' || !Array.isArray(obj.properties)) {
    return true;
  }
  for (const prop of obj.properties) {
    if (!prop || typeof prop !== 'object') return true;
    const p = prop as Record<string, unknown>;
    if (p.type !== 'Property') return true;
    const keyName = staticPropName(p.key, Boolean(p.computed));
    if (keyName === null || !SAFE_CP_OPTION_KEYS.has(keyName)) return true;
    if (keyName === 'shell') {
      if (
        p.value &&
        (p.value as Record<string, unknown>).type === 'Literal' &&
        (p.value as Record<string, unknown>).value === false
      ) {
        continue;
      }
      return true;
    }
  }
  return false;
}

function isStaticBenignArgArray(argNode: unknown, binLower: string): boolean {
  if (!argNode || typeof argNode !== 'object') return false;
  const arr = argNode as Record<string, unknown>;
  if (arr.type !== 'ArrayExpression' || !Array.isArray(arr.elements)) return false;
  const parts: string[] = [];
  for (const el of arr.elements) {
    if (!el) return false;
    const val = extractStaticStringArg(el);
    if (val === null) return false;
    if (
      DANGEROUS_SHELL_INDICATORS.test(val) ||
      SHELL_CHAINING_OR_NL.test(val) ||
      hasUnsafeRemotePathOrProtocol(val)
    ) {
      return false;
    }
    parts.push(val);
  }
  const joined = parts.join(' ');
  return (
    !DANGEROUS_SHELL_INDICATORS.test(joined) &&
    !SHELL_CHAINING_OR_NL.test(joined) &&
    !hasDisallowedInterpreterFlags(parts, binLower)
  );
}

interface LexicalBinding {
  id: number;
  name: string;
}

type BindingKey = LexicalBinding | string;

interface LexicalScope {
  kind: 'program' | 'param' | 'function' | 'block';
  parent: LexicalScope | null;
  bindings: Map<string, LexicalBinding>;
}

function collectPatternIdentifiers(
  pat: unknown,
  out: Array<Record<string, unknown>>,
  depth = 0,
): void {
  if (depth > MAX_AST_DEPTH) throw new AstDepthExceededError();
  if (!pat || typeof pat !== 'object') return;
  const p = pat as Record<string, unknown>;
  switch (p.type) {
    case 'Identifier':
      out.push(p);
      return;
    case 'RestElement':
      collectPatternIdentifiers(p.argument, out, depth + 1);
      return;
    case 'AssignmentPattern':
      collectPatternIdentifiers(p.left, out, depth + 1);
      return;
    case 'ArrayPattern':
      if (Array.isArray(p.elements)) {
        for (const el of p.elements) collectPatternIdentifiers(el, out, depth + 1);
      }
      return;
    case 'ObjectPattern':
      if (Array.isArray(p.properties)) {
        for (const prop of p.properties) {
          if (!prop || typeof prop !== 'object') continue;
          const pr = prop as Record<string, unknown>;
          if (pr.type === 'RestElement') {
            collectPatternIdentifiers(pr.argument, out, depth + 1);
          } else if (pr.type === 'Property') {
            collectPatternIdentifiers(pr.value, out, depth + 1);
          }
        }
      }
      return;
  }
}

function buildLexicalScopeResolver(ast: unknown): WeakMap<object, BindingKey> {
  const identKeyMap = new WeakMap<object, BindingKey>();
  let nextBindingId = 1;

  const ensureBinding = (scope: LexicalScope, name: string): LexicalBinding => {
    let b = scope.bindings.get(name);
    if (!b) {
      b = { id: nextBindingId++, name };
      scope.bindings.set(name, b);
    }
    return b;
  };

  const ensureBodyVarBinding = (varScope: LexicalScope, name: string): LexicalBinding => {
    if (varScope.kind === 'function' && varScope.parent?.kind === 'param') {
      const paramHit = varScope.parent.bindings.get(name);
      if (paramHit) return paramHit;
    }
    return ensureBinding(varScope, name);
  };

  const nearestVarScope = (scope: LexicalScope): LexicalScope => {
    let cur: LexicalScope | null = scope;
    while (cur && cur.kind === 'block' && cur.parent) {
      cur = cur.parent;
    }
    return cur ?? scope;
  };

  const resolveBindingKey = (scope: LexicalScope, name: string): BindingKey => {
    let cur: LexicalScope | null = scope;
    while (cur) {
      const hit = cur.bindings.get(name);
      if (hit) return hit;
      cur = cur.parent;
    }
    return `global:${name}`;
  };

  const hoistVarsAndBlockFns = (
    node: unknown,
    varScope: LexicalScope,
    lexScope: LexicalScope,
    depth = 0,
  ) => {
    if (depth > MAX_AST_DEPTH) throw new AstDepthExceededError();
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node) hoistVarsAndBlockFns(item, varScope, lexScope, depth);
      return;
    }
    const obj = node as Record<string, unknown>;
    if (
      obj.type === 'FunctionDeclaration' ||
      obj.type === 'FunctionExpression' ||
      obj.type === 'ArrowFunctionExpression' ||
      obj.type === 'StaticBlock'
    ) {
      if (obj.type === 'FunctionDeclaration' && obj.id && typeof obj.id === 'object') {
        const name = String((obj.id as Record<string, unknown>).name ?? '');
        if (name) ensureBinding(lexScope, name);
      }
      return;
    }
    if (obj.type === 'VariableDeclaration') {
      const target = obj.kind === 'var' ? varScope : lexScope === varScope ? varScope : null;
      if (target && Array.isArray(obj.declarations)) {
        const ids: Array<Record<string, unknown>> = [];
        for (const d of obj.declarations) {
          if (d && typeof d === 'object') {
            collectPatternIdentifiers((d as Record<string, unknown>).id, ids);
          }
        }
        for (const id of ids) {
          const name = String(id.name ?? '');
          if (name) {
            if (obj.kind === 'var') ensureBodyVarBinding(target, name);
            else ensureBinding(target, name);
          }
        }
      }
    }
    if (obj.type === 'ClassDeclaration' && lexScope === varScope && obj.id && typeof obj.id === 'object') {
      const name = String((obj.id as Record<string, unknown>).name ?? '');
      if (name) ensureBinding(varScope, name);
    }
    if (obj.type === 'ImportDeclaration' && lexScope === varScope && Array.isArray(obj.specifiers)) {
      for (const s of obj.specifiers) {
        const loc = (s as Record<string, unknown> | undefined)?.local as
          | Record<string, unknown>
          | undefined;
        const name = typeof loc?.name === 'string' ? loc.name : '';
        if (name) ensureBinding(varScope, name);
      }
    }
    if (
      obj.type === 'BlockStatement' ||
      obj.type === 'SwitchStatement' ||
      obj.type === 'ForStatement' ||
      obj.type === 'ForInStatement' ||
      obj.type === 'ForOfStatement'
    ) {
      // Only descend into nested blocks/loops for hoisted `var` (not lexical bindings of inner blocks)
      for (const key of Object.keys(obj)) {
        if (key === 'loc' || key === 'start' || key === 'end') continue;
        hoistVarsInSubtree(obj[key], varScope, depth + 1);
      }
      return;
    }
    for (const key of Object.keys(obj)) {
      if (key === 'loc' || key === 'start' || key === 'end') continue;
      hoistVarsAndBlockFns(obj[key], varScope, lexScope, depth + 1);
    }
  };

  const hoistVarsInSubtree = (node: unknown, varScope: LexicalScope, depth = 0) => {
    if (depth > MAX_AST_DEPTH) throw new AstDepthExceededError();
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node) hoistVarsInSubtree(item, varScope, depth);
      return;
    }
    const obj = node as Record<string, unknown>;
    if (
      obj.type === 'FunctionDeclaration' ||
      obj.type === 'FunctionExpression' ||
      obj.type === 'ArrowFunctionExpression' ||
      obj.type === 'StaticBlock'
    ) {
      return;
    }
    if (obj.type === 'VariableDeclaration' && obj.kind === 'var' && Array.isArray(obj.declarations)) {
      const ids: Array<Record<string, unknown>> = [];
      for (const d of obj.declarations) {
        if (d && typeof d === 'object') {
          collectPatternIdentifiers((d as Record<string, unknown>).id, ids);
        }
      }
      for (const id of ids) {
        const name = String(id.name ?? '');
        if (name) ensureBodyVarBinding(varScope, name);
      }
    }
    for (const key of Object.keys(obj)) {
      if (key === 'loc' || key === 'start' || key === 'end') continue;
      hoistVarsInSubtree(obj[key], varScope, depth + 1);
    }
  };

  const prebindDirectLexicals = (stmts: unknown, scope: LexicalScope) => {
    if (!Array.isArray(stmts)) return;
    for (const st of stmts) {
      if (!st || typeof st !== 'object') continue;
      const s = st as Record<string, unknown>;
      if (s.type === 'VariableDeclaration' && s.kind !== 'var' && Array.isArray(s.declarations)) {
        const ids: Array<Record<string, unknown>> = [];
        for (const d of s.declarations) {
          if (d && typeof d === 'object') {
            collectPatternIdentifiers((d as Record<string, unknown>).id, ids);
          }
        }
        for (const id of ids) {
          const name = String(id.name ?? '');
          if (name) ensureBinding(scope, name);
        }
      } else if (s.type === 'ClassDeclaration' && s.id && typeof s.id === 'object') {
        const name = String((s.id as Record<string, unknown>).name ?? '');
        if (name) ensureBinding(scope, name);
      } else if (s.type === 'FunctionDeclaration' && s.id && typeof s.id === 'object') {
        const name = String((s.id as Record<string, unknown>).name ?? '');
        if (name) ensureBinding(scope, name);
      }
    }
  };

  const visitChildren = (
    obj: Record<string, unknown>,
    scope: LexicalScope,
    depth: number,
    skipKeys?: ReadonlySet<string>,
  ) => {
    for (const key of Object.keys(obj)) {
      if (key === 'loc' || key === 'start' || key === 'end' || skipKeys?.has(key)) continue;
      const val = obj[key];
      if (val && typeof val === 'object') {
        visit(val, obj, scope, depth + 1);
      }
    }
  };

  const visit = (
    node: unknown,
    parent: Record<string, unknown> | null,
    scope: LexicalScope,
    depth = 0,
  ): void => {
    if (depth > MAX_AST_DEPTH) throw new AstDepthExceededError();
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node) visit(item, parent, scope, depth);
      return;
    }
    const obj = node as Record<string, unknown>;
    const type = obj.type as string | undefined;

    if (type === 'Program') {
      const progScope: LexicalScope = { kind: 'program', parent: null, bindings: new Map() };
      hoistVarsAndBlockFns(obj.body, progScope, progScope);
      visitChildren(obj, progScope, depth);
      return;
    }

    if (
      type === 'FunctionDeclaration' ||
      type === 'FunctionExpression' ||
      type === 'ArrowFunctionExpression'
    ) {
      if (type === 'FunctionDeclaration' && obj.id && typeof obj.id === 'object') {
        const name = String((obj.id as Record<string, unknown>).name ?? '');
        if (name) {
          ensureBinding(scope, name);
          identKeyMap.set(obj.id, resolveBindingKey(scope, name));
        }
      }
      let paramParent: LexicalScope = scope;
      if (type === 'FunctionExpression' && obj.id && typeof obj.id === 'object') {
        const fnName = String((obj.id as Record<string, unknown>).name ?? '');
        if (fnName) {
          const headerScope: LexicalScope = { kind: 'block', parent: scope, bindings: new Map() };
          ensureBinding(headerScope, fnName);
          identKeyMap.set(obj.id, resolveBindingKey(headerScope, fnName));
          paramParent = headerScope;
        }
      }
      const paramScope: LexicalScope = { kind: 'param', parent: paramParent, bindings: new Map() };
      if (Array.isArray(obj.params)) {
        const paramIds: Array<Record<string, unknown>> = [];
        for (const p of obj.params) collectPatternIdentifiers(p, paramIds);
        for (const id of paramIds) {
          const name = String(id.name ?? '');
          if (name) ensureBinding(paramScope, name);
        }
        for (const p of obj.params) visit(p, obj, paramScope, depth + 1);
      }
      const bodyScope: LexicalScope = { kind: 'function', parent: paramScope, bindings: new Map() };
      if (obj.body && typeof obj.body === 'object') {
        const bodyObj = obj.body as Record<string, unknown>;
        if (bodyObj.type === 'BlockStatement') {
          prebindDirectLexicals(bodyObj.body, bodyScope);
          hoistVarsAndBlockFns(bodyObj.body, bodyScope, bodyScope);
          visitChildren(bodyObj, bodyScope, depth + 1);
        } else {
          visit(obj.body, obj, bodyScope, depth + 1);
        }
      }
      return;
    }

    if (type === 'StaticBlock') {
      const sbScope: LexicalScope = { kind: 'function', parent: scope, bindings: new Map() };
      prebindDirectLexicals(obj.body, sbScope);
      hoistVarsAndBlockFns(obj.body, sbScope, sbScope);
      visitChildren(obj, sbScope, depth);
      return;
    }

    if (type === 'BlockStatement') {
      const blockScope: LexicalScope = { kind: 'block', parent: scope, bindings: new Map() };
      prebindDirectLexicals(obj.body, blockScope);
      visitChildren(obj, blockScope, depth);
      return;
    }

    if (type === 'ForStatement' || type === 'ForInStatement' || type === 'ForOfStatement') {
      const forScope: LexicalScope = { kind: 'block', parent: scope, bindings: new Map() };
      const initNode = (type === 'ForStatement' ? obj.init : obj.left) as
        | Record<string, unknown>
        | undefined;
      if (initNode?.type === 'VariableDeclaration' && initNode.kind !== 'var') {
        const ids: Array<Record<string, unknown>> = [];
        for (const d of (Array.isArray(initNode.declarations) ? initNode.declarations : [])) {
          if (d && typeof d === 'object') {
            collectPatternIdentifiers((d as Record<string, unknown>).id, ids);
          }
        }
        for (const id of ids) {
          const name = String(id.name ?? '');
          if (name) ensureBinding(forScope, name);
        }
      }
      visitChildren(obj, forScope, depth);
      return;
    }

    if (type === 'CatchClause') {
      const catchScope: LexicalScope = { kind: 'block', parent: scope, bindings: new Map() };
      if (obj.param) {
        const ids: Array<Record<string, unknown>> = [];
        collectPatternIdentifiers(obj.param, ids);
        for (const id of ids) {
          const name = String(id.name ?? '');
          if (name) ensureBinding(catchScope, name);
        }
        visit(obj.param, obj, catchScope, depth + 1);
      }
      if (obj.body) {
        const b = obj.body as Record<string, unknown>;
        if (b.type === 'BlockStatement') {
          prebindDirectLexicals(b.body, catchScope);
          visitChildren(b, catchScope, depth + 1);
        } else {
          visit(b, obj, catchScope, depth + 1);
        }
      }
      return;
    }

    if (type === 'SwitchStatement') {
      if (obj.discriminant) {
        visit(obj.discriminant, obj, scope, depth + 1);
      }
      const switchScope: LexicalScope = { kind: 'block', parent: scope, bindings: new Map() };
      if (Array.isArray(obj.cases)) {
        for (const sc of obj.cases) {
          if (sc && typeof sc === 'object') {
            prebindDirectLexicals((sc as Record<string, unknown>).consequent, switchScope);
          }
        }
        visit(obj.cases, obj, switchScope, depth + 1);
      }
      return;
    }

    if (type === 'ClassExpression' && obj.id && typeof obj.id === 'object') {
      if (obj.superClass) {
        visit(obj.superClass, obj, scope, depth + 1);
      }
      const clsScope: LexicalScope = { kind: 'block', parent: scope, bindings: new Map() };
      const name = String((obj.id as Record<string, unknown>).name ?? '');
      if (name) ensureBinding(clsScope, name);
      visitChildren(obj, clsScope, depth, new Set(['superClass']));
      return;
    }

    if (type === 'VariableDeclaration' && obj.kind === 'var' && Array.isArray(obj.declarations)) {
      const varScope = nearestVarScope(scope);
      const ids: Array<Record<string, unknown>> = [];
      for (const d of obj.declarations) {
        if (d && typeof d === 'object') {
          collectPatternIdentifiers((d as Record<string, unknown>).id, ids);
        }
      }
      for (const id of ids) {
        const name = String(id.name ?? '');
        if (name) ensureBodyVarBinding(varScope, name);
      }
      visitChildren(obj, scope, depth);
      return;
    }

    if (type === 'Identifier') {
      const name = String(obj.name ?? '');
      if (name) {
        identKeyMap.set(obj, resolveBindingKey(scope, name));
      }
      return;
    }

    const skipKeys = new Set<string>();
    if (type === 'MemberExpression' && !obj.computed) skipKeys.add('property');
    if (type === 'Property' && !obj.computed) skipKeys.add('key');
    if ((type === 'MethodDefinition' || type === 'PropertyDefinition') && !obj.computed) {
      skipKeys.add('key');
    }
    if (type === 'ImportSpecifier') skipKeys.add('imported');
    if (type === 'ExportSpecifier') skipKeys.add('exported');
    if (type === 'LabeledStatement' || type === 'BreakStatement' || type === 'ContinueStatement') {
      skipKeys.add('label');
    }

    visitChildren(obj, scope, depth, skipKeys);
  };

  visit(ast, null, { kind: 'program', parent: null, bindings: new Map() }, 0);
  return identKeyMap;
}

function isSafeRequireMainGuard(
  identNode: Record<string, unknown>,
  parent: Record<string, unknown> | null,
  grandparent: Record<string, unknown> | null,
  identKeyMap: WeakMap<object, BindingKey>,
): boolean {
  if (
    parent?.type !== 'MemberExpression' ||
    parent.computed ||
    parent.object !== identNode ||
    staticPropName(parent.property, false) !== 'main'
  ) {
    return false;
  }
  if (
    grandparent?.type !== 'BinaryExpression' ||
    (grandparent.operator !== '===' &&
      grandparent.operator !== '!==' &&
      grandparent.operator !== '==' &&
      grandparent.operator !== '!=')
  ) {
    return false;
  }
  const other = grandparent.left === parent ? grandparent.right : grandparent.left;
  return Boolean(other && typeof other === 'object' && identKeyMap.get(other) === 'global:module');
}

function isSafeRequireResolveCall(
  identNode: Record<string, unknown>,
  parent: Record<string, unknown> | null,
  grandparent: Record<string, unknown> | null,
): boolean {
  if (
    parent?.type !== 'MemberExpression' ||
    parent.computed ||
    parent.object !== identNode ||
    staticPropName(parent.property, false) !== 'resolve'
  ) {
    return false;
  }
  if (grandparent?.type !== 'CallExpression' || grandparent.callee !== parent) {
    return false;
  }
  const args = Array.isArray(grandparent.arguments) ? grandparent.arguments : [];
  return args.length >= 1 && extractStaticStringArg(args[0]) !== null;
}

function isModuleInRequireMainGuard(
  identNode: Record<string, unknown>,
  parent: Record<string, unknown> | null,
  identKeyMap: WeakMap<object, BindingKey>,
): boolean {
  if (
    parent?.type !== 'BinaryExpression' ||
    (parent.operator !== '===' &&
      parent.operator !== '!==' &&
      parent.operator !== '==' &&
      parent.operator !== '!=')
  ) {
    return false;
  }
  const other = (parent.left === identNode ? parent.right : parent.left) as
    | Record<string, unknown>
    | undefined;
  return Boolean(
    other?.type === 'MemberExpression' &&
      !other.computed &&
      other.object &&
      typeof other.object === 'object' &&
      identKeyMap.get(other.object) === 'global:require' &&
      staticPropName(other.property, false) === 'main',
  );
}

function isIifeFunctionNode(node: unknown): node is Record<string, unknown> {
  if (!node || typeof node !== 'object') return false;
  const n = node as Record<string, unknown>;
  return n.type === 'FunctionExpression' || n.type === 'ArrowFunctionExpression';
}

function isInstanceofPanelTest(node: unknown): boolean {
  return Boolean(
    node &&
      typeof node === 'object' &&
      (node as Record<string, unknown>).type === 'BinaryExpression' &&
      (node as Record<string, unknown>).operator === 'instanceof' &&
      memberPath((node as Record<string, unknown>).right) === 'Panel',
  );
}

function isThisAliasAssignment(
  node: Record<string, unknown>,
  parent: Record<string, unknown> | null,
  grandparent: Record<string, unknown> | null,
): boolean {
  if (!parent) return false;
  if (
    parent.type === 'VariableDeclarator' &&
    parent.init === node &&
    parent.id &&
    typeof parent.id === 'object' &&
    (parent.id as Record<string, unknown>).type === 'Identifier'
  ) {
    return true;
  }
  if (
    parent.type === 'AssignmentExpression' &&
    parent.operator === '=' &&
    parent.right === node &&
    parent.left &&
    typeof parent.left === 'object' &&
    (parent.left as Record<string, unknown>).type === 'Identifier' &&
    grandparent?.type === 'ExpressionStatement'
  ) {
    return true;
  }
  return false;
}

function isNonValueIdentifierPosition(
  node: Record<string, unknown>,
  parent: Record<string, unknown> | null,
  grandparent: Record<string, unknown> | null,
): boolean {
  if (!parent) return false;
  if (parent.type === 'VariableDeclarator' && parent.id === node) return true;
  if (parent.type === 'AssignmentExpression' && parent.left === node) return true;
  if (parent.type === 'AssignmentPattern' && parent.left === node) return true;
  if (parent.type === 'RestElement' && parent.argument === node) return true;
  if (parent.type === 'ArrayPattern') return true;
  if (parent.type === 'MemberExpression' && !parent.computed && parent.property === node) {
    return true;
  }
  if (parent.type === 'Property') {
    if (parent.key === node && !parent.computed && !parent.shorthand) return true;
    if (grandparent?.type === 'ObjectPattern' && parent.value === node) return true;
  }
  if (
    (parent.type === 'MethodDefinition' || parent.type === 'PropertyDefinition') &&
    !parent.computed &&
    parent.key === node
  ) {
    return true;
  }
  if (
    parent.type === 'FunctionDeclaration' ||
    parent.type === 'FunctionExpression' ||
    parent.type === 'ArrowFunctionExpression'
  ) {
    if (parent.id === node) return true;
    if (Array.isArray(parent.params) && parent.params.includes(node)) return true;
  }
  if (
    (parent.type === 'ClassDeclaration' || parent.type === 'ClassExpression') &&
    parent.id === node
  ) {
    return true;
  }
  if (parent.type === 'CatchClause' && parent.param === node) return true;
  if (
    parent.type === 'ImportSpecifier' ||
    parent.type === 'ImportDefaultSpecifier' ||
    parent.type === 'ImportNamespaceSpecifier'
  ) {
    return true;
  }
  if (
    parent.type === 'LabeledStatement' ||
    parent.type === 'BreakStatement' ||
    parent.type === 'ContinueStatement'
  ) {
    return true;
  }
  return false;
}

function isEscapingThisExpression(
  node: Record<string, unknown>,
  parent: Record<string, unknown> | null,
  grandparent: Record<string, unknown> | null,
  ctx: WalkAstContext,
  allowScriptUiIife = false,
): boolean {
  if (ctx.inClassOrMethod) return false;
  if (!parent) return false;
  if (parent.type === 'MemberExpression' && parent.object === node) return false;
  if (parent.type === 'UnaryExpression' && parent.operator === 'typeof') return false;
  if (parent.type === 'BinaryExpression') return false;
  if (ctx.inNonArrowFunction && isThisAliasAssignment(node, parent, grandparent)) return false;
  if (allowScriptUiIife) {
    if (
      parent.type === 'CallExpression' &&
      isIifeFunctionNode(parent.callee) &&
      Array.isArray(parent.arguments) &&
      parent.arguments.includes(node)
    ) {
      return false;
    }
    if (
      parent.type === 'ConditionalExpression' &&
      (parent.consequent === node || parent.alternate === node) &&
      isInstanceofPanelTest(parent.test)
    ) {
      return false;
    }
  }
  return true;
}

function isEscapingThisAliasIdentifier(
  node: Record<string, unknown>,
  parent: Record<string, unknown> | null,
  grandparent: Record<string, unknown> | null,
  allowScriptUiIife = false,
): boolean {
  if (!parent) return false;
  if (isNonValueIdentifierPosition(node, parent, grandparent)) return false;
  if (parent.type === 'MemberExpression' && parent.object === node) return false;
  if (
    parent.type === 'UnaryExpression' &&
    (parent.operator === 'typeof' || parent.operator === '!')
  ) {
    return false;
  }
  if (parent.type === 'BinaryExpression') return false;
  if (parent.type === 'LogicalExpression' && parent.operator === '&&' && parent.left === node) {
    return false;
  }
  if (
    (parent.type === 'IfStatement' ||
      parent.type === 'WhileStatement' ||
      parent.type === 'DoWhileStatement' ||
      parent.type === 'ForStatement' ||
      parent.type === 'ConditionalExpression') &&
    parent.test === node
  ) {
    return false;
  }
  if (isThisAliasAssignment(node, parent, grandparent)) return false;
  if (allowScriptUiIife) {
    if (
      parent.type === 'CallExpression' &&
      isIifeFunctionNode(parent.callee) &&
      Array.isArray(parent.arguments) &&
      parent.arguments.includes(node)
    ) {
      return false;
    }
    if (
      parent.type === 'ConditionalExpression' &&
      (parent.consequent === node || parent.alternate === node) &&
      isInstanceofPanelTest(parent.test)
    ) {
      return false;
    }
  }
  return true;
}

function collectThisAliasBindings(
  ast: unknown,
  identKeyMap: WeakMap<object, BindingKey>,
  allowScriptUiIife = false,
): Set<BindingKey> {
  const thisAliasBindings = new Set<BindingKey>();
  const assignEdges: Array<{ key: BindingKey; rhs: unknown }> = [];
  const iifeArgEdges: Array<{ paramKey: BindingKey; arg: Record<string, unknown> }> = [];

  walkAst(ast, (n, _p, _gp, ctx) => {
    if (
      allowScriptUiIife &&
      n.type === 'CallExpression' &&
      !ctx.inClassOrMethod &&
      isIifeFunctionNode(n.callee) &&
      Array.isArray(n.arguments) &&
      Array.isArray(n.callee.params)
    ) {
      const params = n.callee.params as unknown[];
      for (let i = 0; i < n.arguments.length && i < params.length; i++) {
        const arg = n.arguments[i] as Record<string, unknown> | undefined;
        const param = params[i] as Record<string, unknown> | undefined;
        if (arg && param?.type === 'Identifier') {
          const pk = identKeyMap.get(param);
          if (pk) {
            if (arg.type === 'ThisExpression') {
              thisAliasBindings.add(pk);
            } else if (arg.type === 'Identifier') {
              iifeArgEdges.push({ paramKey: pk, arg });
            }
          }
        }
      }
    }
    if (
      n.type === 'VariableDeclarator' &&
      n.id &&
      (n.id as Record<string, unknown>).type === 'Identifier' &&
      n.init
    ) {
      const k = identKeyMap.get(n.id);
      if (k) {
        const initObj = n.init as Record<string, unknown>;
        if (initObj.type === 'ThisExpression' && !ctx.inClassOrMethod) {
          thisAliasBindings.add(k);
        } else {
          assignEdges.push({ key: k, rhs: n.init });
        }
      }
    } else if (
      n.type === 'AssignmentExpression' &&
      n.operator === '=' &&
      n.left &&
      (n.left as Record<string, unknown>).type === 'Identifier' &&
      n.right
    ) {
      const k = identKeyMap.get(n.left);
      if (k) {
        const rightObj = n.right as Record<string, unknown>;
        if (rightObj.type === 'ThisExpression' && !ctx.inClassOrMethod) {
          thisAliasBindings.add(k);
        } else {
          assignEdges.push({ key: k, rhs: n.right });
        }
      }
    }
  });

  for (let pass = 0; pass < 8; pass++) {
    let changed = false;
    for (const edge of assignEdges) {
      if (thisAliasBindings.has(edge.key)) continue;
      const rhsObj = edge.rhs && typeof edge.rhs === 'object' ? (edge.rhs as Record<string, unknown>) : null;
      if (rhsObj?.type === 'Identifier') {
        const rk = identKeyMap.get(rhsObj);
        if (rk && thisAliasBindings.has(rk)) {
          thisAliasBindings.add(edge.key);
          changed = true;
        }
      }
    }
    for (const edge of iifeArgEdges) {
      if (thisAliasBindings.has(edge.paramKey)) continue;
      const ak = identKeyMap.get(edge.arg);
      if (ak && thisAliasBindings.has(ak)) {
        thisAliasBindings.add(edge.paramKey);
        changed = true;
      }
    }
    if (!changed) break;
  }

  return thisAliasBindings;
}

function isFunctionOrProtoExpr(
  expr: unknown,
  identKeyMap: WeakMap<object, BindingKey>,
  fnBindings: ReadonlySet<BindingKey>,
  depth = 0,
): boolean {
  if (depth > 16 || !expr || typeof expr !== 'object') return false;
  const e = expr as Record<string, unknown>;
  if (e.type === 'FunctionExpression' || e.type === 'ArrowFunctionExpression') {
    return true;
  }
  if (e.type === 'ChainExpression') {
    return isFunctionOrProtoExpr(e.expression, identKeyMap, fnBindings, depth + 1);
  }
  if (e.type === 'SequenceExpression' && Array.isArray(e.expressions) && e.expressions.length > 0) {
    return isFunctionOrProtoExpr(
      e.expressions[e.expressions.length - 1],
      identKeyMap,
      fnBindings,
      depth + 1,
    );
  }
  if (e.type === 'Identifier') {
    const k = identKeyMap.get(e);
    return Boolean(k && fnBindings.has(k));
  }
  if (e.type === 'CallExpression') {
    const callee = memberPath(e.callee);
    if (
      callee === 'Object.getPrototypeOf' ||
      callee === 'Reflect.getPrototypeOf' ||
      /(^|\.)(?:getPrototypeOf|bind)$/.test(callee)
    ) {
      return true;
    }
  }
  if (e.type === 'MemberExpression') {
    const p = staticPropName(e.property, Boolean(e.computed));
    if (p === 'prototype' || p === '__proto__' || p === 'constructor') {
      return true;
    }
    if (
      !e.computed &&
      p !== 'length' &&
      e.object &&
      typeof e.object === 'object' &&
      ((e.object as Record<string, unknown>).type === 'ArrayExpression' ||
        ((e.object as Record<string, unknown>).type === 'Literal' &&
          typeof (e.object as Record<string, unknown>).value === 'string'))
    ) {
      return true;
    }
  }
  return false;
}

function collectFunctionOrProtoBindings(
  ast: unknown,
  identKeyMap: WeakMap<object, BindingKey>,
): Set<BindingKey> {
  const fnBindings = new Set<BindingKey>();
  const assignEdges: Array<{ key: BindingKey; rhs: unknown }> = [];

  walkAst(ast, (n) => {
    if (n.type === 'FunctionDeclaration' && n.id && typeof n.id === 'object') {
      const k = identKeyMap.get(n.id);
      if (k) fnBindings.add(k);
    } else if (
      n.type === 'VariableDeclarator' &&
      n.id &&
      (n.id as Record<string, unknown>).type === 'Identifier' &&
      n.init
    ) {
      const k = identKeyMap.get(n.id);
      if (k) assignEdges.push({ key: k, rhs: n.init });
    } else if (
      n.type === 'AssignmentExpression' &&
      n.left &&
      (n.left as Record<string, unknown>).type === 'Identifier' &&
      n.right
    ) {
      const k = identKeyMap.get(n.left);
      if (k) assignEdges.push({ key: k, rhs: n.right });
    }
  });

  for (let pass = 0; pass < 8; pass++) {
    let changed = false;
    for (const edge of assignEdges) {
      if (!fnBindings.has(edge.key) && isFunctionOrProtoExpr(edge.rhs, identKeyMap, fnBindings)) {
        fnBindings.add(edge.key);
        changed = true;
      }
    }
    if (!changed) break;
  }

  return fnBindings;
}

const REFLECTION_SENSITIVE_GLOBALS = new Set<BindingKey>([
  'global:globalThis',
  'global:global',
  'global:window',
  'global:self',
  'global:process',
  'global:module',
  'global:$',
  'global:system',
  'global:Function',
  'global:Reflect',
]);

function isDangerousReflectionCall(
  calleePath: string,
  args: unknown[],
  identKeyMap: WeakMap<object, BindingKey>,
  fnBindings: ReadonlySet<BindingKey>,
  ctx: WalkAstContext,
  extraSensitiveBindings?: ReadonlySet<BindingKey>,
): boolean {
  if (REFLECTION_INVOKE_RE.test(calleePath)) {
    return true;
  }
  if (!REFLECTION_GET_RE.test(calleePath)) {
    return false;
  }
  if (args.length < 2) {
    return true;
  }
  const staticKey = extractStaticStringArg(args[1]);
  if (staticKey === null) {
    return true;
  }
  if (
    staticKey === 'constructor' ||
    staticKey === '__proto__' ||
    staticKey === 'eval' ||
    staticKey === 'Function' ||
    staticKey === 'callSystem' ||
    staticKey === 'BridgeTalk' ||
    staticKey === 'scheduleTask' ||
    DANGEROUS_LOADER_PROPS.has(staticKey)
  ) {
    return true;
  }
  const target = args[0];
  if (!target || typeof target !== 'object') return false;
  if (isFunctionOrProtoExpr(target, identKeyMap, fnBindings)) {
    return true;
  }
  const t = target as Record<string, unknown>;
  if (t.type === 'ThisExpression' && !ctx.inClassOrMethod) {
    return true;
  }
  if (t.type === 'Identifier') {
    const k = identKeyMap.get(t);
    if (k && (REFLECTION_SENSITIVE_GLOBALS.has(k) || extraSensitiveBindings?.has(k))) {
      return true;
    }
  }
  if (t.type === 'MemberExpression') {
    const p = memberPath(t);
    if (
      GLOBAL_NESTED_SENSITIVE_RE.test(p) ||
      ENTRY_SYSTEM_MEMBER_RE.test(p) ||
      p === '$.global'
    ) {
      return true;
    }
  }
  return false;
}

function isCompChildProcessBenign(
  compAst: unknown,
  identKeyMap: WeakMap<object, BindingKey> = buildLexicalScopeResolver(compAst),
  fnBindings: ReadonlySet<BindingKey> = collectFunctionOrProtoBindings(compAst, identKeyMap),
  compThisAliasBindings: ReadonlySet<BindingKey> = collectThisAliasBindings(compAst, identKeyMap, false),
): boolean {

  let hasVerifiedBenignCall = false;
  let hasUnsafeConstruct = false;

  const cpModuleAliases = new Set<BindingKey>();
  const cpFnAliases = new Map<BindingKey, string>();
  const allowedAliasNodes = new Set<unknown>();
  const objectPatternProps = new Set<unknown>();
  const exportedDeclarators = new Set<unknown>();
  const trackedCpAssignNodes = new Set<unknown>();

  const aliasQueue: BindingKey[] = [];

  const registerModuleAlias = (key: BindingKey) => {
    if (cpFnAliases.has(key)) {
      hasUnsafeConstruct = true;
      return;
    }
    if (!cpModuleAliases.has(key)) {
      cpModuleAliases.add(key);
      aliasQueue.push(key);
    }
  };

  const registerFnAlias = (key: BindingKey, fnName: string) => {
    if (cpModuleAliases.has(key)) {
      hasUnsafeConstruct = true;
      return;
    }
    const existing = cpFnAliases.get(key);
    if (existing !== undefined && existing !== fnName) {
      hasUnsafeConstruct = true;
      return;
    }
    if (existing === undefined) {
      cpFnAliases.set(key, fnName);
      aliasQueue.push(key);
    }
  };

  const isBareUnshadowedRequire = (calleeNode: unknown): boolean => {
    if (!calleeNode || typeof calleeNode !== 'object') return false;
    const c = calleeNode as Record<string, unknown>;
    return c.type === 'Identifier' && identKeyMap.get(c) === 'global:require';
  };

  const isCpRequireOrImport = (expr: unknown): boolean => {
    if (!expr || typeof expr !== 'object') return false;
    const n = expr as Record<string, unknown>;
    if (n.type === 'AwaitExpression') {
      return isCpRequireOrImport(n.argument);
    }
    if (n.type === 'ImportExpression') {
      const mod = extractStaticStringArg(n.source);
      return mod !== null && CHILD_PROCESS_MOD_RE.test(mod);
    }
    if (n.type === 'CallExpression' && isBareUnshadowedRequire(n.callee)) {
      const args = Array.isArray(n.arguments) ? n.arguments : [];
      const mod = args.length >= 1 ? extractStaticStringArg(args[0]) : null;
      return mod !== null && CHILD_PROCESS_MOD_RE.test(mod);
    }
    return false;
  };

  type CpTarget = { kind: 'module' } | { kind: 'fn'; name: string } | { kind: 'unsafe' } | null;

  const resolveCpTarget = (expr: unknown): CpTarget => {
    if (!expr || typeof expr !== 'object') return null;
    const n = expr as Record<string, unknown>;
    if (n.type === 'ChainExpression') {
      return resolveCpTarget(n.expression);
    }
    if (isCpRequireOrImport(n)) {
      return { kind: 'module' };
    }
    if (n.type === 'Identifier') {
      const key = identKeyMap.get(n);
      if (!key) return null;
      if (cpModuleAliases.has(key)) return { kind: 'module' };
      const mapped = cpFnAliases.get(key);
      if (mapped) return { kind: 'fn', name: mapped };
      return null;
    }
    if (n.type === 'MemberExpression') {
      const objTarget = resolveCpTarget(n.object);
      if (!objTarget) return null;
      if (objTarget.kind !== 'module') return { kind: 'unsafe' };
      const prop = staticPropName(n.property, Boolean(n.computed));
      if (!prop) return { kind: 'unsafe' };
      return { kind: 'fn', name: prop };
    }
    return null;
  };

  const bindLhsTarget = (lhs: unknown, target: Exclude<CpTarget, null>) => {
    if (!lhs || typeof lhs !== 'object') {
      hasUnsafeConstruct = true;
      return;
    }
    if (target.kind === 'unsafe') {
      hasUnsafeConstruct = true;
      return;
    }
    const l = lhs as Record<string, unknown>;
    if (target.kind === 'module') {
      if (l.type === 'Identifier') {
        const key = identKeyMap.get(l);
        if (key) registerModuleAlias(key);
        else hasUnsafeConstruct = true;
      } else if (l.type === 'ObjectPattern' && Array.isArray(l.properties)) {
        for (const prop of l.properties) {
          if (!prop || typeof prop !== 'object') {
            hasUnsafeConstruct = true;
            return;
          }
          const p = prop as Record<string, unknown>;
          if (p.type !== 'Property') {
            hasUnsafeConstruct = true;
            return;
          }
          objectPatternProps.add(p);
          const keyName = staticPropName(p.key, Boolean(p.computed));
          if (!keyName) {
            hasUnsafeConstruct = true;
            return;
          }
          const val = p.value as Record<string, unknown> | undefined;
          if (val?.type === 'Identifier') {
            const valKey = identKeyMap.get(val);
            if (valKey) registerFnAlias(valKey, keyName);
            else hasUnsafeConstruct = true;
          } else if (
            val?.type === 'AssignmentPattern' &&
            (val.left as Record<string, unknown> | undefined)?.type === 'Identifier'
          ) {
            const leftNode = val.left as Record<string, unknown>;
            const valKey = identKeyMap.get(leftNode);
            if (valKey) registerFnAlias(valKey, keyName);
            else hasUnsafeConstruct = true;
          } else {
            hasUnsafeConstruct = true;
            return;
          }
        }
      } else {
        hasUnsafeConstruct = true;
      }
      return;
    }
    if (l.type === 'Identifier') {
      const key = identKeyMap.get(l);
      if (key) registerFnAlias(key, target.name);
      else hasUnsafeConstruct = true;
    } else {
      hasUnsafeConstruct = true;
    }
  };

  const addAllowedCpExpr = (expr: unknown) => {
    if (!expr || typeof expr !== 'object') return;
    allowedAliasNodes.add(expr);
    const e = expr as Record<string, unknown>;
    if (e.type === 'AwaitExpression') addAllowedCpExpr(e.argument);
    else if (e.type === 'ChainExpression') addAllowedCpExpr(e.expression);
    else if (e.type === 'MemberExpression') addAllowedCpExpr(e.object);
  };

  // O(V + E) single-pass collection + worklist alias propagation handles ESM imports, CJS requires, destructuring, defaults & arbitrarily long alias chains
  interface AliasEdge {
    kind: 'decl' | 'assign' | 'pattern';
    node: Record<string, unknown>;
    parent: Record<string, unknown> | null;
    lhs: unknown;
    rhs: unknown;
    resolved: boolean;
  }

  const dependentsByKey = new Map<BindingKey, AliasEdge[]>();

  const extractRootIdentKey = (expr: unknown, depth = 0): BindingKey | null => {
    if (depth > 32 || !expr || typeof expr !== 'object') return null;
    const e = expr as Record<string, unknown>;
    if (e.type === 'Identifier') return identKeyMap.get(e) ?? null;
    if (e.type === 'AwaitExpression') return extractRootIdentKey(e.argument, depth + 1);
    if (e.type === 'ChainExpression') return extractRootIdentKey(e.expression, depth + 1);
    if (e.type === 'MemberExpression') return extractRootIdentKey(e.object, depth + 1);
    return null;
  };

  const applyAliasEdge = (edge: AliasEdge) => {
    if (edge.resolved || hasUnsafeConstruct) return;
    const target = resolveCpTarget(edge.rhs);
    if (!target) return;
    edge.resolved = true;
    if (edge.kind === 'decl') {
      if (exportedDeclarators.has(edge.node)) {
        hasUnsafeConstruct = true;
        return;
      }
      addAllowedCpExpr(edge.rhs);
      bindLhsTarget(edge.lhs, target);
    } else if (edge.kind === 'assign') {
      if (edge.node.operator !== '=' || edge.parent?.type !== 'ExpressionStatement') {
        hasUnsafeConstruct = true;
        return;
      }
      trackedCpAssignNodes.add(edge.node);
      addAllowedCpExpr(edge.rhs);
      bindLhsTarget(edge.lhs, target);
    } else {
      addAllowedCpExpr(edge.rhs);
      bindLhsTarget(edge.lhs, target);
    }
  };

  const registerAliasEdge = (edge: AliasEdge) => {
    applyAliasEdge(edge);
    if (!edge.resolved && !hasUnsafeConstruct) {
      const depKey = extractRootIdentKey(edge.rhs);
      if (depKey) {
        const list = dependentsByKey.get(depKey);
        if (list) list.push(edge);
        else dependentsByKey.set(depKey, [edge]);
      }
    }
  };

  walkAst(compAst, (node, parent) => {
    if (hasUnsafeConstruct) return;
    if (node.type === 'ImportDeclaration') {
      const src = node.source as Record<string, unknown> | undefined;
      const mod = src?.type === 'Literal' && typeof src.value === 'string' ? src.value : '';
      if (
        NODE_MODULE_MOD_RE.test(mod) ||
        NODE_PROCESS_MOD_RE.test(mod) ||
        DANGEROUS_EXEC_MOD_RE.test(mod) ||
        URL_MODULE_SPEC_RE.test(mod)
      ) {
        hasUnsafeConstruct = true;
        return;
      }
      if (!CHILD_PROCESS_MOD_RE.test(mod)) return;
      const specs = Array.isArray(node.specifiers) ? node.specifiers : [];
      for (const s of specs) {
        if (!s || typeof s !== 'object') continue;
        const sp = s as Record<string, unknown>;
        const localNode = sp.local as Record<string, unknown> | undefined;
        const localKey = localNode ? identKeyMap.get(localNode) : undefined;
        if (!localKey) continue;
        if (sp.type === 'ImportDefaultSpecifier' || sp.type === 'ImportNamespaceSpecifier') {
          registerModuleAlias(localKey);
        } else if (sp.type === 'ImportSpecifier') {
          const imp = sp.imported as Record<string, unknown> | undefined;
          const impName =
            imp?.type === 'Identifier'
              ? String(imp.name ?? '')
              : imp?.type === 'Literal' && typeof imp.value === 'string'
                ? imp.value
                : '';
          if (impName) {
            registerFnAlias(localKey, impName);
          } else {
            hasUnsafeConstruct = true;
          }
        }
      }
    } else if (node.type === 'ExportNamedDeclaration' || node.type === 'ExportAllDeclaration') {
      const src = node.source as Record<string, unknown> | undefined;
      const mod = src?.type === 'Literal' && typeof src.value === 'string' ? src.value : '';
      if (
        mod &&
        (CHILD_PROCESS_MOD_RE.test(mod) ||
          NODE_MODULE_MOD_RE.test(mod) ||
          NODE_PROCESS_MOD_RE.test(mod) ||
          DANGEROUS_EXEC_MOD_RE.test(mod) ||
          URL_MODULE_SPEC_RE.test(mod))
      ) {
        hasUnsafeConstruct = true;
      }
      if (node.type === 'ExportNamedDeclaration' && node.declaration && typeof node.declaration === 'object') {
        const decl = node.declaration as Record<string, unknown>;
        if (decl.type === 'VariableDeclaration' && Array.isArray(decl.declarations)) {
          for (const d of decl.declarations) {
            exportedDeclarators.add(d);
          }
        }
      }
    } else if (node.type === 'VariableDeclarator' && node.init) {
      registerAliasEdge({ kind: 'decl', node, parent, lhs: node.id, rhs: node.init, resolved: false });
    } else if (node.type === 'AssignmentExpression' && node.right) {
      registerAliasEdge({ kind: 'assign', node, parent, lhs: node.left, rhs: node.right, resolved: false });
    } else if (node.type === 'AssignmentPattern' && node.right) {
      registerAliasEdge({ kind: 'pattern', node, parent, lhs: node.left, rhs: node.right, resolved: false });
    }
  });

  for (let qi = 0; qi < aliasQueue.length && !hasUnsafeConstruct; qi++) {
    const key = aliasQueue[qi];
    const edges = dependentsByKey.get(key);
    if (!edges) continue;
    for (const edge of edges) {
      applyAliasEdge(edge);
      if (hasUnsafeConstruct) break;
    }
  }

  if (hasUnsafeConstruct) return false;

  const stripAsyncCallback = (methodName: string, rawArgs: unknown[]): unknown[] => {
    if ((methodName === 'exec' || methodName === 'execFile') && rawArgs.length >= 2) {
      const last = rawArgs[rawArgs.length - 1] as Record<string, unknown> | undefined;
      if (last && (last.type === 'ArrowFunctionExpression' || last.type === 'FunctionExpression')) {
        return rawArgs.slice(0, -1);
      }
    }
    return rawArgs;
  };

  const verifyCpCall = (methodName: string, args: unknown[]) => {
    const effectiveArgs = stripAsyncCallback(methodName, args);
    if (methodName === 'exec' || methodName === 'execSync') {
      if (effectiveArgs.length < 1 || effectiveArgs.length > 2) {
        hasUnsafeConstruct = true;
        return;
      }
      const cmd = extractStaticStringArg(effectiveArgs[0]);
      const optsNode = effectiveArgs.length === 2 ? effectiveArgs[1] : null;
      if (cmd !== null && isBenignCommandString(cmd) && !hasDangerousShellOption(optsNode)) {
        hasVerifiedBenignCall = true;
      } else {
        hasUnsafeConstruct = true;
      }
      return;
    }
    if (
      methodName === 'execFile' ||
      methodName === 'execFileSync' ||
      methodName === 'spawn' ||
      methodName === 'spawnSync'
    ) {
      if (effectiveArgs.length < 1 || effectiveArgs.length > 3) {
        hasUnsafeConstruct = true;
        return;
      }
      const bin = extractStaticStringArg(effectiveArgs[0]);
      const trimmedBin = bin !== null ? bin.trim() : '';
      const binLower = normalizeBinName(trimmedBin);
      const binOk =
        bin !== null &&
        CP_SAFE_SPAWN_BINS.test(trimmedBin) &&
        !SHELL_CHAINING_OR_NL.test(trimmedBin) &&
        !DANGEROUS_SHELL_INDICATORS.test(trimmedBin);

      let argsOk = true;
      let optsNode: unknown = null;
      if (effectiveArgs.length === 2) {
        const second = effectiveArgs[1] as Record<string, unknown> | undefined;
        if (second?.type === 'ObjectExpression') {
          optsNode = second;
        } else {
          argsOk = isStaticBenignArgArray(second, binLower);
        }
      } else if (effectiveArgs.length === 3) {
        argsOk = isStaticBenignArgArray(effectiveArgs[1], binLower);
        optsNode = effectiveArgs[2];
      }

      if (binOk && argsOk && !hasDangerousShellOption(optsNode)) {
        hasVerifiedBenignCall = true;
      } else {
        hasUnsafeConstruct = true;
      }
      return;
    }
    hasUnsafeConstruct = true;
  };

  walkAst(compAst, (node, parent, grandparent, ctx) => {
    if (hasUnsafeConstruct) return;
    if (node.type === 'WithStatement') {
      hasUnsafeConstruct = true;
      return;
    }
    if (node.type === 'ThisExpression' && isEscapingThisExpression(node, parent, grandparent, ctx, false)) {
      hasUnsafeConstruct = true;
      return;
    }
    if (node.type === 'ObjectPattern' && Array.isArray(node.properties)) {
      for (const prop of node.properties) {
        if (!prop || typeof prop !== 'object') continue;
        const p = prop as Record<string, unknown>;
        if (p.type !== 'Property') continue;
        const keyName = staticPropName(p.key, Boolean(p.computed));
        if (
          (Boolean(p.computed) && keyName === null) ||
          keyName === 'constructor' ||
          keyName === '__proto__' ||
          (keyName !== null && DANGEROUS_LOADER_PROPS.has(keyName))
        ) {
          hasUnsafeConstruct = true;
          return;
        }
      }
      return;
    }
    if (node.type === 'ImportExpression') {
      const mod = extractStaticStringArg(node.source);
      if (
        mod === null ||
        NODE_MODULE_MOD_RE.test(mod) ||
        NODE_PROCESS_MOD_RE.test(mod) ||
        DANGEROUS_EXEC_MOD_RE.test(mod) ||
        URL_MODULE_SPEC_RE.test(mod) ||
        (CHILD_PROCESS_MOD_RE.test(mod) && !allowedAliasNodes.has(node))
      ) {
        hasUnsafeConstruct = true;
      }
      return;
    }
    if (node.type === 'MemberExpression') {
      const prop = staticPropName(node.property, Boolean(node.computed));
      const mPath = memberPath(node);
      const objNode = node.object as Record<string, unknown> | undefined;
      const objKey = objNode ? identKeyMap.get(objNode) : undefined;
      const isThisAliasObj = Boolean(objKey && compThisAliasBindings.has(objKey));
      const objPath = memberPath(node.object);
      if (prop !== null && DANGEROUS_LOADER_PROPS.has(prop)) {
        hasUnsafeConstruct = true;
        return;
      }
      if (prop === '__proto__' && (objKey === 'global:module' || objKey === 'global:process')) {
        hasUnsafeConstruct = true;
        return;
      }
      if (prop === 'require' && objKey === 'global:module') {
        hasUnsafeConstruct = true;
        return;
      }
      if (prop === 'constructor') {
        if (objKey === 'global:module' || /^module\./.test(mPath) || !isBenignConstructorAccess(node, parent)) {
          hasUnsafeConstruct = true;
          return;
        }
      }
      if (
        /^(?:globalThis|global|window|self|this)\.(eval|Function)$/.test(mPath) ||
        (isThisAliasObj &&
          (prop === 'eval' ||
            prop === 'Function' ||
            prop === 'process' ||
            prop === 'module' ||
            prop === 'globalThis' ||
            prop === 'global' ||
            prop === 'require' ||
            prop === 'Reflect' ||
            prop === 'fetch' ||
            prop === 'WebSocket'))
      ) {
        hasUnsafeConstruct = true;
        return;
      }
      if (GLOBAL_NESTED_SENSITIVE_RE.test(mPath)) {
        const isSafeMemberObj = parent?.type === 'MemberExpression' && parent.object === node;
        const isTypeofGuard = parent?.type === 'UnaryExpression' && parent.operator === 'typeof';
        if (!isSafeMemberObj && !isTypeofGuard) {
          hasUnsafeConstruct = true;
          return;
        }
      }
      if (
        !(parent?.type === 'CallExpression' && parent.callee === node) &&
        REFLECTION_MEMBER_RE.test(mPath)
      ) {
        hasUnsafeConstruct = true;
        return;
      }
      if (node.computed && prop === null && objNode) {
        const isLhsAssign = parent?.type === 'AssignmentExpression' && parent.left === node;
        const isUnsafeThisComputed =
          objNode.type === 'ThisExpression' && !ctx.inClassOrMethod && !isLhsAssign;
        const isUnsafeThisAliasComputed = isThisAliasObj && !isLhsAssign;
        const isUnsafeFnOrProtoComputed =
          !isLhsAssign && isFunctionOrProtoExpr(objNode, identKeyMap, fnBindings);
        if (
          isUnsafeThisComputed ||
          isUnsafeThisAliasComputed ||
          isUnsafeFnOrProtoComputed ||
          objKey === 'global:process' ||
          objKey === 'global:module' ||
          objKey === 'global:globalThis' ||
          objKey === 'global:global' ||
          objKey === 'global:window' ||
          objKey === 'global:self' ||
          objKey === 'global:Reflect' ||
          GLOBAL_NESTED_SENSITIVE_RE.test(objPath)
        ) {
          hasUnsafeConstruct = true;
          return;
        }
      }
      return;
    }
    if (node.type === 'CallExpression') {
      const callee = memberPath(node.callee);
      const args = Array.isArray(node.arguments) ? node.arguments : [];
      if (
        callee === 'eval' ||
        callee === 'Function' ||
        callee === 'constructor' ||
        /(^|\.)(eval|Function|constructor)$/.test(callee) ||
        callee === 'createRequire' ||
        callee === 'getBuiltinModule' ||
        /(^|\.)(createRequire|getBuiltinModule)$/i.test(callee) ||
        isDangerousReflectionCall(callee, args, identKeyMap, fnBindings, ctx, compThisAliasBindings)
      ) {
        hasUnsafeConstruct = true;
        return;
      }
      const isBareReq = isBareUnshadowedRequire(node.callee);
      if (isBareReq || callee === 'module.require' || callee === 'require.main.require') {
        const mod = args.length >= 1 ? extractStaticStringArg(args[0]) : null;
        if (
          mod === null ||
          NODE_MODULE_MOD_RE.test(mod) ||
          NODE_PROCESS_MOD_RE.test(mod) ||
          DANGEROUS_EXEC_MOD_RE.test(mod) ||
          URL_MODULE_SPEC_RE.test(mod)
        ) {
          hasUnsafeConstruct = true;
          return;
        }
        if (isBareReq && CHILD_PROCESS_MOD_RE.test(mod)) {
          if (!allowedAliasNodes.has(node)) {
            hasUnsafeConstruct = true;
          }
          return;
        }
      }

      const cpTarget = resolveCpTarget(node.callee);
      if (cpTarget) {
        addAllowedCpExpr(node.callee);
        if (cpTarget.kind === 'fn') {
          verifyCpCall(cpTarget.name, args);
        } else {
          hasUnsafeConstruct = true;
        }
        return;
      }

      // Non-whitelisted callee passing 'child_process', 'node:module', or 'node:process' string literal
      for (const arg of args) {
        const argMod = extractStaticStringArg(arg);
        if (
          argMod !== null &&
          (CHILD_PROCESS_MOD_RE.test(argMod) ||
            NODE_MODULE_MOD_RE.test(argMod) ||
            NODE_PROCESS_MOD_RE.test(argMod))
        ) {
          hasUnsafeConstruct = true;
          return;
        }
      }
    } else if (node.type === 'NewExpression') {
      const ctor = memberPath(node.callee);
      if (ctor === 'Function' || ctor === 'constructor' || /(^|\.)(Function|constructor)$/.test(ctor)) {
        hasUnsafeConstruct = true;
      }
    }
  });

  if (hasUnsafeConstruct) return false;

  // Reject any escaping / unverified reference to a child_process module/function alias or sensitive globals
  walkAst(compAst, (node, parent, grandparent) => {
    if (hasUnsafeConstruct) return;
    if (node.type === 'Identifier') {
      const key = identKeyMap.get(node);
      if (!key) return;
      if (key === 'global:require') {
        const isDirectStaticCall =
          parent?.type === 'CallExpression' &&
          parent.callee === node &&
          Array.isArray(parent.arguments) &&
          parent.arguments.length >= 1 &&
          extractStaticStringArg(parent.arguments[0]) !== null;
        if (
          !isDirectStaticCall &&
          !isSafeRequireMainGuard(node, parent, grandparent, identKeyMap) &&
          !isSafeRequireResolveCall(node, parent, grandparent)
        ) {
          hasUnsafeConstruct = true;
        }
        return;
      }
      if (
        key === 'global:process' ||
        key === 'global:globalThis' ||
        key === 'global:global' ||
        key === 'global:Reflect'
      ) {
        const isSafeMemberObj = parent?.type === 'MemberExpression' && parent.object === node;
        const isTypeofGuard =
          (parent?.type === 'UnaryExpression' && parent.operator === 'typeof') ||
          parent?.type === 'BinaryExpression';
        if (!isSafeMemberObj && !isTypeofGuard) {
          hasUnsafeConstruct = true;
        }
        return;
      }
      if (key === 'global:module') {
        const isSafeMemberObj = parent?.type === 'MemberExpression' && parent.object === node;
        const isTypeofGuard = parent?.type === 'UnaryExpression' && parent.operator === 'typeof';
        if (!isSafeMemberObj && !isTypeofGuard && !isModuleInRequireMainGuard(node, parent, identKeyMap)) {
          hasUnsafeConstruct = true;
        }
        return;
      }
      if (
        key === 'global:createRequire' ||
        key === 'global:getBuiltinModule' ||
        key === 'global:eval' ||
        key === 'global:Function'
      ) {
        hasUnsafeConstruct = true;
        return;
      }
      if (
        compThisAliasBindings.has(key) &&
        isEscapingThisAliasIdentifier(node, parent, grandparent, false)
      ) {
        hasUnsafeConstruct = true;
        return;
      }
      if (!cpModuleAliases.has(key) && !cpFnAliases.has(key)) return;
      if (allowedAliasNodes.has(node)) return;
      if (
        parent?.type === 'ImportSpecifier' ||
        parent?.type === 'ImportDefaultSpecifier' ||
        parent?.type === 'ImportNamespaceSpecifier'
      ) {
        return;
      }
      if (parent?.type === 'VariableDeclarator' && parent.id === node) return;
      if (parent?.type === 'AssignmentExpression' && parent.left === node) {
        if (!trackedCpAssignNodes.has(parent)) {
          hasUnsafeConstruct = true;
        }
        return;
      }
      if (parent?.type === 'AssignmentPattern' && parent.left === node) return;
      if (parent?.type === 'MemberExpression' && !parent.computed && parent.property === node) {
        return;
      }
      if (
        parent?.type === 'Property' &&
        (objectPatternProps.has(parent) ||
          (parent.key === node && !parent.computed && !parent.shorthand))
      ) {
        return;
      }
      hasUnsafeConstruct = true;
    }
  });

  return hasVerifiedBenignCall && !hasUnsafeConstruct;
}

function scanRegexMatches(
  source: string,
  pattern: RegExp,
  onMatch: (m: RegExpExecArray, line: number) => void,
): void {
  const flags = pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`;
  const re = new RegExp(pattern.source, flags);
  let lastOffset = 0;
  let currentLine = 1;
  let m: RegExpExecArray | null;
  while ((m = re.exec(source)) !== null) {
    const matchIndex = m.index;
    for (let i = lastOffset; i < matchIndex && i < source.length; i++) {
      const code = source.charCodeAt(i);
      if (
        code === 10 ||
        code === 8232 ||
        code === 8233 ||
        (code === 13 && source.charCodeAt(i + 1) !== 10)
      ) {
        currentLine++;
      }
    }
    lastOffset = matchIndex;
    onMatch(m, currentLine);
    if (m[0].length === 0) re.lastIndex++;
  }
}

const FILE_REMOVE_RECEIVER_RE =
  /(?:^|[._])(?:file|folder|dir|tmp|temp|job|out|output|log|path)(?:$|[._0-9])|(?:file|folder|dir|tmp|temp|path)(?:handle)?[0-9]*$/i;

export interface CompanionJsInput {
  name: string;
  source: string;
}

export function scanScriptBundle(
  entrySource: string,
  entryFilename = 'script.jsx',
  companions: CompanionJsInput[] = [],
): StaticScanReport {
  const findings: StaticFinding[] = [];
  const permissions = new Set<PermissionCategory>();
  const requirements = new Set<string>();
  const scannedFiles: string[] = [entryFilename];
  let hasScriptUI = false;
  let hasCompOps = false;
  let hasDangerousShell = false;
  let parserMode: 'ast' | 'regex-fallback' = 'ast';

  const entryLines = entrySource.split(LINE_SPLIT_RE);
  let totalLines = entryLines.length;
  let totalBytes = new TextEncoder().encode(entrySource).byteLength;
  const { cleaned, directives } = stripDirectivesForAst(entrySource);
  const isJsxbin = /@jsxbin@/i.test(entrySource.slice(0, 256));

  let findingSeq = 1;
  const pushFinding = (
    file: string,
    lines: string[],
    category: PermissionCategory,
    severity: RiskLevel,
    title: string,
    detail: string,
    line: number,
  ) => {
    permissions.add(category);
    findings.push({
      id: `f-${findingSeq++}`,
      file,
      category,
      severity,
      title,
      detail,
      line,
      snippet: getLineSnippet(lines, line),
    });
  };

  if (isJsxbin) {
    pushFinding(
      entryFilename,
      entryLines,
      'binary_jsxbin',
      'high',
      '检测到编译后的 JSXBIN 字节码',
      'JSXBIN 是混淆编译后的专有格式，无法完整静态审计或源码预览，建议上传明文 .jsx。',
      1,
    );
  }

  entryLines.forEach((rawLine, idx) => {
    const trimmed = rawLine.trim();
    if (/^(?:#|\/\/\s*@)include(?:path)?\b/i.test(trimmed)) {
      pushFinding(
        entryFilename,
        entryLines,
        'dynamic_eval',
        'high',
        '外部脚本预处理引入 (#include)',
        '检测到 ExtendScript #include / #includepath 指令，会在解析阶段加载并执行外部脚本文件。',
        idx + 1,
      );
    }
  });

  // ---------- 1. Scan Entry ExtendScript (.jsx) ----------
  try {
    const ast = acorn.parse(cleaned, {
      ecmaVersion: 2020,
      sourceType: 'script',
      locations: true,
      allowReturnOutsideFunction: true,
    });

    const entryIdentKeyMap = buildLexicalScopeResolver(ast);
    const entryFnBindings = collectFunctionOrProtoBindings(ast, entryIdentKeyMap);
    const thisAliasBindings = collectThisAliasBindings(ast, entryIdentKeyMap, true);
    const systemAliasBindings = new Set<BindingKey>(['global:system']);
    const isSystemObjectExpr = (expr: unknown): boolean => {
      if (!expr || typeof expr !== 'object') return false;
      const obj = expr as Record<string, unknown>;
      if (obj.type === 'Identifier') {
        const k = entryIdentKeyMap.get(obj);
        return Boolean(k && systemAliasBindings.has(k));
      }
      if (
        obj.type === 'MemberExpression' &&
        staticPropName(obj.property, Boolean(obj.computed)) === 'system' &&
        obj.object &&
        typeof obj.object === 'object' &&
        (obj.object as Record<string, unknown>).type === 'Identifier'
      ) {
        const ok = entryIdentKeyMap.get(obj.object);
        if (ok && thisAliasBindings.has(ok)) return true;
      }
      return ENTRY_SYSTEM_MEMBER_RE.test(memberPath(obj));
    };
    const callSystemAliases = new Set<string>();
    const fileVarBindings = new Set<BindingKey>();
    const isFileOrFolderHandleExpr = (expr: unknown, depth = 0): boolean => {
      if (depth > 16 || !expr || typeof expr !== 'object') return false;
      const obj = expr as Record<string, unknown>;
      if (obj.type === 'Identifier') {
        const k = entryIdentKeyMap.get(obj);
        return Boolean(k && fileVarBindings.has(k));
      }
      if (obj.type === 'NewExpression' || obj.type === 'CallExpression') {
        const ctor = memberPath(obj.callee);
        if (ctor === 'File' || ctor === 'Folder' || /(^|\.)(File|Folder)$/.test(ctor)) {
          return true;
        }
        if (obj.type === 'CallExpression') {
          if (
            /(^|\.)(?:File|Folder)\.(?:openDialog|saveDialog|selectDialog|getFiles)$/i.test(ctor) ||
            /(^|\.)(?:openDlg|saveDlg|selectDlg|getFiles)$/i.test(ctor)
          ) {
            return true;
          }
          if (
            obj.callee &&
            typeof obj.callee === 'object' &&
            (obj.callee as Record<string, unknown>).type === 'MemberExpression'
          ) {
            const calleeMem = obj.callee as Record<string, unknown>;
            const mProp = staticPropName(calleeMem.property, Boolean(calleeMem.computed));
            if (
              mProp &&
              /^(?:getFiles|openDlg|saveDlg|selectDlg|resolve|slice|filter|concat|pop|shift)$/i.test(
                mProp,
              ) &&
              isFileOrFolderHandleExpr(calleeMem.object, depth + 1)
            ) {
              return true;
            }
          }
        }
        return false;
      }
      if (obj.type === 'MemberExpression') {
        const p = memberPath(obj);
        if (FILE_FOLDER_STATIC_PROP_RE.test(p) || /(^|\.)project\.file$/i.test(p)) {
          return true;
        }
        if (obj.computed && isFileOrFolderHandleExpr(obj.object, depth + 1)) {
          return true;
        }
        const prop = staticPropName(obj.property, Boolean(obj.computed));
        if (prop === 'parent' && isFileOrFolderHandleExpr(obj.object, depth + 1)) {
          return true;
        }
      }
      return false;
    };

    const entryAssignEdges: Array<{ key: BindingKey; name: string; rhs: unknown }> = [];
    walkAst(ast, (n) => {
      if (n.type === 'VariableDeclarator' && n.id && (n.id as Record<string, unknown>).type === 'Identifier' && n.init) {
        const name = String((n.id as Record<string, unknown>).name ?? '');
        const k = entryIdentKeyMap.get(n.id);
        if (k) entryAssignEdges.push({ key: k, name, rhs: n.init });
      } else if (
        n.type === 'AssignmentExpression' &&
        n.left &&
        (n.left as Record<string, unknown>).type === 'Identifier' &&
        n.right
      ) {
        const name = String((n.left as Record<string, unknown>).name ?? '');
        const k = entryIdentKeyMap.get(n.left);
        if (k) entryAssignEdges.push({ key: k, name, rhs: n.right });
      }
    });

    for (let pass = 0; pass < 8; pass++) {
      let changed = false;
      for (const edge of entryAssignEdges) {
        const target = memberPath(edge.rhs);
        if (isSystemObjectExpr(edge.rhs) && !systemAliasBindings.has(edge.key)) {
          systemAliasBindings.add(edge.key);
          changed = true;
        }
        if (
          (/(^|\.)callSystem$/i.test(target) || callSystemAliases.has(target)) &&
          !callSystemAliases.has(edge.name)
        ) {
          callSystemAliases.add(edge.name);
          changed = true;
        }
        if (isFileOrFolderHandleExpr(edge.rhs) && !fileVarBindings.has(edge.key)) {
          fileVarBindings.add(edge.key);
          changed = true;
        }
      }
      if (!changed) break;
    }

    const entryExtraSensitiveBindings = new Set<BindingKey>([
      ...thisAliasBindings,
      ...systemAliasBindings,
    ]);

    walkAst(ast, (node, parent, grandparent, ctx) => {
      const loc = node.loc as { start?: { line?: number } } | undefined;
      const line = loc?.start?.line ?? 1;

      if (node.type === 'ThisExpression' && isEscapingThisExpression(node, parent, grandparent, ctx, true)) {
        pushFinding(
          entryFilename,
          entryLines,
          'dynamic_eval',
          'high',
          '疑似通过 this 逃逸全局对象',
          '检测到在非类/方法作用域中将 this 赋值给变量、返回或传参，可能用于隐匿访问 system / eval / Socket。',
          line,
        );
      }

      if (node.type === 'WithStatement') {
        if (isSystemObjectExpr(node.object)) {
          hasDangerousShell = true;
          pushFinding(
            entryFilename,
            entryLines,
            'system_exec',
            'critical',
            '高危作用域展开 (with (system))',
            '检测到 with(system) 语句，可隐藏对 system.callSystem 的直接调用。',
            line,
          );
        } else {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            '动态作用域语句 (with)',
            '检测到 with 语句，可能用于遮蔽或隐藏敏感全局对象调用。',
            line,
          );
        }
      }

      if (node.type === 'CallExpression') {
        const calleePath = memberPath(node.callee);
        const calleeNode = node.callee as Record<string, unknown> | undefined;
        const callArgs = Array.isArray(node.arguments) ? node.arguments : [];
        const isComputedMemberCallee = Boolean(calleeNode?.type === 'MemberExpression' && calleeNode.computed);
        const computedCalleeObj = isComputedMemberCallee ? memberPath(calleeNode?.object) : '';
        const computedPropResolved = isComputedMemberCallee ? extractStaticStringArg(calleeNode?.property) : null;
        const computedObjNode = isComputedMemberCallee
          ? (calleeNode?.object as Record<string, unknown> | undefined)
          : undefined;
        const computedObjKey = computedObjNode ? entryIdentKeyMap.get(computedObjNode) : undefined;

        if (/(^|\.)callSystem$/i.test(calleePath) || callSystemAliases.has(calleePath)) {
          const isBenignLocalTool =
            !callSystemAliases.has(calleePath) &&
            /(^|\.)callSystem$/i.test(calleePath) &&
            isBenignCallSystemArgs(node.arguments);

          if (isBenignLocalTool) {
            requirements.add('需本机安装 Node.js / FFmpeg 等命令行工具');
            requirements.add('需在 AE 首选项开启「允许脚本写入文件和访问网络」');
            pushFinding(
              entryFilename,
              entryLines,
              'system_exec',
              'medium',
              '调用本地 CLI 工具 (system.callSystem)',
              '检测到脚本调用本地 node/ffmpeg 等配套工具执行辅助处理（实参为受限纯字面量且无内联执行参数）。',
              line,
            );
          } else {
            hasDangerousShell = true;
            pushFinding(
              entryFilename,
              entryLines,
              'system_exec',
              'critical',
              '高危系统命令执行 (system.callSystem)',
              '存在动态参数、内联执行参数或高危系统 Shell 命令调用，存在木马下载、系统篡改或数据窃取风险。',
              line,
            );
          }
        } else if (isComputedMemberCallee && computedPropResolved === null && isSystemObjectExpr(calleeNode?.object)) {
          hasDangerousShell = true;
          pushFinding(
            entryFilename,
            entryLines,
            'system_exec',
            'critical',
            '计算属性绕过调用 (system[...])',
            '检测到通过动态计算属性访问 system 对象方法，疑似刻意绕过静态安全审计。',
            line,
          );
        } else if (
          isComputedMemberCallee &&
          computedPropResolved === null &&
          (['$', '$.global', 'app', 'window', 'global', 'globalThis', 'self', 'Reflect'].includes(computedCalleeObj) ||
            (computedCalleeObj === 'this' && !ctx.inClassOrMethod) ||
            Boolean(computedObjKey && thisAliasBindings.has(computedObjKey)) ||
            isFunctionOrProtoExpr(computedObjNode, entryIdentKeyMap, entryFnBindings))
        ) {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            `动态计算属性调用 (${computedCalleeObj || 'expr'}[...])`,
            '检测到通过动态属性名调用敏感全局对象或函数原型方法，可能用于隐藏恶意调用。',
            line,
          );
        } else if (
          isDangerousReflectionCall(
            calleePath,
            callArgs,
            entryIdentKeyMap,
            entryFnBindings,
            ctx,
            entryExtraSensitiveBindings,
          )
        ) {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            `反射动态属性读取/调用 (${calleePath})`,
            '检测到通过 Reflect / getOwnPropertyDescriptor 访问敏感属性或函数原型，可能用于绕过静态安全审查。',
            line,
          );
        } else if (calleePath === 'eval' || /(^|\.)eval$/.test(calleePath)) {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            `动态代码执行 (${calleePath})`,
            '动态求值常被用于隐藏恶意载荷或绕过静态代码审查。',
            line,
          );
        } else if (
          calleePath === 'Function' ||
          calleePath === 'constructor' ||
          /(^|\.)(Function|constructor)$/.test(calleePath)
        ) {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            `动态函数构造 (${calleePath})`,
            '运行时动态编译执行字符串代码，可能隐匿恶意逻辑。',
            line,
          );
        } else if (calleePath === 'BridgeTalk' || /(^|\.)BridgeTalk$/.test(calleePath)) {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            `跨应用脚本通信 (${calleePath})`,
            '检测到 ExtendScript BridgeTalk 调用，可向 After Effects 或其他 Adobe 宿主发送并动态执行任意脚本代码。',
            line,
          );
        } else if (calleePath === 'app.scheduleTask' || /(^|\.)scheduleTask$/.test(calleePath)) {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            `定时执行动态脚本 (${calleePath})`,
            '检测到 app.scheduleTask 调用，可在延迟后动态求值并执行字符串脚本代码。',
            line,
          );
        } else if (calleePath === '$.evalFile' || /(^|\.)evalFile$/i.test(calleePath)) {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            `外部脚本动态求值 (${calleePath})`,
            '检测到 $.evalFile 调用，可动态加载并执行外部脚本文件。',
            line,
          );
        } else if (calleePath === 'Socket' || /(^|\.)Socket$/.test(calleePath)) {
          pushFinding(
            entryFilename,
            entryLines,
            'network',
            'high',
            `创建底层网络套接字 (${calleePath})`,
            '脚本可主动连接外部服务器，存在上传本地隐私数据或拉取远程代码风险。',
            line,
          );
        } else if (calleePath === 'ExternalObject' || /(^|\.)ExternalObject$/.test(calleePath)) {
          pushFinding(
            entryFilename,
            entryLines,
            'system_exec',
            'high',
            `加载原生动态链接库 (${calleePath})`,
            '尝试通过 ExtendScript ExternalObject 加载本地原生二进制库，存在高权限执行风险。',
            line,
          );
        } else if (
          calleePath === 'File' ||
          calleePath === 'Folder' ||
          /(^|\.)(File|Folder)$/.test(calleePath) ||
          FILE_FOLDER_STATIC_METHOD_RE.test(calleePath)
        ) {
          requirements.add('需在 AE 首选项开启「允许脚本写入文件和访问网络」');
          pushFinding(
            entryFilename,
            entryLines,
            'filesystem',
            'medium',
            `访问本地文件系统 (${calleePath})`,
            '脚本会读取、枚举或写入本地磁盘文件（如读取配套 JS/素材、选择目录或输出临时文件）。',
            line,
          );
        } else if (calleePath === 'app.executeCommand' || /(^|\.)executeCommand$/i.test(calleePath)) {
          pushFinding(
            entryFilename,
            entryLines,
            'ae_dom',
            'high',
            `执行 AE 菜单命令 (${calleePath})`,
            '检测到 app.executeCommand 调用，需人工确认触发的命令 ID 是否安全。',
            line,
          );
        } else if (/(^|\.)execute$/i.test(calleePath)) {
          pushFinding(
            entryFilename,
            entryLines,
            'filesystem',
            'high',
            `启动外部程序 (${calleePath})`,
            '尝试直接执行本地可执行文件或脚本，请确认目标路径是否受控。',
            line,
          );
        } else if (/(^|\.)remove$/i.test(calleePath)) {
          const receiver = calleePath.replace(/\.remove$/i, '');
          const recvObj = calleeNode?.type === 'MemberExpression' ? calleeNode.object : undefined;
          const recvKey = recvObj && typeof recvObj === 'object' ? entryIdentKeyMap.get(recvObj) : undefined;
          if (
            (recvKey && fileVarBindings.has(recvKey)) ||
            isFileOrFolderHandleExpr(recvObj) ||
            FILE_REMOVE_RECEIVER_RE.test(receiver)
          ) {
            requirements.add('需在 AE 首选项开启「允许脚本写入文件和访问网络」');
            pushFinding(
              entryFilename,
              entryLines,
              'filesystem',
              'medium',
              `清理本地文件 (${calleePath})`,
              '脚本会清理或删除指定本地文件（若为临时缓存清理属常见行为，请核对路径）。',
              line,
            );
          }
        } else if (/(^|\.)(addComp|addSolid|addText|addShape|addNull)$/i.test(calleePath)) {
          hasCompOps = true;
          permissions.add('ae_dom');
        } else if (calleePath === 'String.fromCharCode') {
          const args = Array.isArray(node.arguments) ? node.arguments : [];
          if (args.length >= 8) {
            pushFinding(
              entryFilename,
              entryLines,
              'obfuscation',
              'medium',
              '疑似字符编码混淆 (String.fromCharCode)',
              '大量字符编码拼接常用于隐藏敏感命令或 URL。',
              line,
            );
          }
        }
      }

      if (node.type === 'NewExpression') {
        const ctor = memberPath(node.callee);
        if (ctor === 'Socket' || /(^|\.)Socket$/.test(ctor)) {
          pushFinding(
            entryFilename,
            entryLines,
            'network',
            'high',
            '创建底层网络套接字 (new Socket)',
            '脚本可主动连接外部服务器，存在上传本地隐私数据或拉取远程代码风险。',
            line,
          );
        } else if (ctor === 'ExternalObject' || /(^|\.)ExternalObject$/i.test(ctor)) {
          pushFinding(
            entryFilename,
            entryLines,
            'system_exec',
            'high',
            '加载原生动态链接库 (new ExternalObject)',
            '尝试通过 ExtendScript ExternalObject 加载本地原生二进制库，存在高权限执行风险。',
            line,
          );
        } else if (ctor === 'File' || ctor === 'Folder' || /(^|\.)(File|Folder)$/.test(ctor)) {
          requirements.add('需在 AE 首选项开启「允许脚本写入文件和访问网络」');
          pushFinding(
            entryFilename,
            entryLines,
            'filesystem',
            'medium',
            `访问本地文件系统 (new ${ctor})`,
            '脚本会读取或写入本地磁盘文件（如读取配套 JS/素材或输出临时文件）。',
            line,
          );
        } else if (ctor === 'BridgeTalk' || /(^|\.)BridgeTalk$/.test(ctor)) {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            `跨应用脚本通信 (new ${ctor})`,
            '检测到 ExtendScript BridgeTalk 实例构造，可向宿主应用发送并动态执行任意脚本代码。',
            line,
          );
        } else if (ctor === 'Function' || ctor === 'constructor' || /(^|\.)(Function|constructor)$/.test(ctor)) {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            `动态构造函数 (new ${ctor})`,
            '运行时动态编译执行字符串代码，可能隐匿恶意逻辑。',
            line,
          );
        } else if (ctor === 'Window') {
          hasScriptUI = true;
          permissions.add('script_ui');
        }
      }

      if (node.type === 'BinaryExpression' && node.operator === 'instanceof') {
        if (memberPath(node.right) === 'Panel') {
          hasScriptUI = true;
          permissions.add('script_ui');
        }
      }

      if (node.type === 'ObjectPattern' && Array.isArray(node.properties)) {
        for (const prop of node.properties) {
          if (!prop || typeof prop !== 'object') continue;
          const p = prop as Record<string, unknown>;
          if (p.type !== 'Property') continue;
          const keyName = staticPropName(p.key, Boolean(p.computed));
          if (keyName === 'callSystem') {
            hasDangerousShell = true;
            pushFinding(
              entryFilename,
              entryLines,
              'system_exec',
              'critical',
              '疑似解构引用 callSystem',
              '检测到从对象解构 callSystem 属性，存在绕过静态安全审计风险。',
              line,
            );
          } else if (keyName === 'constructor' || keyName === '__proto__') {
            pushFinding(
              entryFilename,
              entryLines,
              'dynamic_eval',
              'high',
              `疑似解构敏感属性 (${keyName})`,
              '检测到解构 constructor / __proto__ 属性，可能用于动态构造并执行任意代码。',
              line,
            );
          } else if (Boolean(p.computed) && keyName === null) {
            pushFinding(
              entryFilename,
              entryLines,
              'dynamic_eval',
              'high',
              '疑似通过动态计算键解构属性',
              '检测到对象解构中使用动态计算属性名，可能用于隐匿提取 constructor 或敏感全局属性。',
              line,
            );
          }
        }
      }

      if (node.type === 'MemberExpression') {
        const mPath = memberPath(node);
        const prop = staticPropName(node.property, Boolean(node.computed));
        const isDirectCallCallee = parent?.type === 'CallExpression' && parent.callee === node;
        const isDirectCallOrNewCallee =
          (parent?.type === 'CallExpression' || parent?.type === 'NewExpression') &&
          parent.callee === node;
        const isSafeGuard =
          (parent?.type === 'UnaryExpression' && parent.operator === 'typeof') ||
          parent?.type === 'BinaryExpression';
        if (!isDirectCallCallee && /(^|\.)callSystem$/i.test(mPath)) {
          hasDangerousShell = true;
          pushFinding(
            entryFilename,
            entryLines,
            'system_exec',
            'critical',
            '疑似别名/间接引用 system.callSystem',
            '检测到未直接调用的 system.callSystem 引用（可能被赋值给别名变量或数组间接调用），存在审计绕过风险。',
            line,
          );
        }
        const objNode = node.object as Record<string, unknown> | undefined;
        const objKey = objNode ? entryIdentKeyMap.get(objNode) : undefined;
        const isThisAliasObj = Boolean(objKey && thisAliasBindings.has(objKey));
        if (FILE_FOLDER_STATIC_PROP_RE.test(mPath)) {
          requirements.add('需在 AE 首选项开启「允许脚本写入文件和访问网络」');
          pushFinding(
            entryFilename,
            entryLines,
            'filesystem',
            'medium',
            `访问本地系统目录 (${mPath})`,
            '脚本引用了 ExtendScript File/Folder 静态目录属性（如桌面、临时目录、用户文档等）。',
            line,
          );
        }
        if (ENTRY_SYSTEM_MEMBER_RE.test(mPath) || (isThisAliasObj && prop === 'system')) {
          const isMemberObj = parent?.type === 'MemberExpression' && parent.object === node;
          const isWithObj = parent?.type === 'WithStatement' && parent.object === node;
          if (!isMemberObj && !isWithObj && !isSafeGuard) {
            hasDangerousShell = true;
            pushFinding(
              entryFilename,
              entryLines,
              'system_exec',
              'critical',
              `疑似别名/间接传递 ${mPath}`,
              '检测到对全局 system 对象的间接引用或赋值，存在隐藏调用 system.callSystem 风险。',
              line,
            );
          }
        }
        if (
          isThisAliasObj &&
          !isSafeGuard &&
          (prop === '$' ||
            prop === 'globalThis' ||
            prop === 'global' ||
            prop === 'process' ||
            prop === 'require' ||
            prop === 'Reflect')
        ) {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            `通过 this 别名访问敏感全局成员 (${mPath})`,
            '检测到通过 this 别名访问全局敏感对象或加载器属性，可能用于隐匿执行危险逻辑。',
            line,
          );
        }
        if (mPath === '$.global') {
          const isMemberObj = parent?.type === 'MemberExpression' && parent.object === node;
          if (!isMemberObj && !isSafeGuard) {
            pushFinding(
              entryFilename,
              entryLines,
              'dynamic_eval',
              'high',
              '间接引用 $.global 全局对象',
              '检测到将 $.global 赋值或传参，可能用于隐匿访问 system / Socket / eval。',
              line,
            );
          }
        }
        if (!isDirectCallCallee && REFLECTION_MEMBER_RE.test(mPath)) {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            `间接引用反射方法 (${mPath})`,
            '检测到将 Reflect / getOwnPropertyDescriptor 方法赋值或传参，可能用于绕过静态安全审计。',
            line,
          );
        }
        if (node.computed && prop === null) {
          const objPath = memberPath(node.object);
          const isLhsAssign = parent?.type === 'AssignmentExpression' && parent.left === node;
          if (isSystemObjectExpr(node.object)) {
            hasDangerousShell = true;
            pushFinding(
              entryFilename,
              entryLines,
              'system_exec',
              'critical',
              `计算属性访问 (${objPath}[...])`,
              '检测到通过动态计算属性访问 system 对象，疑似刻意绕过静态安全审计。',
              line,
            );
          } else if (
            ['$', '$.global', 'globalThis', 'global', 'window', 'self', 'Reflect'].includes(objPath) ||
            (objNode?.type === 'ThisExpression' && !ctx.inClassOrMethod && !isLhsAssign) ||
            (isThisAliasObj && !isLhsAssign) ||
            (!isLhsAssign && isFunctionOrProtoExpr(objNode, entryIdentKeyMap, entryFnBindings))
          ) {
            pushFinding(
              entryFilename,
              entryLines,
              'dynamic_eval',
              'high',
              `动态计算属性访问 (${objPath || 'expr'}[...])`,
              '检测到通过动态属性名访问敏感全局对象或函数原型，可能用于隐藏恶意调用。',
              line,
            );
          }
        }
        if (prop === 'constructor' && !isBenignConstructorAccess(node, parent)) {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            '疑似通过 constructor 属性构造动态代码',
            '检测到非常规访问 constructor 属性（非 .name / 相等比较 / typeof），可能用于替代 Function() 执行动态代码。',
            line,
          );
        }
        if (
          (!isDirectCallCallee &&
            (/^(?:globalThis|global|window|self|this|\$\.global)\.eval$/.test(mPath) ||
              (isThisAliasObj && prop === 'eval'))) ||
          (!isDirectCallOrNewCallee &&
            (/^(?:globalThis|global|window|self|this|\$\.global)\.Function$/.test(mPath) ||
              (isThisAliasObj && prop === 'Function')))
        ) {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            `间接动态代码引用 (${mPath})`,
            '检测到对全局 eval / Function 的间接引用，可能用于绕过静态安全审计。',
            line,
          );
        }
        if (
          !isDirectCallOrNewCallee &&
          !isSafeGuard &&
          (/^(?:globalThis|global|window|self|this|\$\.global)\.BridgeTalk$/.test(mPath) ||
            (isThisAliasObj && prop === 'BridgeTalk'))
        ) {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            `间接引用跨应用脚本通信 (${mPath})`,
            '检测到对全局 BridgeTalk 构造器的间接引用，可能用于隐匿执行跨应用脚本代码。',
            line,
          );
        }
        if (!isDirectCallCallee && /(^|\.)scheduleTask$/.test(mPath)) {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            `间接引用定时脚本执行 (${mPath})`,
            '检测到未直接调用的 scheduleTask 引用，可能用于通过别名动态执行字符串脚本。',
            line,
          );
        }
        if (!isDirectCallCallee && /(^|\.)evalFile$/i.test(mPath)) {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            `间接引用外部脚本求值 (${mPath})`,
            '检测到未直接调用的 $.evalFile 引用，可能用于通过别名动态加载外部脚本。',
            line,
          );
        }
        if (
          !isDirectCallOrNewCallee &&
          !isSafeGuard &&
          (/^(?:globalThis|global|window|self|this|\$\.global)\.Socket$/.test(mPath) ||
            (isThisAliasObj && prop === 'Socket'))
        ) {
          pushFinding(
            entryFilename,
            entryLines,
            'network',
            'high',
            `间接引用网络套接字构造器 (${mPath})`,
            '检测到对全局 Socket 构造器的间接引用，可能用于隐匿建立外部网络连接。',
            line,
          );
        }
        if (
          !isDirectCallOrNewCallee &&
          !isSafeGuard &&
          (/^(?:globalThis|global|window|self|this|\$\.global)\.ExternalObject$/.test(mPath) ||
            (isThisAliasObj && prop === 'ExternalObject'))
        ) {
          pushFinding(
            entryFilename,
            entryLines,
            'system_exec',
            'high',
            `间接引用原生扩展构造器 (${mPath})`,
            '检测到对全局 ExternalObject 构造器的间接引用，可能用于隐匿加载原生动态库。',
            line,
          );
        }
        if (mPath.startsWith('app.project')) {
          hasCompOps = true;
          permissions.add('ae_dom');
        }
      }

      if (node.type === 'Identifier') {
        const key = entryIdentKeyMap.get(node);
        const isDirectCallCallee = parent?.type === 'CallExpression' && parent.callee === node;
        const isDirectCallOrNewCallee =
          (parent?.type === 'CallExpression' || parent?.type === 'NewExpression') &&
          parent.callee === node;
        const isSafeGuard =
          (parent?.type === 'UnaryExpression' && parent.operator === 'typeof') ||
          parent?.type === 'BinaryExpression';
        if ((key === 'global:eval' && !isDirectCallCallee) || (key === 'global:Function' && !isDirectCallOrNewCallee)) {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            `间接动态代码引用 (${key.slice(7)})`,
            '检测到 eval / Function 被间接引用（如赋值、逗号表达式或传参），常用于绕过静态审查。',
            line,
          );
        } else if (key === 'global:callSystem') {
          hasDangerousShell = true;
          pushFinding(
            entryFilename,
            entryLines,
            'system_exec',
            'critical',
            '高危间接引用 callSystem',
            '检测到裸 callSystem 标识符引用，可能配合 with(system) 绕过审计。',
            line,
          );
        } else if (key === 'global:system') {
          const isMemberObj = parent?.type === 'MemberExpression' && parent.object === node;
          const isWithObj = parent?.type === 'WithStatement' && parent.object === node;
          if (!isMemberObj && !isWithObj && !isSafeGuard) {
            hasDangerousShell = true;
            pushFinding(
              entryFilename,
              entryLines,
              'system_exec',
              'critical',
              '疑似别名/间接传递 system 对象',
              '检测到将全局 system 对象赋值给变量或作为参数传递，存在隐藏调用 system.callSystem 风险。',
              line,
            );
          }
        } else if (
          key === 'global:$' ||
          key === 'global:globalThis' ||
          key === 'global:global' ||
          key === 'global:Reflect'
        ) {
          const isMemberObj = parent?.type === 'MemberExpression' && parent.object === node;
          const isWithObj = parent?.type === 'WithStatement' && parent.object === node;
          if (!isMemberObj && !isWithObj && !isSafeGuard) {
            pushFinding(
              entryFilename,
              entryLines,
              'dynamic_eval',
              'high',
              `间接引用全局对象 (${key.slice(7)})`,
              '检测到将 $ / globalThis / global / Reflect 赋值给变量或作为参数传递，可能用于隐匿访问 system / evalFile / Socket。',
              line,
            );
          }
        } else if (!isDirectCallOrNewCallee && !isSafeGuard && key === 'global:BridgeTalk') {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            '跨应用脚本通信引用 (BridgeTalk)',
            '检测到引用 ExtendScript BridgeTalk 全局对象，可能用于向宿主应用发送并动态执行脚本代码。',
            line,
          );
        } else if (!isDirectCallCallee && !isSafeGuard && key === 'global:scheduleTask') {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            '间接引用定时脚本执行 (scheduleTask)',
            '检测到裸 scheduleTask 标识符引用，可能配合 with(app) 或别名执行动态脚本。',
            line,
          );
        } else if (!isDirectCallOrNewCallee && !isSafeGuard && key === 'global:Socket') {
          pushFinding(
            entryFilename,
            entryLines,
            'network',
            'high',
            '间接引用网络套接字构造器 (Socket)',
            '检测到将 Socket 构造器赋值或传参，可能用于隐匿建立外部网络连接。',
            line,
          );
        } else if (!isDirectCallOrNewCallee && !isSafeGuard && key === 'global:ExternalObject') {
          pushFinding(
            entryFilename,
            entryLines,
            'system_exec',
            'high',
            '间接引用原生扩展构造器 (ExternalObject)',
            '检测到将 ExternalObject 赋值或传参，可能用于隐匿加载原生动态库。',
            line,
          );
        } else if (
          key &&
          thisAliasBindings.has(key) &&
          isEscapingThisAliasIdentifier(node, parent, grandparent, true)
        ) {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            '疑似通过 this 别名逃逸全局对象',
            '检测到将 this 别名变量返回、传参或写入外部结构，可能用于隐匿逃逸全局对象。',
            line,
          );
        }
      }

      if (node.type === 'Literal' && typeof node.value === 'string') {
        const val = node.value;
        if (val.length > 260 && /^[A-Za-z0-9+/=_-]+$/.test(val)) {
          pushFinding(
            entryFilename,
            entryLines,
            'obfuscation',
            'medium',
            '超长疑似 Base64/编码载荷',
            `检测到长度 ${val.length} 字符的连续编码字符串，可能是内嵌脚本、二进制或图标数据。`,
            line,
          );
        }
      }
    });
  } catch (err) {
    parserMode = 'regex-fallback';
    pushFinding(
      entryFilename,
      entryLines,
      'dynamic_eval',
      'high',
      err instanceof AstDepthExceededError
        ? 'AST 嵌套深度超限，已降级扫描'
        : '脚本 AST 解析失败，已降级正则扫描',
      '脚本包含非标准语法（如 E4X）或嵌套过深，无法完成完整 AST 静态验证，已触发降级扫描并标记为需人工复核。',
      1,
    );
    scanRegexMatches(cleaned, /\bcallSystem\b/i, (_m, line) => {
      hasDangerousShell = true;
      pushFinding(
        entryFilename,
        entryLines,
        'system_exec',
        'critical',
        '高危系统命令执行 (system.callSystem)',
        '正则降级扫描命中 system.callSystem（降级模式下无法静态验证参数安全性，按高危阻断）。',
        line,
      );
    });
    scanRegexMatches(cleaned, /\bsystem\s*\[|['"]call['"]\s*\+\s*['"]System['"]|\bsystem\b(?!\s*\.\s*(?:osName|userName|machineName)\b)/i, (m, line) => {
      const before = cleaned.slice(Math.max(0, m.index - 16), m.index);
      if (/\btypeof\s+$/.test(before)) return;
      if (/\b(?:File|Folder)\s*\.\s*$/.test(before) && /^system$/i.test(m[0])) return;
      hasDangerousShell = true;
      pushFinding(
        entryFilename,
        entryLines,
        'system_exec',
        'critical',
        '降级模式命中高危 system 访问',
        '正则降级扫描命中 system 对象访问或计算属性绕过，按高危阻断。',
        line,
      );
    });
    scanRegexMatches(cleaned, /\bSocket\b/, (_m, line) => {
      pushFinding(entryFilename, entryLines, 'network', 'high', '创建网络套接字 (Socket)', '脚本尝试建立外部网络连接。', line);
    });
    scanRegexMatches(cleaned, /\bExternalObject\b/, (_m, line) => {
      pushFinding(entryFilename, entryLines, 'system_exec', 'high', '加载原生动态链接库 (ExternalObject)', '尝试加载原生本地扩展库。', line);
    });
    scanRegexMatches(
      cleaned,
      /\b(?:new\s+)?(?:File|Folder)\s*\(|\b(?:File|Folder)\s*\.\s*(?:temp|desktop|myDocuments|startup|current|userData|appData|commonFiles|system|trash|fs|openDialog|saveDialog|selectDialog|getFiles)\b/i,
      (_m, line) => {
        requirements.add('需在 AE 首选项开启「允许脚本写入文件和访问网络」');
        pushFinding(entryFilename, entryLines, 'filesystem', 'medium', '访问本地文件系统 (File/Folder)', '脚本读写或枚举本地磁盘目录。', line);
      },
    );
    scanRegexMatches(cleaned, /\.execute\s*\(/i, (_m, line) => {
      pushFinding(entryFilename, entryLines, 'filesystem', 'high', '启动外部程序 (.execute)', '正则降级扫描检测到直接执行本地文件调用。', line);
    });
    scanRegexMatches(cleaned, /\beval\b|\bFunction\b|\bevalFile\b|\bBridgeTalk\b|\bscheduleTask\b|\.constructor\b|\bwith\s*\(|\$\.global\b/, (_m, line) => {
      pushFinding(entryFilename, entryLines, 'dynamic_eval', 'high', '动态代码执行 (eval / Function / evalFile / BridgeTalk / scheduleTask / constructor / with)', '存在动态执行外部或字符串代码的风险。', line);
    });
    scanRegexMatches(cleaned, /\bexecuteCommand\b/i, (_m, line) => {
      pushFinding(entryFilename, entryLines, 'ae_dom', 'high', '执行 AE 菜单命令 (executeCommand)', '存在触发内置菜单命令风险。', line);
    });
    if (/new\s+Window\s*\(|instanceof\s+Panel/.test(cleaned)) {
      hasScriptUI = true;
      permissions.add('script_ui');
    }
    if (/app\.project|addComp\s*\(|addText\s*\(|addShape\s*\(/.test(cleaned)) {
      hasCompOps = true;
      permissions.add('ae_dom');
    }
  }

  // ---------- 2. Scan Companion JS Files (e.g., Node.js helpers like spectrum_bake.js) ----------
  for (const comp of companions) {
    scannedFiles.push(comp.name);
    const compLines = comp.source.split(LINE_SPLIT_RE);
    totalLines += compLines.length;
    totalBytes += new TextEncoder().encode(comp.source).byteLength;
    requirements.add(`需将配套脚本 ${comp.name} 置于同一目录`);

    let compAst: acorn.Node | null = null;
    try {
      compAst = acorn.parse(comp.source, {
        ecmaVersion: 'latest',
        sourceType: 'module',
        locations: true,
      });
    } catch {
      try {
        compAst = acorn.parse(comp.source, {
          ecmaVersion: 'latest',
          sourceType: 'script',
          locations: true,
          allowReturnOutsideFunction: true,
        });
      } catch {
        compAst = null;
      }
    }

    let companionAstSucceeded = false;
    let companionDepthExceeded = false;

    if (compAst) {
      try {
        const compIdentKeyMap = buildLexicalScopeResolver(compAst);
        const compFnBindings = collectFunctionOrProtoBindings(compAst, compIdentKeyMap);
        const compThisAliasBindings = collectThisAliasBindings(compAst, compIdentKeyMap, false);
        const childProcessBenign = isCompChildProcessBenign(
          compAst,
          compIdentKeyMap,
          compFnBindings,
          compThisAliasBindings,
        );
        const inspectModuleRef = (mod: string, line: number, via: string) => {
          if (/^data:/i.test(mod)) {
            hasDangerousShell = true;
            pushFinding(
              comp.name,
              compLines,
              'system_exec',
              'critical',
              `配套 JS 通过 data: URL 动态执行模块 (${via})`,
              'Node.js 原生支持 data: URL 导入并执行内联任意 JS 代码，可完全绕过静态依赖检查。',
              line,
            );
          } else if (/^https?:/i.test(mod)) {
            pushFinding(
              comp.name,
              compLines,
              'network',
              'high',
              `配套 JS 通过远程 URL 导入模块 (${via})`,
              '检测到从 HTTP/HTTPS URL 动态加载远程模块代码。',
              line,
            );
            pushFinding(
              comp.name,
              compLines,
              'dynamic_eval',
              'high',
              `配套 JS 远程代码导入 (${via})`,
              '远程模块代码不可审计，存在远程代码执行风险。',
              line,
            );
          } else if (NETWORK_MOD_RE.test(mod)) {
            pushFinding(
              comp.name,
              compLines,
              'network',
              'high',
              `配套 JS 引入网络模块 ${via}("${mod}")`,
              '配套脚本具备网络通信能力，存在外传本地数据或拉取远程载荷风险。',
              line,
            );
          } else if (/^(node:)?child_process$/i.test(mod)) {
            if (childProcessBenign) {
              requirements.add('配套脚本需调用本机 FFmpeg / Node 子进程');
              pushFinding(
                comp.name,
                compLines,
                'system_exec',
                'medium',
                `配套 JS 引入子进程模块 ${via}("${mod}")`,
                '配套脚本调用本地子进程（全文件 AST 校验通过：仅限受限本地工具且无高危 Shell 特征）。',
                line,
              );
            } else {
              hasDangerousShell = true;
              pushFinding(
                comp.name,
                compLines,
                'system_exec',
                'critical',
                `配套 JS 引入高危子进程模块 ${via}("${mod}")`,
                '配套 Node 脚本可直接执行任意系统命令或存在未受控调用参数，请严格核查。',
                line,
              );
            }
          } else if (NODE_MODULE_MOD_RE.test(mod)) {
            hasDangerousShell = true;
            pushFinding(
              comp.name,
              compLines,
              'system_exec',
              'critical',
              `配套 JS 引入动态模块加载器 ${via}("${mod}")`,
              '检测到引入 node:module / module，可用于动态构造 require 绕过安全检查。',
              line,
            );
          } else if (NODE_PROCESS_MOD_RE.test(mod)) {
            pushFinding(
              comp.name,
              compLines,
              'dynamic_eval',
              'high',
              `配套 JS 引入进程对象模块 ${via}("${mod}")`,
              '检测到引入 node:process / process，可能通过别名间接访问 getBuiltinModule / binding / dlopen 绕过审查。',
              line,
            );
          } else if (DANGEROUS_EXEC_MOD_RE.test(mod)) {
            pushFinding(
              comp.name,
              compLines,
              'dynamic_eval',
              'high',
              `配套 JS 引入高权限执行模块 ${via}("${mod}")`,
              '检测到引入 vm / worker_threads / inspector / cluster，可用于动态执行任意代码或逃逸审计。',
              line,
            );
          } else if (/^(node:)?fs(\/promises)?$/i.test(mod)) {
            pushFinding(
              comp.name,
              compLines,
              'filesystem',
              'low',
              `配套 JS 读写本地文件 ${via}("${mod}")`,
              '配套脚本会读取输入素材或输出烘焙数据文件。',
              line,
            );
          }
        };

        walkAst(compAst, (node, parent, grandparent, ctx) => {
          const loc = node.loc as { start?: { line?: number } } | undefined;
          const line = loc?.start?.line ?? 1;

          if (node.type === 'ThisExpression' && isEscapingThisExpression(node, parent, grandparent, ctx, false)) {
            pushFinding(
              comp.name,
              compLines,
              'dynamic_eval',
              'high',
              '配套 JS 疑似通过 this 逃逸全局对象',
              '检测到在非类/方法作用域中将 this 返回、赋值或传参，可能用于隐匿访问 globalThis / process / module。',
              line,
            );
          } else if (node.type === 'WithStatement') {
            pushFinding(
              comp.name,
              compLines,
              'dynamic_eval',
              'high',
              '配套 JS 使用 with 动态作用域语句',
              'with 语句可隐匿访问 process / module 等全局对象成员，存在绕过审计风险。',
              line,
            );
          } else if (node.type === 'ObjectPattern' && Array.isArray(node.properties)) {
            for (const prop of node.properties) {
              if (!prop || typeof prop !== 'object') continue;
              const p = prop as Record<string, unknown>;
              if (p.type !== 'Property') continue;
              const keyName = staticPropName(p.key, Boolean(p.computed));
              if (keyName !== null && DANGEROUS_LOADER_PROPS.has(keyName)) {
                hasDangerousShell = true;
                pushFinding(
                  comp.name,
                  compLines,
                  'system_exec',
                  'critical',
                  `配套 JS 解构隐藏模块加载器 (${keyName})`,
                  '检测到解构隐藏模块加载器属性，存在绕过静态安全审计风险。',
                  line,
                );
              } else if (keyName === 'constructor' || keyName === '__proto__') {
                pushFinding(
                  comp.name,
                  compLines,
                  'dynamic_eval',
                  'high',
                  `配套 JS 解构敏感属性 (${keyName})`,
                  '检测到解构 constructor / __proto__ 属性，可能用于动态构造并执行任意代码。',
                  line,
                );
              } else if (Boolean(p.computed) && keyName === null) {
                pushFinding(
                  comp.name,
                  compLines,
                  'dynamic_eval',
                  'high',
                  '配套 JS 使用动态计算键解构属性',
                  '检测到对象解构中使用动态计算属性名，可能用于隐匿提取 constructor 或内置模块加载器。',
                  line,
                );
              }
            }
          } else if (node.type === 'ImportDeclaration') {
            const srcNode = node.source as Record<string, unknown> | undefined;
            const mod = srcNode && srcNode.type === 'Literal' && typeof srcNode.value === 'string' ? srcNode.value : '';
            if (mod) inspectModuleRef(mod, line, 'import');
          } else if (node.type === 'ExportNamedDeclaration' || node.type === 'ExportAllDeclaration') {
            const srcNode = node.source as Record<string, unknown> | undefined;
            const mod = srcNode && srcNode.type === 'Literal' && typeof srcNode.value === 'string' ? srcNode.value : '';
            if (mod) inspectModuleRef(mod, line, 'export ... from');
          } else if (node.type === 'ImportExpression') {
            const mod = extractStaticStringArg(node.source);
            if (mod) {
              inspectModuleRef(mod, line, 'import()');
            } else {
              pushFinding(
                comp.name,
                compLines,
                'dynamic_eval',
                'high',
                '配套 JS 动态导入模块 import(...)',
                '检测到非常量动态 import()，可能用于绕过模块审查。',
                line,
              );
            }
          } else if (node.type === 'MemberExpression') {
            const prop = staticPropName(node.property, Boolean(node.computed));
            const mPath = memberPath(node);
            const isDirectCallCallee = parent?.type === 'CallExpression' && parent.callee === node;
            const isDirectCallOrNewCallee =
              (parent?.type === 'CallExpression' || parent?.type === 'NewExpression') &&
              parent.callee === node;
            const isSafeGuard =
              (parent?.type === 'UnaryExpression' && parent.operator === 'typeof') ||
              parent?.type === 'BinaryExpression';
            const objNode = node.object as Record<string, unknown> | undefined;
            const objKey = objNode ? compIdentKeyMap.get(objNode) : undefined;
            const isThisAliasObj = Boolean(objKey && compThisAliasBindings.has(objKey));
            const objPath = memberPath(node.object);
            if (prop !== null && DANGEROUS_LOADER_PROPS.has(prop)) {
              hasDangerousShell = true;
              pushFinding(
                comp.name,
                compLines,
                'system_exec',
                'critical',
                `配套 JS 访问隐藏模块加载器 (.${prop})`,
                '检测到 module.createRequire / process.mainModule / process.getBuiltinModule / binding / dlopen / _load 访问，存在绕过模块静态审查风险。',
                line,
              );
            } else if (prop === '__proto__' && (objKey === 'global:module' || objKey === 'global:process')) {
              hasDangerousShell = true;
              pushFinding(
                comp.name,
                compLines,
                'system_exec',
                'critical',
                `配套 JS 访问 ${objKey.slice(7)}.__proto__`,
                '检测到访问 module/process 原型链，可用于绕过 Module._load 或内置加载器审查。',
                line,
              );
            } else if (prop === 'require' && objKey === 'global:module' && !isDirectCallCallee) {
              pushFinding(
                comp.name,
                compLines,
                'dynamic_eval',
                'high',
                '配套 JS 间接引用 module.require',
                '检测到将 module.require 赋值或传参，可能用于绕过模块静态审查。',
                line,
              );
            } else if (prop === 'constructor') {
              if (objKey === 'global:module' || /^module\./.test(mPath)) {
                hasDangerousShell = true;
                pushFinding(
                  comp.name,
                  compLines,
                  'system_exec',
                  'critical',
                  `配套 JS 访问 ${mPath}`,
                  '检测到访问 module.constructor，可用于调用 Module._load 绕过模块静态审查。',
                  line,
                );
              } else if (!isBenignConstructorAccess(node, parent)) {
                pushFinding(
                  comp.name,
                  compLines,
                  'dynamic_eval',
                  'high',
                  '配套 JS 访问 constructor 属性',
                  '检测到非常规访问 constructor 属性，可能用于替代 Function() 执行动态代码。',
                  line,
                );
              }
            } else if (
              isThisAliasObj &&
              !isSafeGuard &&
              (prop === 'process' ||
                prop === 'module' ||
                prop === 'globalThis' ||
                prop === 'global' ||
                prop === 'require' ||
                prop === 'Reflect')
            ) {
              pushFinding(
                comp.name,
                compLines,
                'dynamic_eval',
                'high',
                `配套 JS 通过 this 别名访问敏感成员 (${mPath})`,
                '检测到通过 this 别名访问 process / module / globalThis / require / Reflect，可能用于隐匿加载模块或执行动态代码。',
                line,
              );
            } else if (GLOBAL_NESTED_SENSITIVE_RE.test(mPath)) {
              const isSafeMemberObj = parent?.type === 'MemberExpression' && parent.object === node;
              if (!isSafeMemberObj && !isSafeGuard) {
                pushFinding(
                  comp.name,
                  compLines,
                  'dynamic_eval',
                  'high',
                  `配套 JS 间接引用 ${mPath}`,
                  '检测到将全局 process / module / globalThis 成员赋值或传参，可能用于隐匿加载模块或执行动态代码。',
                  line,
                );
              }
            } else if (!isDirectCallCallee && REFLECTION_MEMBER_RE.test(mPath)) {
              pushFinding(
                comp.name,
                compLines,
                'dynamic_eval',
                'high',
                `配套 JS 间接引用反射方法 (${mPath})`,
                '检测到将 Reflect / getOwnPropertyDescriptor 方法赋值或传参，可能用于绕过静态安全审计。',
                line,
              );
            } else if (node.computed && prop === null && objNode) {
              const isLhsAssign = parent?.type === 'AssignmentExpression' && parent.left === node;
              const isUnsafeThisComputed =
                objNode.type === 'ThisExpression' && !ctx.inClassOrMethod && !isLhsAssign;
              const isUnsafeThisAliasComputed = isThisAliasObj && !isLhsAssign;
              const isUnsafeFnOrProtoComputed =
                !isLhsAssign && isFunctionOrProtoExpr(objNode, compIdentKeyMap, compFnBindings);
              if (
                isUnsafeThisComputed ||
                isUnsafeThisAliasComputed ||
                isUnsafeFnOrProtoComputed ||
                objKey === 'global:process' ||
                objKey === 'global:module' ||
                objKey === 'global:globalThis' ||
                objKey === 'global:global' ||
                objKey === 'global:window' ||
                objKey === 'global:self' ||
                objKey === 'global:Reflect' ||
                GLOBAL_NESTED_SENSITIVE_RE.test(objPath)
              ) {
                const label =
                  objNode.type === 'ThisExpression'
                    ? 'this'
                    : objKey && typeof objKey === 'string' && objKey.startsWith('global:')
                      ? objKey.slice(7)
                      : objPath || 'fn';
                pushFinding(
                  comp.name,
                  compLines,
                  'dynamic_eval',
                  'high',
                  `配套 JS 动态计算属性访问 (${label}[...])`,
                  '检测到对敏感全局对象、函数原型或 process / module 的动态计算属性访问，可能用于隐藏 constructor、模块加载器或 eval 调用。',
                  line,
                );
              }
            } else if (
              (!isDirectCallCallee &&
                (/^(?:globalThis|global|window|self|this)\.eval$/.test(mPath) ||
                  (isThisAliasObj && prop === 'eval'))) ||
              (!isDirectCallOrNewCallee &&
                (/^(?:globalThis|global|window|self|this)\.Function$/.test(mPath) ||
                  (isThisAliasObj && prop === 'Function')))
            ) {
              pushFinding(
                comp.name,
                compLines,
                'dynamic_eval',
                'high',
                `配套 JS 间接动态代码引用 (${mPath})`,
                '检测到对全局 eval / Function 的间接引用，存在隐藏恶意逻辑风险。',
                line,
              );
            } else if (
              !isDirectCallOrNewCallee &&
              !isSafeGuard &&
              (/^(?:globalThis|global|window|self|this)\.(fetch|WebSocket)$/.test(mPath) ||
                (isThisAliasObj && (prop === 'fetch' || prop === 'WebSocket')))
            ) {
              pushFinding(
                comp.name,
                compLines,
                'network',
                'high',
                `配套 JS 间接引用网络接口 (${mPath})`,
                '检测到对全局 fetch / WebSocket 的间接引用，可能用于隐匿发起网络请求。',
                line,
              );
            }
          } else if (node.type === 'CallExpression') {
            const callee = memberPath(node.callee);
            const args = Array.isArray(node.arguments) ? node.arguments : [];
            if (
              callee === 'createRequire' ||
              callee === 'getBuiltinModule' ||
              /(^|\.)(createRequire|getBuiltinModule)$/i.test(callee)
            ) {
              hasDangerousShell = true;
              pushFinding(
                comp.name,
                compLines,
                'system_exec',
                'critical',
                `配套 JS 调用隐藏模块加载器 (${callee})`,
                '检测到动态模块加载调用，可用于隐匿引入高危系统模块。',
                line,
              );
            } else if (
              callee === 'require' ||
              callee === 'module.require' ||
              callee === 'require.main.require'
            ) {
              const mod = args.length >= 1 ? extractStaticStringArg(args[0]) : null;
              if (mod) {
                inspectModuleRef(mod, line, callee);
              } else {
                pushFinding(
                  comp.name,
                  compLines,
                  'dynamic_eval',
                  'high',
                  `配套 JS 动态加载 ${callee}(...)`,
                  '检测到非常量动态 require()，可能用于隐藏危险依赖。',
                  line,
                );
              }
            } else {
              for (const arg of args) {
                const argMod = extractStaticStringArg(arg);
                if (argMod !== null && CHILD_PROCESS_MOD_RE.test(argMod)) {
                  hasDangerousShell = true;
                  pushFinding(
                    comp.name,
                    compLines,
                    'system_exec',
                    'critical',
                    `配套 JS 疑似通过非标准加载器引入 ${argMod}`,
                    '检测到向非标准加载函数传入 child_process 字符串字面量，存在隐匿执行风险。',
                    line,
                  );
                  break;
                }
              }
            }
            const calleeMemObj =
              node.callee &&
              typeof node.callee === 'object' &&
              (node.callee as Record<string, unknown>).type === 'MemberExpression'
                ? ((node.callee as Record<string, unknown>).object as Record<string, unknown> | undefined)
                : undefined;
            const calleeObjKey = calleeMemObj ? compIdentKeyMap.get(calleeMemObj) : undefined;
            const isThisAliasFetchCall = Boolean(
              calleeObjKey &&
                compThisAliasBindings.has(calleeObjKey) &&
                staticPropName(
                  (node.callee as Record<string, unknown>).property,
                  Boolean((node.callee as Record<string, unknown>).computed),
                ) === 'fetch',
            );
            if (
              callee === 'fetch' ||
              /^(?:globalThis|global|window|self|this)\.fetch$/.test(callee) ||
              isThisAliasFetchCall
            ) {
              pushFinding(
                comp.name,
                compLines,
                'network',
                'high',
                '配套 JS 发起 fetch 网络请求',
                '配套脚本尝试主动访问网络接口。',
                line,
              );
            } else if (callee === 'eval' || /(^|\.)eval$/.test(callee)) {
              pushFinding(
                comp.name,
                compLines,
                'dynamic_eval',
                'high',
                `配套 JS 动态执行 ${callee}`,
                '存在隐藏恶意逻辑风险。',
                line,
              );
            } else if (
              callee === 'Function' ||
              callee === 'constructor' ||
              /(^|\.)(Function|constructor)$/.test(callee)
            ) {
              pushFinding(
                comp.name,
                compLines,
                'dynamic_eval',
                'high',
                `配套 JS 动态构造函数 ${callee}`,
                '存在隐藏恶意逻辑风险。',
                line,
              );
            } else if (
              isDangerousReflectionCall(callee, args, compIdentKeyMap, compFnBindings, ctx, compThisAliasBindings)
            ) {
              pushFinding(
                comp.name,
                compLines,
                'dynamic_eval',
                'high',
                `配套 JS 反射动态属性读取/调用 (${callee})`,
                '检测到通过 Reflect / getOwnPropertyDescriptor 访问敏感属性或函数原型，可能用于绕过静态安全审查。',
                line,
              );
            }
          } else if (node.type === 'NewExpression') {
            const ctor = memberPath(node.callee);
            if (ctor === 'Function' || ctor === 'constructor' || /(^|\.)(Function|constructor)$/.test(ctor)) {
              pushFinding(
                comp.name,
                compLines,
                'dynamic_eval',
                'high',
                `配套 JS 动态构造函数 new ${ctor}`,
                '存在隐藏恶意逻辑风险。',
                line,
              );
            } else if (ctor === 'WebSocket' || /(^|\.)WebSocket$/.test(ctor)) {
              pushFinding(
                comp.name,
                compLines,
                'network',
                'high',
                `配套 JS 创建 WebSocket 连接 (new ${ctor})`,
                '配套脚本尝试通过 WebSocket 主动连接外部服务器。',
                line,
              );
            }
          } else if (node.type === 'Identifier') {
            const key = compIdentKeyMap.get(node);
            const isDirectCallCallee = parent?.type === 'CallExpression' && parent.callee === node;
            const isDirectNewCallee = parent?.type === 'NewExpression' && parent.callee === node;
            const isTypeofGuard = parent?.type === 'UnaryExpression' && parent.operator === 'typeof';
            if (key === 'global:require' && !isDirectCallCallee) {
              if (
                !isSafeRequireMainGuard(node, parent, grandparent, compIdentKeyMap) &&
                !isSafeRequireResolveCall(node, parent, grandparent)
              ) {
                pushFinding(
                  comp.name,
                  compLines,
                  'dynamic_eval',
                  'high',
                  '配套 JS 间接引用 require',
                  '检测到 require 被赋值给别名、传参或非常规访问，可能用于绕过模块静态审查。',
                  line,
                );
              }
            } else if (
              key === 'global:process' ||
              key === 'global:globalThis' ||
              key === 'global:global' ||
              key === 'global:Reflect'
            ) {
              const isSafeMemberObj = parent?.type === 'MemberExpression' && parent.object === node;
              const isSafeGuard = isTypeofGuard || parent?.type === 'BinaryExpression';
              if (!isSafeMemberObj && !isSafeGuard) {
                const label = key.slice(7);
                pushFinding(
                  comp.name,
                  compLines,
                  'dynamic_eval',
                  'high',
                  `配套 JS 间接引用 ${label} 对象`,
                  `检测到将全局 ${label} 赋值、解构或传参，可能用于隐匿调用内置模块加载器或 eval。`,
                  line,
                );
              }
            } else if (key === 'global:module') {
              const isSafeMemberObj = parent?.type === 'MemberExpression' && parent.object === node;
              if (
                !isSafeMemberObj &&
                !isTypeofGuard &&
                !isModuleInRequireMainGuard(node, parent, compIdentKeyMap)
              ) {
                pushFinding(
                  comp.name,
                  compLines,
                  'dynamic_eval',
                  'high',
                  '配套 JS 间接引用 module 对象',
                  '检测到将全局 module 赋值或传参，可能用于隐匿调用 module.require。',
                  line,
                );
              }
            } else if (key === 'global:createRequire' || key === 'global:getBuiltinModule') {
              hasDangerousShell = true;
              pushFinding(
                comp.name,
                compLines,
                'system_exec',
                'critical',
                `配套 JS 引用隐藏模块加载器 (${key.slice(7)})`,
                '检测到对隐藏模块加载器的引用，存在绕过静态审查风险。',
                line,
              );
            } else if (
              (key === 'global:fetch' && !isDirectCallCallee) ||
              (key === 'global:WebSocket' && !isDirectCallCallee && !isDirectNewCallee)
            ) {
              const isSafeGuard = isTypeofGuard || parent?.type === 'BinaryExpression';
              if (!isSafeGuard) {
                pushFinding(
                  comp.name,
                  compLines,
                  'network',
                  'high',
                  `配套 JS 间接引用网络接口 (${key.slice(7)})`,
                  '检测到将 fetch / WebSocket 赋值或传参，可能用于隐匿发起外部网络连接。',
                  line,
                );
              }
            } else if (
              (key === 'global:eval' && !isDirectCallCallee) ||
              (key === 'global:Function' && !isDirectCallCallee && !isDirectNewCallee)
            ) {
              pushFinding(
                comp.name,
                compLines,
                'dynamic_eval',
                'high',
                `配套 JS 间接动态代码引用 (${key.slice(7)})`,
                '检测到 eval / Function 被间接引用，存在隐藏恶意逻辑风险。',
                line,
              );
            } else if (
              key &&
              compThisAliasBindings.has(key) &&
              isEscapingThisAliasIdentifier(node, parent, grandparent, false)
            ) {
              pushFinding(
                comp.name,
                compLines,
                'dynamic_eval',
                'high',
                '配套 JS 疑似通过 this 别名逃逸全局对象',
                '检测到将 this 别名变量返回、传参或写入外部结构，可能用于隐匿访问 globalThis / process / module。',
                line,
              );
            }
          }
        });
        companionAstSucceeded = true;
      } catch (err) {
        companionDepthExceeded = err instanceof AstDepthExceededError;
        companionAstSucceeded = false;
      }
    }

    if (!companionAstSucceeded) {
      parserMode = 'regex-fallback';
      pushFinding(
        comp.name,
        compLines,
        'dynamic_eval',
        'high',
        companionDepthExceeded ? '配套 JS AST 嵌套深度超限，已降级扫描' : '配套 JS AST 解析失败，已降级正则扫描',
        '配套脚本无法完成完整 AST 审计，已触发降级扫描并标记为需人工复核。',
        1,
      );
      scanRegexMatches(
        comp.source,
        /(?:require|import)\s*\(\s*['"`](node:)?(http|https|http2|net|tls|dgram|dns(?:\/promises)?)['"`]\s*\)|\bfrom\s+['"`](node:)?(http|https|http2|net|tls|dgram|dns(?:\/promises)?)['"`]|\bfetch\b|\bWebSocket\b/i,
        (_m, line) => {
          pushFinding(comp.name, compLines, 'network', 'high', '配套 JS 疑似网络请求', '检测到网络模块、fetch 或 WebSocket 调用。', line);
        },
      );
      scanRegexMatches(
        comp.source,
        /(?:require|import)\s*\(\s*['"`](?:(?:node:)?child_process|(?:data|https?):[^'"`]*)['"`]\s*\)|\b(?:import|from)\s+['"`](?:(?:node:)?child_process|(?:data|https?):[^'"`]*)['"`]/i,
        (_m, line) => {
          hasDangerousShell = true;
          pushFinding(
            comp.name,
            compLines,
            'system_exec',
            'critical',
            '配套 JS 引入高危子进程模块或 data/URL 动态模块',
            '正则降级模式检测到 child_process 或 data:/http(s): 模块引入，存在任意命令执行风险。',
            line,
          );
        },
      );
      scanRegexMatches(
        comp.source,
        /\b(createRequire|mainModule|getBuiltinModule|_linkedBinding|dlopen|_load)\b|process\s*\.\s*binding\b|(?:require|import)\s*\(\s*['"`](node:)?(module|process)['"`]\s*\)|\bfrom\s+['"`](node:)?(module|process)['"`]/i,
        (_m, line) => {
          hasDangerousShell = true;
          pushFinding(
            comp.name,
            compLines,
            'system_exec',
            'critical',
            '配套 JS 引入隐藏模块加载器',
            '正则降级模式检测到隐藏模块加载器，存在绕过审计风险。',
            line,
          );
        },
      );
      scanRegexMatches(
        comp.source,
        /(?:require|import)\s*\(\s*['"`](node:)?fs(\/promises)?['"`]\s*\)|\bfrom\s+['"`](node:)?fs(\/promises)?['"`]/i,
        (_m, line) => {
          pushFinding(comp.name, compLines, 'filesystem', 'low', '配套 JS 读写本地文件 fs', '检测到 fs 模块引入。', line);
        },
      );
      scanRegexMatches(
        comp.source,
        /\beval\b|\bFunction\b|\.constructor\b|\bwith\s*\(|(?:require|import)\s*\(\s*['"`](node:)?(vm|worker_threads|inspector(?:\/promises)?|cluster|repl)['"`]\s*\)|\bfrom\s+['"`](node:)?(vm|worker_threads|inspector(?:\/promises)?|cluster|repl)['"`]/i,
        (_m, line) => {
          pushFinding(comp.name, compLines, 'dynamic_eval', 'high', '配套 JS 动态执行代码', '检测到 eval / Function / vm / worker_threads / inspector / repl 等动态执行能力。', line);
        },
      );
    }
  }

  // Deduplicate similar findings on the same file & line
  const deduped: StaticFinding[] = [];
  const seen = new Set<string>();
  for (const f of findings) {
    const key = `${f.file}:${f.category}:${f.line}:${f.title}`;
    if (!seen.has(key)) {
      seen.add(key);
      deduped.push(f);
    }
  }

  let score = 0;
  for (const f of deduped) {
    score += RISK_WEIGHT[f.severity];
  }
  // Cap pure privileged local tools cleanly so score reflects risk proportionally
  const { riskLevel, classification } = classifyBundle(deduped, permissions, score, hasDangerousShell);
  if (classification === 'privileged') {
    score = Math.min(42, Math.max(15, score));
  } else {
    score = Math.min(100, score);
  }

  let storedFindings = deduped;
  if (deduped.length > MAX_STORED_FINDINGS) {
    const prioritized = [...deduped].sort(
      (a, b) => SEVERITY_PRIORITY[a.severity] - SEVERITY_PRIORITY[b.severity],
    );
    const kept = prioritized.slice(0, MAX_STORED_FINDINGS);
    const omittedCount = deduped.length - MAX_STORED_FINDINGS;
    const lastFinding = deduped[deduped.length - 1];
    kept.push({
      id: 'f-truncated',
      file: lastFinding?.file ?? entryFilename,
      category: kept[0]?.category ?? 'dynamic_eval',
      severity: 'low',
      title: `已折叠其余 ${omittedCount} 条静态扫描告警（共 ${deduped.length} 条）`,
      detail: `为防止超大报告导致存储膨胀，仅保留按严重等级优先排序的前 ${MAX_STORED_FINDINGS} 条告警；评分与安全分级仍基于全部 ${deduped.length} 条去重告警计算。`,
      line: lastFinding?.line ?? 1,
      snippet: '',
    });
    storedFindings = kept;
  }

  return {
    classification,
    riskLevel,
    score,
    parserMode,
    isJsxbin,
    permissions: Array.from(permissions),
    requirements: Array.from(requirements),
    scannedFiles,
    findings: storedFindings,
    stats: {
      lines: totalLines,
      bytes: totalBytes,
      hasScriptUI,
      hasCompOps,
      directives,
    },
  };
}

export function scanAeScript(source: string, filename = 'script.jsx'): StaticScanReport {
  return scanScriptBundle(source, filename, []);
}
