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

const BENIGN_TOOL_START =
  /^\s*["']?(node(?:\.exe)?|ffmpeg(?:\.exe)?|ffprobe(?:\.exe)?|python3?(?:\.exe)?)(?:["']?(?:\s|$))/i;
const NODE_INLINE_EXEC_FLAGS =
  /(?:^|\s)(?:-[epr]|--(?:eval|print|require|import|input-type|loader|experimental-loader)(?=["'\s=]|$))/i;
const PYTHON_INLINE_EXEC_FLAGS = /(?:^|\s)-[bBdEiIOqPsSuv]*[cm]/;
const SHELL_CHAINING_OR_NL = /[;&|`<>]|\$\(|\r|\n/;
const DANGEROUS_SHELL_INDICATORS =
  /\b(powershell|pwsh|encodedcommand|cmd\.exe|certutil|bitsadmin|curl\s+|wget\s+|invoke-webrequest|iwr\s+|bash\s+-c|sh\s+-c|rm\s+-rf|reg\s+add|schtasks|mshta|wscript|cscript)\b|https?:\/\//i;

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

function hasDisallowedInlineExecFlag(argOrCmd: string, binLower: string): boolean {
  if (binLower === 'node') {
    return NODE_INLINE_EXEC_FLAGS.test(argOrCmd);
  }
  if (binLower === 'python' || binLower === 'python3') {
    return PYTHON_INLINE_EXEC_FLAGS.test(argOrCmd);
  }
  return false;
}

function stripDirectivesForAst(source: string): { cleaned: string; directives: string[] } {
  const directives: string[] = [];
  const cleaned = source
    .split(/\r?\n/)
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

function extractStaticStringArg(node: unknown): string | null {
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
    const left = extractStaticStringArg(n.left);
    const right = extractStaticStringArg(n.right);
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
  const binLower = normalizeBinName(match[1]);
  return (
    !DANGEROUS_SHELL_INDICATORS.test(cmd) &&
    !hasDisallowedInlineExecFlag(cmd, binLower) &&
    !SHELL_CHAINING_OR_NL.test(cmd)
  );
}

function isBenignCallSystemArgs(args: unknown): boolean {
  if (!Array.isArray(args) || args.length !== 1) return false;
  const cmd = extractStaticStringArg(args[0]);
  if (cmd === null) return false;
  return isBenignCommandString(cmd);
}

function memberPath(node: unknown): string {
  if (!node || typeof node !== 'object') return '';
  const n = node as Record<string, unknown>;
  if (n.type === 'Identifier') return String(n.name ?? '');
  if (n.type === 'ThisExpression') return 'this';
  if (n.type === 'MemberExpression') {
    const obj = memberPath(n.object);
    let prop = '';
    if (n.computed) {
      const staticProp = extractStaticStringArg(n.property);
      prop = staticProp !== null ? staticProp : '[expr]';
    } else {
      prop = memberPath(n.property);
    }
    return obj ? `${obj}.${prop}` : prop;
  }
  return '';
}

function walkAst(
  node: unknown,
  visitor: (n: Record<string, unknown>, parent: Record<string, unknown> | null) => void,
  parent: Record<string, unknown> | null = null,
): void {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (const item of node) walkAst(item, visitor, parent);
    return;
  }
  const obj = node as Record<string, unknown>;
  if (typeof obj.type === 'string') {
    visitor(obj, parent);
  }
  for (const key of Object.keys(obj)) {
    if (key === 'loc' || key === 'start' || key === 'end') continue;
    const val = obj[key];
    if (val && typeof val === 'object') {
      walkAst(val, visitor, obj);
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
const DANGEROUS_LOADER_PROPS = new Set(['createRequire', 'mainModule', 'getBuiltinModule']);
const CP_SAFE_SPAWN_BINS = /^(node(\.exe)?|ffmpeg(\.exe)?|ffprobe(\.exe)?|python3?(\.exe)?)$/i;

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
    if (keyName === null) return true;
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
      hasDisallowedInlineExecFlag(val, binLower) ||
      SHELL_CHAINING_OR_NL.test(val)
    ) {
      return false;
    }
    parts.push(val);
  }
  const joined = parts.join(' ');
  return (
    !DANGEROUS_SHELL_INDICATORS.test(joined) &&
    !hasDisallowedInlineExecFlag(joined, binLower) &&
    !SHELL_CHAINING_OR_NL.test(joined)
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

function collectPatternIdentifiers(pat: unknown, out: Array<Record<string, unknown>>): void {
  if (!pat || typeof pat !== 'object') return;
  const p = pat as Record<string, unknown>;
  switch (p.type) {
    case 'Identifier':
      out.push(p);
      return;
    case 'RestElement':
      collectPatternIdentifiers(p.argument, out);
      return;
    case 'AssignmentPattern':
      collectPatternIdentifiers(p.left, out);
      return;
    case 'ArrayPattern':
      if (Array.isArray(p.elements)) {
        for (const el of p.elements) collectPatternIdentifiers(el, out);
      }
      return;
    case 'ObjectPattern':
      if (Array.isArray(p.properties)) {
        for (const prop of p.properties) {
          if (!prop || typeof prop !== 'object') continue;
          const pr = prop as Record<string, unknown>;
          if (pr.type === 'RestElement') {
            collectPatternIdentifiers(pr.argument, out);
          } else if (pr.type === 'Property') {
            collectPatternIdentifiers(pr.value, out);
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

  const hoistVarsAndBlockFns = (node: unknown, varScope: LexicalScope, lexScope: LexicalScope) => {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node) hoistVarsAndBlockFns(item, varScope, lexScope);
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
    if (obj.type === 'BlockStatement' || obj.type === 'SwitchStatement') {
      // Only descend into nested blocks for hoisted `var` (not lexical bindings of inner blocks)
      for (const key of Object.keys(obj)) {
        if (key === 'loc' || key === 'start' || key === 'end') continue;
        hoistVarsInSubtree(obj[key], varScope);
      }
      return;
    }
    for (const key of Object.keys(obj)) {
      if (key === 'loc' || key === 'start' || key === 'end') continue;
      hoistVarsAndBlockFns(obj[key], varScope, lexScope);
    }
  };

  const hoistVarsInSubtree = (node: unknown, varScope: LexicalScope) => {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node) hoistVarsInSubtree(item, varScope);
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
      hoistVarsInSubtree(obj[key], varScope);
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
    skipKeys?: ReadonlySet<string>,
  ) => {
    for (const key of Object.keys(obj)) {
      if (key === 'loc' || key === 'start' || key === 'end' || skipKeys?.has(key)) continue;
      const val = obj[key];
      if (val && typeof val === 'object') {
        visit(val, obj, scope);
      }
    }
  };

  const visit = (node: unknown, parent: Record<string, unknown> | null, scope: LexicalScope): void => {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node) visit(item, parent, scope);
      return;
    }
    const obj = node as Record<string, unknown>;
    const type = obj.type as string | undefined;

    if (type === 'Program') {
      const progScope: LexicalScope = { kind: 'program', parent: null, bindings: new Map() };
      hoistVarsAndBlockFns(obj.body, progScope, progScope);
      visitChildren(obj, progScope);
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
        for (const p of obj.params) visit(p, obj, paramScope);
      }
      const bodyScope: LexicalScope = { kind: 'function', parent: paramScope, bindings: new Map() };
      if (obj.body && typeof obj.body === 'object') {
        const bodyObj = obj.body as Record<string, unknown>;
        if (bodyObj.type === 'BlockStatement') {
          prebindDirectLexicals(bodyObj.body, bodyScope);
          hoistVarsAndBlockFns(bodyObj.body, bodyScope, bodyScope);
          visitChildren(bodyObj, bodyScope);
        } else {
          visit(obj.body, obj, bodyScope);
        }
      }
      return;
    }

    if (type === 'StaticBlock') {
      const sbScope: LexicalScope = { kind: 'function', parent: scope, bindings: new Map() };
      prebindDirectLexicals(obj.body, sbScope);
      hoistVarsAndBlockFns(obj.body, sbScope, sbScope);
      visitChildren(obj, sbScope);
      return;
    }

    if (type === 'BlockStatement') {
      const blockScope: LexicalScope = { kind: 'block', parent: scope, bindings: new Map() };
      prebindDirectLexicals(obj.body, blockScope);
      visitChildren(obj, blockScope);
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
      visitChildren(obj, forScope);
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
        visit(obj.param, obj, catchScope);
      }
      if (obj.body) {
        const b = obj.body as Record<string, unknown>;
        if (b.type === 'BlockStatement') {
          prebindDirectLexicals(b.body, catchScope);
          visitChildren(b, catchScope);
        } else {
          visit(b, obj, catchScope);
        }
      }
      return;
    }

    if (type === 'SwitchStatement') {
      const switchScope: LexicalScope = { kind: 'block', parent: scope, bindings: new Map() };
      if (Array.isArray(obj.cases)) {
        for (const sc of obj.cases) {
          if (sc && typeof sc === 'object') {
            prebindDirectLexicals((sc as Record<string, unknown>).consequent, switchScope);
          }
        }
      }
      visitChildren(obj, switchScope);
      return;
    }

    if (type === 'ClassExpression' && obj.id && typeof obj.id === 'object') {
      const clsScope: LexicalScope = { kind: 'block', parent: scope, bindings: new Map() };
      const name = String((obj.id as Record<string, unknown>).name ?? '');
      if (name) ensureBinding(clsScope, name);
      visitChildren(obj, clsScope);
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
      visitChildren(obj, scope);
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

    visitChildren(obj, scope, skipKeys);
  };

  visit(ast, null, { kind: 'program', parent: null, bindings: new Map() });
  return identKeyMap;
}

function isCompChildProcessBenign(
  compAst: unknown,
  identKeyMap: WeakMap<object, BindingKey> = buildLexicalScopeResolver(compAst),
): boolean {

  let hasVerifiedBenignCall = false;
  let hasUnsafeConstruct = false;

  const cpModuleAliases = new Set<BindingKey>();
  const cpFnAliases = new Map<BindingKey, string>();
  const allowedAliasNodes = new Set<unknown>();
  const objectPatternProps = new Set<unknown>();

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
        if (key) cpModuleAliases.add(key);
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
            if (valKey) cpFnAliases.set(valKey, keyName);
            else hasUnsafeConstruct = true;
          } else if (
            val?.type === 'AssignmentPattern' &&
            (val.left as Record<string, unknown> | undefined)?.type === 'Identifier'
          ) {
            const leftNode = val.left as Record<string, unknown>;
            const valKey = identKeyMap.get(leftNode);
            if (valKey) cpFnAliases.set(valKey, keyName);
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
      if (key) cpFnAliases.set(key, target.name);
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

  // Fixed-point binding collection handles ESM imports, CJS requires, destructuring, defaults & alias chains
  for (let pass = 0; pass < 4 && !hasUnsafeConstruct; pass++) {
    const prevModSize = cpModuleAliases.size;
    const prevFnSize = cpFnAliases.size;

    walkAst(compAst, (node, parent) => {
      if (hasUnsafeConstruct) return;
      if (node.type === 'ImportDeclaration') {
        const src = node.source as Record<string, unknown> | undefined;
        const mod = src?.type === 'Literal' && typeof src.value === 'string' ? src.value : '';
        if (NODE_MODULE_MOD_RE.test(mod)) {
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
            cpModuleAliases.add(localKey);
          } else if (sp.type === 'ImportSpecifier') {
            const imp = sp.imported as Record<string, unknown> | undefined;
            const impName =
              imp?.type === 'Identifier'
                ? String(imp.name ?? '')
                : imp?.type === 'Literal' && typeof imp.value === 'string'
                  ? imp.value
                  : '';
            if (impName) {
              cpFnAliases.set(localKey, impName);
            } else {
              hasUnsafeConstruct = true;
            }
          }
        }
      } else if (node.type === 'ExportNamedDeclaration' || node.type === 'ExportAllDeclaration') {
        const src = node.source as Record<string, unknown> | undefined;
        const mod = src?.type === 'Literal' && typeof src.value === 'string' ? src.value : '';
        if (mod && (CHILD_PROCESS_MOD_RE.test(mod) || NODE_MODULE_MOD_RE.test(mod))) {
          hasUnsafeConstruct = true;
        }
      } else if (node.type === 'VariableDeclarator' && node.init) {
        const target = resolveCpTarget(node.init);
        if (target) {
          addAllowedCpExpr(node.init);
          bindLhsTarget(node.id, target);
        }
      } else if (node.type === 'AssignmentExpression' && node.right) {
        const target = resolveCpTarget(node.right);
        if (target) {
          if (node.operator !== '=' || parent?.type !== 'ExpressionStatement') {
            hasUnsafeConstruct = true;
            return;
          }
          addAllowedCpExpr(node.right);
          bindLhsTarget(node.left, target);
        }
      } else if (node.type === 'AssignmentPattern' && node.right) {
        const target = resolveCpTarget(node.right);
        if (target) {
          addAllowedCpExpr(node.right);
          bindLhsTarget(node.left, target);
        }
      }
    });

    if (cpModuleAliases.size === prevModSize && cpFnAliases.size === prevFnSize) {
      break;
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
      const binName = bin ? (bin.trim().split(/[\\/]/).pop() ?? '') : '';
      const binLower = normalizeBinName(binName);
      const binOk = bin !== null && CP_SAFE_SPAWN_BINS.test(binName);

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

  walkAst(compAst, (node) => {
    if (hasUnsafeConstruct) return;
    if (node.type === 'ImportExpression') {
      const mod = extractStaticStringArg(node.source);
      if (
        mod === null ||
        NODE_MODULE_MOD_RE.test(mod) ||
        (CHILD_PROCESS_MOD_RE.test(mod) && !allowedAliasNodes.has(node))
      ) {
        hasUnsafeConstruct = true;
      }
      return;
    }
    if (node.type === 'MemberExpression') {
      const prop = staticPropName(node.property, Boolean(node.computed));
      if (prop !== null && DANGEROUS_LOADER_PROPS.has(prop)) {
        hasUnsafeConstruct = true;
        return;
      }
      if (node.computed && prop === null && node.object && typeof node.object === 'object') {
        const objKey = identKeyMap.get(node.object);
        if (objKey === 'global:process' || objKey === 'global:module') {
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
        /(^|\.)(eval|Function)$/.test(callee) ||
        callee === 'createRequire' ||
        callee === 'getBuiltinModule' ||
        /(^|\.)(createRequire|getBuiltinModule)$/i.test(callee)
      ) {
        hasUnsafeConstruct = true;
        return;
      }
      const isBareReq = isBareUnshadowedRequire(node.callee);
      if (isBareReq || callee === 'module.require' || callee === 'require.main.require') {
        const mod = args.length >= 1 ? extractStaticStringArg(args[0]) : null;
        if (mod === null || NODE_MODULE_MOD_RE.test(mod)) {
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

      // Non-whitelisted callee passing 'child_process' or 'node:module' string literal
      for (const arg of args) {
        const argMod = extractStaticStringArg(arg);
        if (argMod !== null && (CHILD_PROCESS_MOD_RE.test(argMod) || NODE_MODULE_MOD_RE.test(argMod))) {
          hasUnsafeConstruct = true;
          return;
        }
      }
    } else if (node.type === 'NewExpression' && memberPath(node.callee) === 'Function') {
      hasUnsafeConstruct = true;
    }
  });

  if (hasUnsafeConstruct) return false;

  // Reject any escaping / unverified reference to a child_process module/function alias or global require
  walkAst(compAst, (node, parent) => {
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
        if (!isDirectStaticCall) {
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
      if (parent?.type === 'AssignmentExpression' && parent.left === node) return;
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

  const entryLines = entrySource.split(/\r?\n/);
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

  // ---------- 1. Scan Entry ExtendScript (.jsx) ----------
  try {
    const ast = acorn.parse(cleaned, {
      ecmaVersion: 2020,
      sourceType: 'script',
      locations: true,
      allowReturnOutsideFunction: true,
    });

    const entryIdentKeyMap = buildLexicalScopeResolver(ast);
    const systemAliases = new Set<string>(['system']);
    const callSystemAliases = new Set<string>();
    walkAst(ast, (n) => {
      if (n.type === 'VariableDeclarator' && n.id && (n.id as Record<string, unknown>).type === 'Identifier' && n.init) {
        const name = String((n.id as Record<string, unknown>).name ?? '');
        const target = memberPath(n.init);
        if (systemAliases.has(target)) systemAliases.add(name);
        if (target === 'system.callSystem' || callSystemAliases.has(target)) callSystemAliases.add(name);
      } else if (
        n.type === 'AssignmentExpression' &&
        n.left &&
        (n.left as Record<string, unknown>).type === 'Identifier' &&
        n.right
      ) {
        const name = String((n.left as Record<string, unknown>).name ?? '');
        const target = memberPath(n.right);
        if (systemAliases.has(target)) systemAliases.add(name);
        if (target === 'system.callSystem' || callSystemAliases.has(target)) callSystemAliases.add(name);
      }
    });

    walkAst(ast, (node, parent) => {
      const loc = node.loc as { start?: { line?: number } } | undefined;
      const line = loc?.start?.line ?? 1;

      if (node.type === 'CallExpression') {
        const calleePath = memberPath(node.callee);
        const calleeNode = node.callee as Record<string, unknown> | undefined;
        const isComputedMemberCallee = Boolean(calleeNode?.type === 'MemberExpression' && calleeNode.computed);
        const computedCalleeObj = isComputedMemberCallee ? memberPath(calleeNode?.object) : '';
        const computedPropResolved = isComputedMemberCallee ? extractStaticStringArg(calleeNode?.property) : null;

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
        } else if (isComputedMemberCallee && computedPropResolved === null && systemAliases.has(computedCalleeObj)) {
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
          ['$', 'app', 'window', 'global', 'this'].includes(computedCalleeObj)
        ) {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            `动态计算属性调用 (${computedCalleeObj}[...])`,
            '检测到通过动态属性名调用敏感全局对象方法，可能用于隐藏恶意调用。',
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
        } else if (calleePath === 'Function' || /(^|\.)Function$/.test(calleePath)) {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            `动态函数构造 (${calleePath})`,
            '运行时动态编译执行字符串代码，可能隐匿恶意逻辑。',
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
          if (/(file|folder|dir|tmp|job|out|log|path)/i.test(receiver)) {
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
        if (ctor === 'Socket') {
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
        } else if (ctor === 'File' || ctor === 'Folder') {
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
        } else if (ctor === 'Function') {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            '动态构造函数 (new Function)',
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

      if (node.type === 'MemberExpression') {
        const mPath = memberPath(node);
        const isDirectCallee = parent?.type === 'CallExpression' && parent.callee === node;
        if (!isDirectCallee && /(^|\.)callSystem$/i.test(mPath)) {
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
        if (
          !isDirectCallee &&
          /^(?:globalThis|global|window|self|this|\$\.global)\.(eval|Function)$/.test(mPath)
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
        if (mPath.startsWith('app.project')) {
          hasCompOps = true;
          permissions.add('ae_dom');
        }
      }

      if (node.type === 'Identifier') {
        const key = entryIdentKeyMap.get(node);
        const isDirectCallee =
          (parent?.type === 'CallExpression' || parent?.type === 'NewExpression') &&
          parent.callee === node;
        if (!isDirectCallee && (key === 'global:eval' || key === 'global:Function')) {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            `间接动态代码引用 (${key.slice(7)})`,
            '检测到 eval / Function 被间接引用（如赋值、逗号表达式或传参），常用于绕过静态审查。',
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
  } catch {
    parserMode = 'regex-fallback';
    entryLines.forEach((rawLine, idx) => {
      const line = idx + 1;
      if (/\bcallSystem\b/i.test(rawLine)) {
        const litMatch = rawLine.match(/callSystem\s*\(\s*(['"])([^'"]*)\1\s*\)/i);
        const isBenign = Boolean(litMatch && isBenignCommandString(litMatch[2]));
        if (isBenign) {
          requirements.add('需本机安装 Node.js / FFmpeg 等命令行工具');
          pushFinding(entryFilename, entryLines, 'system_exec', 'medium', '调用本地 CLI 工具 (system.callSystem)', '正则降级扫描命中本地工具调用。', line);
        } else {
          hasDangerousShell = true;
          pushFinding(entryFilename, entryLines, 'system_exec', 'critical', '高危系统命令执行 (system.callSystem)', '正则降级扫描命中系统 Shell 调用或动态参数。', line);
        }
      }
      if (/system\s*\[/i.test(rawLine)) {
        hasDangerousShell = true;
        pushFinding(entryFilename, entryLines, 'system_exec', 'critical', '计算属性绕过调用 (system[...])', '正则降级扫描命中 system 计算属性访问。', line);
      }
      if (/new\s+Socket\s*\(/i.test(rawLine)) {
        pushFinding(entryFilename, entryLines, 'network', 'high', '创建网络套接字 (new Socket)', '脚本尝试建立外部网络连接。', line);
      }
      if (/new\s+ExternalObject\s*\(/i.test(rawLine)) {
        pushFinding(entryFilename, entryLines, 'system_exec', 'high', '加载原生动态链接库 (new ExternalObject)', '尝试加载原生本地扩展库。', line);
      }
      if (/new\s+(File|Folder)\s*\(/i.test(rawLine)) {
        requirements.add('需在 AE 首选项开启「允许脚本写入文件和访问网络」');
        pushFinding(entryFilename, entryLines, 'filesystem', 'medium', '访问本地文件系统 (File/Folder)', '脚本读写本地磁盘。', line);
      }
      if (/\beval\s*\(|(?:new\s+)?\bFunction\s*\(|\$\.evalFile\s*\(/i.test(rawLine)) {
        pushFinding(entryFilename, entryLines, 'dynamic_eval', 'high', '动态代码执行 (eval / Function / evalFile)', '存在动态执行外部或字符串代码的风险。', line);
      }
      if (/app\.executeCommand\s*\(/i.test(rawLine)) {
        pushFinding(entryFilename, entryLines, 'ae_dom', 'high', '执行 AE 菜单命令 (app.executeCommand)', '存在触发内置菜单命令风险。', line);
      }
      if (/new\s+Window\s*\(|instanceof\s+Panel/.test(rawLine)) {
        hasScriptUI = true;
        permissions.add('script_ui');
      }
      if (/app\.project|addComp\s*\(|addText\s*\(|addShape\s*\(/.test(rawLine)) {
        hasCompOps = true;
        permissions.add('ae_dom');
      }
    });
  }

  // ---------- 2. Scan Companion JS Files (e.g., Node.js helpers like spectrum_bake.js) ----------
  for (const comp of companions) {
    scannedFiles.push(comp.name);
    const compLines = comp.source.split(/\r?\n/);
    totalLines += compLines.length;
    totalBytes += new TextEncoder().encode(comp.source).byteLength;
    requirements.add(`需将配套脚本 ${comp.name} 置于同一目录`);

    let compAst: acorn.Node | null = null;
    try {
      compAst = acorn.parse(comp.source, {
        ecmaVersion: 2022,
        sourceType: 'module',
        locations: true,
      });
    } catch {
      try {
        compAst = acorn.parse(comp.source, {
          ecmaVersion: 2022,
          sourceType: 'script',
          locations: true,
          allowReturnOutsideFunction: true,
        });
      } catch {
        compAst = null;
      }
    }

    if (compAst) {
      const compIdentKeyMap = buildLexicalScopeResolver(compAst);
      const childProcessBenign = isCompChildProcessBenign(compAst, compIdentKeyMap);
      const inspectModuleRef = (mod: string, line: number, via: string) => {
        if (/^(node:)?(http|https|http2|net|tls|dgram|dns)$/i.test(mod)) {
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

      walkAst(compAst, (node, parent) => {
        const loc = node.loc as { start?: { line?: number } } | undefined;
        const line = loc?.start?.line ?? 1;

        if (node.type === 'ImportDeclaration') {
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
          const isDirectCallee = parent?.type === 'CallExpression' && parent.callee === node;
          if (prop !== null && DANGEROUS_LOADER_PROPS.has(prop)) {
            hasDangerousShell = true;
            pushFinding(
              comp.name,
              compLines,
              'system_exec',
              'critical',
              `配套 JS 访问隐藏模块加载器 (.${prop})`,
              '检测到 module.createRequire / process.mainModule / process.getBuiltinModule 访问，存在绕过模块静态审查风险。',
              line,
            );
          } else if (
            node.computed &&
            prop === null &&
            node.object &&
            typeof node.object === 'object'
          ) {
            const objKey = compIdentKeyMap.get(node.object);
            if (objKey === 'global:process' || objKey === 'global:module') {
              pushFinding(
                comp.name,
                compLines,
                'dynamic_eval',
                'high',
                `配套 JS 动态计算属性访问 (${objKey.slice(7)}[...])`,
                '检测到对 process / module 的动态计算属性访问，可能用于隐藏模块加载器调用。',
                line,
              );
            }
          } else if (
            !isDirectCallee &&
            /^(?:globalThis|global|window|self|this)\.(eval|Function)$/.test(mPath)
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
          if (callee === 'fetch' || /(^|\.)fetch$/i.test(callee)) {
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
          } else if (callee === 'Function' || /(^|\.)Function$/.test(callee)) {
            pushFinding(
              comp.name,
              compLines,
              'dynamic_eval',
              'high',
              `配套 JS 动态构造函数 ${callee}`,
              '存在隐藏恶意逻辑风险。',
              line,
            );
          }
        } else if (node.type === 'NewExpression' && memberPath(node.callee) === 'Function') {
          pushFinding(
            comp.name,
            compLines,
            'dynamic_eval',
            'high',
            '配套 JS 动态构造函数 new Function',
            '存在隐藏恶意逻辑风险。',
            line,
          );
        } else if (node.type === 'Identifier') {
          const key = compIdentKeyMap.get(node);
          const isDirectCallCallee = parent?.type === 'CallExpression' && parent.callee === node;
          const isDirectNewCallee = parent?.type === 'NewExpression' && parent.callee === node;
          if (key === 'global:require' && !isDirectCallCallee) {
            const parentProp =
              parent?.type === 'MemberExpression' && !parent.computed && parent.object === node
                ? staticPropName(parent.property, false)
                : null;
            if (parentProp !== 'main' && parentProp !== 'resolve') {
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
            (key === 'global:eval' || key === 'global:Function') &&
            !isDirectCallCallee &&
            !isDirectNewCallee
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
          }
        }
      });
    } else {
      // Regex fallback for non-standard syntax in companion JS
      compLines.forEach((rawLine, idx) => {
        const line = idx + 1;
        if (
          /(?:require|import)\s*\(\s*['"](node:)?(http|https|http2|net|tls|dgram|dns)['"]\s*\)|\bfrom\s*['"](node:)?(http|https|http2|net|tls|dgram|dns)['"]|\bfetch\s*\(/i.test(
            rawLine,
          )
        ) {
          pushFinding(comp.name, compLines, 'network', 'high', '配套 JS 疑似网络请求', '检测到网络模块或 fetch 调用。', line);
        }
        if (
          /(?:require|import)\s*\(\s*['"](node:)?child_process['"]\s*\)|\bfrom\s*['"](node:)?child_process['"]/i.test(
            rawLine,
          )
        ) {
          hasDangerousShell = true;
          pushFinding(
            comp.name,
            compLines,
            'system_exec',
            'critical',
            '配套 JS 引入高危子进程模块 child_process',
            '正则降级模式检测到 child_process 引入，存在任意命令执行风险。',
            line,
          );
        }
        if (
          /\b(createRequire|mainModule|getBuiltinModule)\b|(?:require|import)\s*\(\s*['"](node:)?module['"]\s*\)|\bfrom\s*['"](node:)?module['"]/i.test(
            rawLine,
          )
        ) {
          hasDangerousShell = true;
          pushFinding(
            comp.name,
            compLines,
            'system_exec',
            'critical',
            '配套 JS 引入隐藏模块加载器',
            '正则降级模式检测到 createRequire / mainModule / getBuiltinModule，存在绕过审计风险。',
            line,
          );
        }
        if (
          /(?:require|import)\s*\(\s*['"](node:)?fs(\/promises)?['"]\s*\)|\bfrom\s*['"](node:)?fs(\/promises)?['"]/i.test(
            rawLine,
          )
        ) {
          pushFinding(comp.name, compLines, 'filesystem', 'low', '配套 JS 读写本地文件 fs', '检测到 fs 模块引入。', line);
        }
        if (/\beval\s*\(|(?:new\s+)?\bFunction\s*\(/i.test(rawLine)) {
          pushFinding(comp.name, compLines, 'dynamic_eval', 'high', '配套 JS 动态执行代码', '检测到 eval/Function 调用。', line);
        }
      });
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

  return {
    classification,
    riskLevel,
    score,
    parserMode,
    isJsxbin,
    permissions: Array.from(permissions),
    requirements: Array.from(requirements),
    scannedFiles,
    findings: deduped,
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
