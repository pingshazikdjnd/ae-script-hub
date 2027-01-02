/**
 * Zero-eval recursive-descent lexer, AST compiler, and bounded evaluator
 * for After Effects preview expressions.
 *
 * Security invariants:
 * - Never calls `eval` or `Function`.
 * - Enforces source length (<= 2000), parse depth (<= 64), and eval step budget (<= 500).
 * - Exposes only explicit AE environment bindings and whitelisted Math/helper callables.
 * - Blocks prototype-chain property names (`__proto__`, `constructor`, `prototype`, etc.).
 */

export const MAX_SAFE_EXPR_LENGTH = 2000;
export const MAX_SAFE_EXPR_STEPS = 500;
export const MAX_SAFE_EXPR_CACHE = 256;
export const MAX_SAFE_STRING_LENGTH = 4096;
const MAX_PARSE_DEPTH = 64;
const MAX_CALL_DEPTH = 32;
const MAX_ARRAY_ITEMS = 256;
const MAX_COERCE_DEPTH = 16;
const MAX_COERCE_NODES = 128;

const FORBIDDEN_PROPS = new Set([
  '__proto__',
  'constructor',
  'prototype',
  '__defineGetter__',
  '__defineSetter__',
  '__lookupGetter__',
  '__lookupSetter__',
]);

const RESERVED_GLOBALS = new Set([
  'window',
  'document',
  'globalThis',
  'self',
  'top',
  'parent',
  'frames',
  'eval',
  'Function',
  'AsyncFunction',
  'GeneratorFunction',
  'fetch',
  'XMLHttpRequest',
  'WebSocket',
  'EventSource',
  'import',
  'require',
  'process',
  'Deno',
  'Bun',
  'setTimeout',
  'setInterval',
  'localStorage',
  'sessionStorage',
  'indexedDB',
]);

type TokKind = 'num' | 'str' | 'id' | 'kw' | 'op' | 'punc' | 'eof';

interface Token {
  kind: TokKind;
  value: string;
}

const KEYWORDS = new Set([
  'var',
  'let',
  'const',
  'return',
  'if',
  'else',
  'while',
  'for',
  'break',
  'continue',
  'function',
  'true',
  'false',
  'null',
  'undefined',
  'NaN',
  'Infinity',
  'this',
  'typeof',
]);

const MULTI_OPS = [
  '===',
  '!==',
  '>>>',
  '<<',
  '>>',
  '<=',
  '>=',
  '==',
  '!=',
  '&&',
  '||',
  '??',
  '**',
  '+=',
  '-=',
  '*=',
  '/=',
  '%=',
  '++',
  '--',
];

const SINGLE_OPS = new Set(['+', '-', '*', '/', '%', '<', '>', '!', '~', '=', '&', '|', '^']);
const PUNCS = new Set(['(', ')', '[', ']', '{', '}', '.', ',', ';', ':', '?']);

function tokenize(src: string): Token[] | null {
  const tokens: Token[] = [];
  const len = src.length;
  let i = 0;

  while (i < len) {
    const ch = src[i];
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      i++;
      continue;
    }

    if (ch === '/' && src[i + 1] === '/') {
      i += 2;
      while (i < len && src[i] !== '\n') i++;
      continue;
    }

    if (ch === '/' && src[i + 1] === '*') {
      i += 2;
      let closed = false;
      while (i < len) {
        if (src[i] === '*' && src[i + 1] === '/') {
          i += 2;
          closed = true;
          break;
        }
        i++;
      }
      if (!closed) return null;
      continue;
    }

    if (ch === "'" || ch === '"') {
      const quote = ch;
      i++;
      let out = '';
      let closed = false;
      while (i < len) {
        const c = src[i];
        if (c === quote) {
          i++;
          closed = true;
          break;
        }
        if (c === '\\') {
          i++;
          if (i >= len) return null;
          const esc = src[i++];
          if (esc === 'n') out += '\n';
          else if (esc === 'r') out += '\r';
          else if (esc === 't') out += '\t';
          else if (esc === '0') out += '\0';
          else if (esc === 'x' && i + 2 <= len && /^[0-9a-fA-F]{2}$/.test(src.slice(i, i + 2))) {
            out += String.fromCharCode(parseInt(src.slice(i, i + 2), 16));
            i += 2;
          } else if (esc === 'u' && i + 4 <= len && /^[0-9a-fA-F]{4}$/.test(src.slice(i, i + 4))) {
            out += String.fromCharCode(parseInt(src.slice(i, i + 4), 16));
            i += 4;
          } else {
            out += esc;
          }
        } else {
          out += c;
          i++;
        }
      }
      if (!closed) return null;
      tokens.push({ kind: 'str', value: out });
      continue;
    }

    // Reject unicode escape hacks / unexpected backslashes outside string literals
    if (ch === '\\') {
      return null;
    }

    if (
      (ch >= '0' && ch <= '9') ||
      (ch === '.' && i + 1 < len && src[i + 1] >= '0' && src[i + 1] <= '9')
    ) {
      const start = i;
      if (ch === '0' && (src[i + 1] === 'x' || src[i + 1] === 'X')) {
        i += 2;
        const hexStart = i;
        while (i < len && /[0-9a-fA-F]/.test(src[i])) i++;
        if (i === hexStart) return null;
      } else {
        while (i < len && src[i] >= '0' && src[i] <= '9') i++;
        if (src[i] === '.') {
          i++;
          while (i < len && src[i] >= '0' && src[i] <= '9') i++;
        }
        if (src[i] === 'e' || src[i] === 'E') {
          i++;
          if (src[i] === '+' || src[i] === '-') i++;
          const expStart = i;
          while (i < len && src[i] >= '0' && src[i] <= '9') i++;
          if (i === expStart) return null;
        }
      }
      tokens.push({ kind: 'num', value: src.slice(start, i) });
      continue;
    }

    if (/[A-Za-z_$]/.test(ch)) {
      const start = i++;
      while (i < len && /[A-Za-z0-9_$]/.test(src[i])) i++;
      const word = src.slice(start, i);
      tokens.push({ kind: KEYWORDS.has(word) ? 'kw' : 'id', value: word });
      continue;
    }

    let matchedMulti = '';
    for (const op of MULTI_OPS) {
      if (src.startsWith(op, i)) {
        matchedMulti = op;
        break;
      }
    }
    if (matchedMulti) {
      tokens.push({ kind: 'op', value: matchedMulti });
      i += matchedMulti.length;
      continue;
    }

    if (SINGLE_OPS.has(ch)) {
      tokens.push({ kind: 'op', value: ch });
      i++;
      continue;
    }

    if (PUNCS.has(ch)) {
      tokens.push({ kind: 'punc', value: ch });
      i++;
      continue;
    }

    return null;
  }

  tokens.push({ kind: 'eof', value: '' });
  return tokens;
}

// ---------- AST Types ----------
type ExprNode =
  | { kind: 'lit'; value: unknown }
  | { kind: 'this' }
  | { kind: 'id'; name: string }
  | { kind: 'arr'; elements: ExprNode[] }
  | { kind: 'obj'; entries: { key: string; value: ExprNode }[] }
  | { kind: 'fn'; name?: string; params: string[]; body: StmtNode[] }
  | { kind: 'unary'; op: string; arg: ExprNode }
  | { kind: 'update'; op: '++' | '--'; name: string; prefix: boolean }
  | { kind: 'bin'; op: string; left: ExprNode; right: ExprNode }
  | { kind: 'cond'; test: ExprNode; consequent: ExprNode; alternate: ExprNode }
  | { kind: 'assign'; op: string; name: string; value: ExprNode }
  | { kind: 'seq'; exprs: ExprNode[] }
  | { kind: 'member'; obj: ExprNode; prop: ExprNode; computed: boolean }
  | { kind: 'call'; callee: ExprNode; args: ExprNode[] };

type StmtNode =
  | { kind: 'empty' }
  | { kind: 'expr'; expr: ExprNode }
  | { kind: 'var'; declKind: 'var' | 'let' | 'const'; decls: { name: string; init: ExprNode | null }[] }
  | { kind: 'return'; value: ExprNode | null }
  | { kind: 'block'; body: StmtNode[] }
  | { kind: 'if'; test: ExprNode; consequent: StmtNode; alternate: StmtNode | null }
  | { kind: 'while'; test: ExprNode; body: StmtNode }
  | { kind: 'for'; init: StmtNode | null; test: ExprNode | null; update: ExprNode | null; body: StmtNode }
  | { kind: 'break' }
  | { kind: 'continue' };

class ParseError extends Error {}

class Parser {
  private pos = 0;
  private depth = 0;

  constructor(private readonly tokens: Token[]) {}

  private enter(): void {
    if (++this.depth > MAX_PARSE_DEPTH) {
      throw new ParseError('Expression nesting depth exceeded');
    }
  }

  private leave(): void {
    this.depth--;
  }

  private peek(offset = 0): Token {
    return this.tokens[this.pos + offset] ?? { kind: 'eof', value: '' };
  }

  private next(): Token {
    const t = this.peek();
    if (this.pos < this.tokens.length - 1) this.pos++;
    return t;
  }

  private is(kind: TokKind, value?: string): boolean {
    const t = this.peek();
    return t.kind === kind && (value === undefined || t.value === value);
  }

  private eat(kind: TokKind, value?: string): boolean {
    if (this.is(kind, value)) {
      this.next();
      return true;
    }
    return false;
  }

  private expect(kind: TokKind, value?: string): Token {
    const t = this.peek();
    if (t.kind !== kind || (value !== undefined && t.value !== value)) {
      throw new ParseError(`Expected ${kind} ${value ?? ''}, got ${t.kind} ${t.value}`);
    }
    return this.next();
  }

  parseProgram(): StmtNode[] {
    const body: StmtNode[] = [];
    while (!this.is('eof')) {
      body.push(this.parseStatement());
    }
    return body;
  }

  private parseStatement(): StmtNode {
    this.enter();
    try {
      if (this.eat('punc', ';')) return { kind: 'empty' };

      if (this.is('kw', 'var') || this.is('kw', 'let') || this.is('kw', 'const')) {
        const decl = this.parseVarDeclaration();
        this.eat('punc', ';');
        return decl;
      }

      if (this.is('kw', 'function') && this.peek(1).kind === 'id') {
        const fnExpr = this.parseFunctionExpression();
        this.eat('punc', ';');
        if (fnExpr.kind === 'fn' && fnExpr.name) {
          return {
            kind: 'var',
            declKind: 'var',
            decls: [{ name: fnExpr.name, init: fnExpr }],
          };
        }
        return { kind: 'expr', expr: fnExpr };
      }

      if (this.eat('kw', 'return')) {
        let value: ExprNode | null = null;
        if (!this.is('punc', ';') && !this.is('punc', '}') && !this.is('eof')) {
          value = this.parseExpression();
        }
        this.eat('punc', ';');
        return { kind: 'return', value };
      }

      if (this.eat('kw', 'break')) {
        this.eat('punc', ';');
        return { kind: 'break' };
      }

      if (this.eat('kw', 'continue')) {
        this.eat('punc', ';');
        return { kind: 'continue' };
      }

      if (this.eat('punc', '{')) {
        const stmts: StmtNode[] = [];
        while (!this.is('punc', '}') && !this.is('eof')) {
          stmts.push(this.parseStatement());
        }
        this.expect('punc', '}');
        return { kind: 'block', body: stmts };
      }

      if (this.eat('kw', 'if')) {
        this.expect('punc', '(');
        const test = this.parseExpression();
        this.expect('punc', ')');
        const consequent = this.parseStatement();
        let alternate: StmtNode | null = null;
        if (this.eat('kw', 'else')) {
          alternate = this.parseStatement();
        }
        return { kind: 'if', test, consequent, alternate };
      }

      if (this.eat('kw', 'while')) {
        this.expect('punc', '(');
        const test = this.parseExpression();
        this.expect('punc', ')');
        const body = this.parseStatement();
        return { kind: 'while', test, body };
      }

      if (this.eat('kw', 'for')) {
        this.expect('punc', '(');
        let init: StmtNode | null = null;
        if (!this.is('punc', ';')) {
          if (this.is('kw', 'var') || this.is('kw', 'let') || this.is('kw', 'const')) {
            init = this.parseVarDeclaration();
          } else {
            init = { kind: 'expr', expr: this.parseExpression() };
          }
        }
        this.expect('punc', ';');
        const test = !this.is('punc', ';') ? this.parseExpression() : null;
        this.expect('punc', ';');
        const update = !this.is('punc', ')') ? this.parseExpression() : null;
        this.expect('punc', ')');
        const body = this.parseStatement();
        return { kind: 'for', init, test, update, body };
      }

      const expr = this.parseExpression();
      this.eat('punc', ';');
      return { kind: 'expr', expr };
    } finally {
      this.leave();
    }
  }

  private parseVarDeclaration(): StmtNode {
    const kwTok = this.next();
    const declKind = kwTok.value as 'var' | 'let' | 'const';
    const decls: { name: string; init: ExprNode | null }[] = [];
    do {
      const idTok = this.expect('id');
      if (FORBIDDEN_PROPS.has(idTok.value) || RESERVED_GLOBALS.has(idTok.value)) {
        throw new ParseError(`Disallowed identifier: ${idTok.value}`);
      }
      let init: ExprNode | null = null;
      if (this.eat('op', '=')) {
        init = this.parseAssignment();
      }
      decls.push({ name: idTok.value, init });
    } while (this.eat('punc', ','));
    return { kind: 'var', declKind, decls };
  }

  private parseExpression(): ExprNode {
    this.enter();
    try {
      const first = this.parseAssignment();
      if (!this.is('punc', ',')) return first;
      const exprs: ExprNode[] = [first];
      while (this.eat('punc', ',')) {
        exprs.push(this.parseAssignment());
      }
      return { kind: 'seq', exprs };
    } finally {
      this.leave();
    }
  }

  private parseAssignment(): ExprNode {
    const left = this.parseConditional();
    const t = this.peek();
    if (
      t.kind === 'op' &&
      (t.value === '=' || t.value === '+=' || t.value === '-=' || t.value === '*=' || t.value === '/=' || t.value === '%=')
    ) {
      if (left.kind !== 'id') {
        throw new ParseError('Invalid assignment target');
      }
      this.next();
      this.enter();
      try {
        const right = this.parseAssignment();
        return { kind: 'assign', op: t.value, name: left.name, value: right };
      } finally {
        this.leave();
      }
    }
    return left;
  }

  private parseConditional(): ExprNode {
    const test = this.parseNullishOr();
    if (this.eat('punc', '?')) {
      this.enter();
      try {
        const consequent = this.parseAssignment();
        this.expect('punc', ':');
        const alternate = this.parseAssignment();
        return { kind: 'cond', test, consequent, alternate };
      } finally {
        this.leave();
      }
    }
    return test;
  }

  private parseNullishOr(): ExprNode {
    let left = this.parseLogicalOr();
    while (this.eat('op', '??')) {
      left = { kind: 'bin', op: '??', left, right: this.parseLogicalOr() };
    }
    return left;
  }

  private parseLogicalOr(): ExprNode {
    let left = this.parseLogicalAnd();
    while (this.eat('op', '||')) {
      left = { kind: 'bin', op: '||', left, right: this.parseLogicalAnd() };
    }
    return left;
  }

  private parseLogicalAnd(): ExprNode {
    let left = this.parseBitOr();
    while (this.eat('op', '&&')) {
      left = { kind: 'bin', op: '&&', left, right: this.parseBitOr() };
    }
    return left;
  }

  private parseBitOr(): ExprNode {
    let left = this.parseBitXor();
    while (this.eat('op', '|')) {
      left = { kind: 'bin', op: '|', left, right: this.parseBitXor() };
    }
    return left;
  }

  private parseBitXor(): ExprNode {
    let left = this.parseBitAnd();
    while (this.eat('op', '^')) {
      left = { kind: 'bin', op: '^', left, right: this.parseBitAnd() };
    }
    return left;
  }

  private parseBitAnd(): ExprNode {
    let left = this.parseEquality();
    while (this.eat('op', '&')) {
      left = { kind: 'bin', op: '&', left, right: this.parseEquality() };
    }
    return left;
  }

  private parseEquality(): ExprNode {
    let left = this.parseRelational();
    while (
      this.is('op', '==') ||
      this.is('op', '!=') ||
      this.is('op', '===') ||
      this.is('op', '!==')
    ) {
      const op = this.next().value;
      left = { kind: 'bin', op, left, right: this.parseRelational() };
    }
    return left;
  }

  private parseRelational(): ExprNode {
    let left = this.parseShift();
    while (
      this.is('op', '<') ||
      this.is('op', '<=') ||
      this.is('op', '>') ||
      this.is('op', '>=')
    ) {
      const op = this.next().value;
      left = { kind: 'bin', op, left, right: this.parseShift() };
    }
    return left;
  }

  private parseShift(): ExprNode {
    let left = this.parseAdditive();
    while (this.is('op', '<<') || this.is('op', '>>') || this.is('op', '>>>')) {
      const op = this.next().value;
      left = { kind: 'bin', op, left, right: this.parseAdditive() };
    }
    return left;
  }

  private parseAdditive(): ExprNode {
    let left = this.parseMultiplicative();
    while (this.is('op', '+') || this.is('op', '-')) {
      const op = this.next().value;
      left = { kind: 'bin', op, left, right: this.parseMultiplicative() };
    }
    return left;
  }

  private parseMultiplicative(): ExprNode {
    let left = this.parseExponent();
    while (this.is('op', '*') || this.is('op', '/') || this.is('op', '%')) {
      const op = this.next().value;
      left = { kind: 'bin', op, left, right: this.parseExponent() };
    }
    return left;
  }

  private parseExponent(): ExprNode {
    const base = this.parseUnary();
    if (this.eat('op', '**')) {
      this.enter();
      try {
        return { kind: 'bin', op: '**', left: base, right: this.parseExponent() };
      } finally {
        this.leave();
      }
    }
    return base;
  }

  private parseUnary(): ExprNode {
    this.enter();
    try {
      if (this.is('op', '++') || this.is('op', '--')) {
        const op = this.next().value as '++' | '--';
        const idTok = this.expect('id');
        return { kind: 'update', op, name: idTok.value, prefix: true };
      }
      if (
        this.is('op', '+') ||
        this.is('op', '-') ||
        this.is('op', '!') ||
        this.is('op', '~') ||
        this.is('kw', 'typeof')
      ) {
        const op = this.next().value;
        return { kind: 'unary', op, arg: this.parseUnary() };
      }
      return this.parsePostfix();
    } finally {
      this.leave();
    }
  }

  private parsePostfix(): ExprNode {
    const expr = this.parseMemberAndCall();
    if (this.is('op', '++') || this.is('op', '--')) {
      const op = this.next().value as '++' | '--';
      if (expr.kind !== 'id') throw new ParseError('Invalid postfix target');
      return { kind: 'update', op, name: expr.name, prefix: false };
    }
    return expr;
  }

  private parseMemberAndCall(): ExprNode {
    let expr = this.parsePrimary();
    while (true) {
      if (this.eat('punc', '.')) {
        const tok = this.peek();
        if (tok.kind !== 'id' && tok.kind !== 'kw') {
          throw new ParseError('Expected property name');
        }
        this.next();
        if (FORBIDDEN_PROPS.has(tok.value)) {
          throw new ParseError(`Forbidden property access: ${tok.value}`);
        }
        expr = {
          kind: 'member',
          obj: expr,
          prop: { kind: 'lit', value: tok.value },
          computed: false,
        };
      } else if (this.eat('punc', '[')) {
        const prop = this.parseExpression();
        this.expect('punc', ']');
        expr = { kind: 'member', obj: expr, prop, computed: true };
      } else if (this.eat('punc', '(')) {
        const args: ExprNode[] = [];
        if (!this.is('punc', ')')) {
          do {
            args.push(this.parseAssignment());
          } while (this.eat('punc', ','));
        }
        this.expect('punc', ')');
        expr = { kind: 'call', callee: expr, args };
      } else {
        break;
      }
    }
    return expr;
  }

  private parsePrimary(): ExprNode {
    this.enter();
    try {
      const t = this.peek();
      if (t.kind === 'num') {
        this.next();
        return { kind: 'lit', value: Number(t.value) };
      }
      if (t.kind === 'str') {
        this.next();
        return { kind: 'lit', value: t.value };
      }
      if (t.kind === 'kw') {
        if (t.value === 'true') {
          this.next();
          return { kind: 'lit', value: true };
        }
        if (t.value === 'false') {
          this.next();
          return { kind: 'lit', value: false };
        }
        if (t.value === 'null') {
          this.next();
          return { kind: 'lit', value: null };
        }
        if (t.value === 'undefined') {
          this.next();
          return { kind: 'lit', value: undefined };
        }
        if (t.value === 'NaN') {
          this.next();
          return { kind: 'lit', value: NaN };
        }
        if (t.value === 'Infinity') {
          this.next();
          return { kind: 'lit', value: Infinity };
        }
        if (t.value === 'this') {
          this.next();
          return { kind: 'this' };
        }
        if (t.value === 'function') {
          return this.parseFunctionExpression();
        }
      }
      if (t.kind === 'id') {
        this.next();
        if (FORBIDDEN_PROPS.has(t.value) || RESERVED_GLOBALS.has(t.value)) {
          throw new ParseError(`Forbidden identifier: ${t.value}`);
        }
        return { kind: 'id', name: t.value };
      }
      if (this.eat('punc', '(')) {
        const inner = this.parseExpression();
        this.expect('punc', ')');
        return inner;
      }
      if (this.eat('punc', '[')) {
        const elements: ExprNode[] = [];
        while (!this.is('punc', ']') && !this.is('eof')) {
          if (elements.length >= MAX_ARRAY_ITEMS) {
            throw new ParseError('Array literal limit exceeded');
          }
          elements.push(this.parseAssignment());
          if (!this.eat('punc', ',')) break;
        }
        this.expect('punc', ']');
        return { kind: 'arr', elements };
      }
      if (this.eat('punc', '{')) {
        const entries: { key: string; value: ExprNode }[] = [];
        while (!this.is('punc', '}') && !this.is('eof')) {
          const kt = this.peek();
          if (kt.kind !== 'id' && kt.kind !== 'str' && kt.kind !== 'kw' && kt.kind !== 'num') {
            throw new ParseError('Invalid object property key');
          }
          this.next();
          const key = kt.value;
          if (FORBIDDEN_PROPS.has(key)) {
            throw new ParseError(`Forbidden object key: ${key}`);
          }
          this.expect('punc', ':');
          const value = this.parseAssignment();
          entries.push({ key, value });
          if (!this.eat('punc', ',')) break;
        }
        this.expect('punc', '}');
        return { kind: 'obj', entries };
      }
      throw new ParseError(`Unexpected token ${t.kind}:${t.value}`);
    } finally {
      this.leave();
    }
  }

  private parseFunctionExpression(): ExprNode {
    this.expect('kw', 'function');
    let name: string | undefined;
    if (this.is('id')) {
      const nTok = this.next();
      if (FORBIDDEN_PROPS.has(nTok.value) || RESERVED_GLOBALS.has(nTok.value)) {
        throw new ParseError(`Forbidden function name: ${nTok.value}`);
      }
      name = nTok.value;
    }
    this.expect('punc', '(');
    const params: string[] = [];
    if (!this.is('punc', ')')) {
      do {
        const pTok = this.expect('id');
        if (FORBIDDEN_PROPS.has(pTok.value) || RESERVED_GLOBALS.has(pTok.value)) {
          throw new ParseError(`Forbidden parameter name: ${pTok.value}`);
        }
        params.push(pTok.value);
      } while (this.eat('punc', ','));
    }
    this.expect('punc', ')');
    this.expect('punc', '{');
    const body: StmtNode[] = [];
    while (!this.is('punc', '}') && !this.is('eof')) {
      body.push(this.parseStatement());
    }
    this.expect('punc', '}');
    return { kind: 'fn', name, params, body };
  }
}

// ---------- Bounded LRU AST Cache ----------
const exprAstCache = new Map<string, StmtNode[] | null>();

export function compileSafeExpressionAst(expr: string): StmtNode[] | null {
  if (typeof expr !== 'string' || expr.length === 0 || expr.length > MAX_SAFE_EXPR_LENGTH) {
    return null;
  }

  if (exprAstCache.has(expr)) {
    const hit = exprAstCache.get(expr) ?? null;
    exprAstCache.delete(expr);
    exprAstCache.set(expr, hit);
    return hit;
  }

  const tokens = tokenize(expr);
  let parsed: StmtNode[] | null = null;
  if (tokens) {
    try {
      parsed = new Parser(tokens).parseProgram();
    } catch {
      parsed = null;
    }
  }

  if (exprAstCache.size >= MAX_SAFE_EXPR_CACHE) {
    const oldestKey = exprAstCache.keys().next().value;
    if (oldestKey !== undefined) exprAstCache.delete(oldestKey);
  }
  exprAstCache.set(expr, parsed);
  return parsed;
}

export function clearSafeExpressionCacheForTest(): void {
  exprAstCache.clear();
}

export function getSafeExpressionCacheSize(): number {
  return exprAstCache.size;
}

// ---------- Pure Whitelisted Math Object ----------
const SAFE_MATH_FNS: readonly ((...args: number[]) => number)[] = [
  Math.abs,
  Math.acos,
  Math.acosh,
  Math.asin,
  Math.asinh,
  Math.atan,
  Math.atan2,
  Math.atanh,
  Math.cbrt,
  Math.ceil,
  Math.clz32,
  Math.cos,
  Math.cosh,
  Math.exp,
  Math.expm1,
  Math.floor,
  Math.fround,
  Math.hypot,
  Math.imul,
  Math.log,
  Math.log10,
  Math.log1p,
  Math.log2,
  Math.max,
  Math.min,
  Math.pow,
  Math.random,
  Math.round,
  Math.sign,
  Math.sin,
  Math.sinh,
  Math.sqrt,
  Math.tan,
  Math.tanh,
  Math.trunc,
];

export const SAFE_MATH = Object.freeze(
  Object.assign(Object.create(null) as Record<string, unknown>, {
    E: Math.E,
    LN10: Math.LN10,
    LN2: Math.LN2,
    LOG10E: Math.LOG10E,
    LOG2E: Math.LOG2E,
    PI: Math.PI,
    SQRT1_2: Math.SQRT1_2,
    SQRT2: Math.SQRT2,
    abs: Math.abs,
    acos: Math.acos,
    acosh: Math.acosh,
    asin: Math.asin,
    asinh: Math.asinh,
    atan: Math.atan,
    atan2: Math.atan2,
    atanh: Math.atanh,
    cbrt: Math.cbrt,
    ceil: Math.ceil,
    clz32: Math.clz32,
    cos: Math.cos,
    cosh: Math.cosh,
    exp: Math.exp,
    expm1: Math.expm1,
    floor: Math.floor,
    fround: Math.fround,
    hypot: Math.hypot,
    imul: Math.imul,
    log: Math.log,
    log10: Math.log10,
    log1p: Math.log1p,
    log2: Math.log2,
    max: Math.max,
    min: Math.min,
    pow: Math.pow,
    random: Math.random,
    round: Math.round,
    sign: Math.sign,
    sin: Math.sin,
    sinh: Math.sinh,
    sqrt: Math.sqrt,
    tan: Math.tan,
    tanh: Math.tanh,
    trunc: Math.trunc,
  }),
);

// ---------- Scoped Runtime & Evaluator ----------
interface ScopeFrame {
  parent: ScopeFrame | null;
  fnScope: ScopeFrame | null;
  bindings: Map<string, { value: unknown; constant: boolean }>;
}

interface SafeClosure {
  name?: string;
  params: string[];
  body: StmtNode[];
  closureScope: ScopeFrame;
}

const safeClosures = new WeakSet<SafeClosure>();

function isSafeClosure(v: unknown): v is SafeClosure {
  return Boolean(v && typeof v === 'object' && safeClosures.has(v as SafeClosure));
}

class ReturnSignal {
  constructor(public readonly value: unknown) {}
}
class BreakSignal {}
class ContinueSignal {}

interface EvalState {
  steps: number;
  callDepth: number;
  allowedNativeFns: Set<(...args: never[]) => unknown>;
}

function step(state: EvalState): void {
  if (++state.steps > MAX_SAFE_EXPR_STEPS) {
    throw new Error('Safe expression evaluation step limit exceeded');
  }
}

function safeToNumber(val: unknown, state: EvalState): number {
  if (typeof val === 'number') return val;
  if (typeof val === 'boolean') return val ? 1 : 0;
  if (val === null) return 0;
  if (val === undefined) return NaN;
  if (typeof val === 'string') {
    if (val.length > MAX_SAFE_STRING_LENGTH) {
      throw new Error('Safe expression string length limit exceeded');
    }
    return Number(val);
  }
  if (Array.isArray(val)) {
    if (val.length === 0) return 0;
    if (val.length > 1) return NaN;
    return Number(safeToString(val, state));
  }
  return NaN;
}

interface StringifyBudget {
  parts: string[];
  totalLen: number;
  nodes: number;
}

function appendStringBudget(budget: StringifyBudget, chunk: string): void {
  if (budget.totalLen + chunk.length > MAX_SAFE_STRING_LENGTH) {
    throw new Error('Safe expression string length limit exceeded');
  }
  budget.parts.push(chunk);
  budget.totalLen += chunk.length;
}

function appendArrayToStringBudget(
  arr: unknown[],
  state: EvalState,
  depth: number,
  budget: StringifyBudget,
): void {
  if (depth > MAX_COERCE_DEPTH) {
    throw new Error('Safe expression coercion depth limit exceeded');
  }
  for (let i = 0; i < arr.length; i++) {
    if (i > 0) appendStringBudget(budget, ',');
    step(state);
    if (++budget.nodes > MAX_COERCE_NODES) {
      throw new Error('Safe expression coercion node limit exceeded');
    }
    const el = arr[i];
    if (el === null || el === undefined) continue;
    if (typeof el === 'string') {
      appendStringBudget(budget, el);
    } else if (typeof el === 'number' || typeof el === 'boolean') {
      appendStringBudget(budget, String(el));
    } else if (Array.isArray(el)) {
      appendArrayToStringBudget(el, state, depth + 1, budget);
    } else if (isSafeClosure(el) || typeof el === 'function') {
      appendStringBudget(budget, '[Function]');
    } else {
      appendStringBudget(budget, '[object Object]');
    }
  }
}

function safeToString(val: unknown, state: EvalState): string {
  if (typeof val === 'string') {
    if (val.length > MAX_SAFE_STRING_LENGTH) {
      throw new Error('Safe expression string length limit exceeded');
    }
    return val;
  }
  if (val === null) return 'null';
  if (val === undefined) return 'undefined';
  if (typeof val === 'number' || typeof val === 'boolean') return String(val);
  if (isSafeClosure(val) || typeof val === 'function') return '[Function]';
  if (Array.isArray(val)) {
    const budget: StringifyBudget = { parts: [], totalLen: 0, nodes: 1 };
    step(state);
    appendArrayToStringBudget(val, state, 1, budget);
    return budget.parts.join('');
  }
  return '[object Object]';
}

function safeToPrimitive(val: unknown, state: EvalState): string | number | boolean | null | undefined {
  if (
    val === null ||
    val === undefined ||
    typeof val === 'string' ||
    typeof val === 'number' ||
    typeof val === 'boolean'
  ) {
    return val;
  }
  if (Array.isArray(val)) {
    return safeToString(val, state);
  }
  return '[object Object]';
}

function safeRelationalCompare(
  op: '<' | '<=' | '>' | '>=',
  l: unknown,
  r: unknown,
  state: EvalState,
): boolean {
  const pl = safeToPrimitive(l, state);
  const pr = safeToPrimitive(r, state);
  if (typeof pl === 'string' && typeof pr === 'string') {
    if (op === '<') return pl < pr;
    if (op === '<=') return pl <= pr;
    if (op === '>') return pl > pr;
    return pl >= pr;
  }
  const nl = safeToNumber(pl, state);
  const nr = safeToNumber(pr, state);
  if (op === '<') return nl < nr;
  if (op === '<=') return nl <= nr;
  if (op === '>') return nl > nr;
  return nl >= nr;
}

function safeLooseEqual(l: unknown, r: unknown, state: EvalState): boolean {
  if (l === r) return true;
  if (l == null && r == null) return true;
  if (l == null || r == null) return false;
  if (typeof l === typeof r) return l === r;
  if (typeof l === 'boolean') return safeLooseEqual(l ? 1 : 0, r, state);
  if (typeof r === 'boolean') return safeLooseEqual(l, r ? 1 : 0, state);
  if (typeof l === 'number' && typeof r === 'string') return l === safeToNumber(r, state);
  if (typeof l === 'string' && typeof r === 'number') return safeToNumber(l, state) === r;
  if (typeof l === 'object' && (typeof r === 'string' || typeof r === 'number')) {
    return Array.isArray(l) ? safeLooseEqual(safeToString(l, state), r, state) : false;
  }
  if (typeof r === 'object' && (typeof l === 'string' || typeof l === 'number')) {
    return Array.isArray(r) ? safeLooseEqual(l, safeToString(r, state), state) : false;
  }
  return false;
}

function assertBoundedNativeValue(
  val: unknown,
  state: EvalState,
  depth: number,
  budget: { nodes: number; totalChars: number },
): void {
  if (++budget.nodes > MAX_COERCE_NODES) {
    throw new Error('Safe expression coercion node limit exceeded');
  }
  if (depth > MAX_COERCE_DEPTH) {
    throw new Error('Safe expression coercion depth limit exceeded');
  }
  step(state);
  if (typeof val === 'string') {
    budget.totalChars += val.length;
    if (budget.totalChars > MAX_SAFE_STRING_LENGTH) {
      throw new Error('Safe expression string length limit exceeded');
    }
    return;
  }
  if (
    val === null ||
    val === undefined ||
    typeof val === 'number' ||
    typeof val === 'boolean' ||
    typeof val === 'function'
  ) {
    return;
  }
  if (Array.isArray(val)) {
    for (let i = 0; i < val.length; i++) {
      assertBoundedNativeValue(val[i], state, depth + 1, budget);
    }
    return;
  }
  if (typeof val === 'object') {
    const keys = Object.keys(val as Record<string, unknown>);
    if (keys.length > MAX_ARRAY_ITEMS) {
      throw new Error('Safe expression object size limit exceeded');
    }
    for (const k of keys) {
      assertBoundedNativeValue(
        (val as Record<string, unknown>)[k],
        state,
        depth + 1,
        budget,
      );
    }
  }
}

function assertBoundedNativeArgs(args: unknown[], state: EvalState): void {
  const budget = { nodes: 0, totalChars: 0 };
  for (let i = 0; i < args.length; i++) {
    assertBoundedNativeValue(args[i], state, 1, budget);
  }
}

function createScope(parent: ScopeFrame | null): ScopeFrame {
  return {
    parent,
    fnScope: null,
    bindings: new Map(),
  };
}

function getVarScope(scope: ScopeFrame): ScopeFrame {
  let cur: ScopeFrame | null = scope;
  while (cur && cur.fnScope === null && cur.parent !== null) {
    cur = cur.parent;
  }
  return cur ?? scope;
}

function resolveBinding(scope: ScopeFrame, name: string): { value: unknown; constant: boolean } {
  let cur: ScopeFrame | null = scope;
  while (cur) {
    const found = cur.bindings.get(name);
    if (found) return found;
    cur = cur.parent;
  }
  throw new Error(`Unknown identifier: ${name}`);
}

function declareBinding(
  scope: ScopeFrame,
  declKind: 'var' | 'let' | 'const',
  name: string,
  value: unknown,
): void {
  const targetScope = declKind === 'var' ? getVarScope(scope) : scope;
  targetScope.bindings.set(name, { value, constant: declKind === 'const' });
}

function updateBinding(scope: ScopeFrame, name: string, value: unknown): void {
  let cur: ScopeFrame | null = scope;
  while (cur) {
    const found = cur.bindings.get(name);
    if (found) {
      if (found.constant) throw new Error(`Cannot reassign const ${name}`);
      found.value = value;
      return;
    }
    cur = cur.parent;
  }
  throw new Error(`Cannot assign undeclared identifier: ${name}`);
}

function safeGetProp(obj: unknown, key: unknown): unknown {
  if (typeof key !== 'string' && typeof key !== 'number') {
    throw new Error('Property key must be string or number');
  }
  const prop = String(key);
  if (FORBIDDEN_PROPS.has(prop)) {
    throw new Error(`Blocked prototype property: ${prop}`);
  }
  if (obj === null || obj === undefined) {
    throw new Error(`Cannot read property ${prop} of ${String(obj)}`);
  }
  if (Array.isArray(obj)) {
    if (prop === 'length') return obj.length;
    if (/^(0|[1-9]\d*)$/.test(prop)) {
      const idx = Number(prop);
      return idx < obj.length ? obj[idx] : undefined;
    }
    return undefined;
  }
  if (typeof obj === 'string') {
    if (prop === 'length') return obj.length;
    if (/^(0|[1-9]\d*)$/.test(prop)) {
      const idx = Number(prop);
      return idx < obj.length ? obj[idx] : undefined;
    }
    return undefined;
  }
  if (typeof obj !== 'object' || isSafeClosure(obj)) {
    return undefined;
  }
  if (!Object.prototype.hasOwnProperty.call(obj, prop)) {
    return undefined;
  }
  return (obj as Record<string, unknown>)[prop];
}

function evalStatements(
  stmts: StmtNode[],
  scope: ScopeFrame,
  state: EvalState,
  insideFunction: boolean,
): unknown {
  let lastVal: unknown = undefined;
  for (const stmt of stmts) {
    step(state);
    switch (stmt.kind) {
      case 'empty':
        break;
      case 'expr':
        lastVal = evalExpr(stmt.expr, scope, state);
        break;
      case 'var':
        for (const d of stmt.decls) {
          if (d.init) {
            const val = evalExpr(d.init, scope, state);
            declareBinding(scope, stmt.declKind, d.name, val);
          } else if (stmt.declKind === 'var') {
            const varScope = getVarScope(scope);
            if (!varScope.bindings.has(d.name)) {
              varScope.bindings.set(d.name, { value: undefined, constant: false });
            }
          } else {
            declareBinding(scope, stmt.declKind, d.name, undefined);
          }
        }
        break;
      case 'return': {
        const retVal = stmt.value ? evalExpr(stmt.value, scope, state) : undefined;
        if (insideFunction) {
          throw new ReturnSignal(retVal);
        }
        throw new ReturnSignal(retVal);
      }
      case 'block': {
        const blockScope = createScope(scope);
        lastVal = evalStatements(stmt.body, blockScope, state, insideFunction);
        break;
      }
      case 'if': {
        const cond = evalExpr(stmt.test, scope, state);
        if (cond) {
          lastVal = evalSingleStmt(stmt.consequent, scope, state, insideFunction);
        } else if (stmt.alternate) {
          lastVal = evalSingleStmt(stmt.alternate, scope, state, insideFunction);
        }
        break;
      }
      case 'while': {
        while (evalExpr(stmt.test, scope, state)) {
          step(state);
          try {
            lastVal = evalSingleStmt(stmt.body, scope, state, insideFunction);
          } catch (sig) {
            if (sig instanceof BreakSignal) break;
            if (sig instanceof ContinueSignal) continue;
            throw sig;
          }
        }
        break;
      }
      case 'for': {
        const forScope = createScope(scope);
        if (stmt.init) evalSingleStmt(stmt.init, forScope, state, insideFunction);
        while (!stmt.test || evalExpr(stmt.test, forScope, state)) {
          step(state);
          try {
            lastVal = evalSingleStmt(stmt.body, forScope, state, insideFunction);
          } catch (sig) {
            if (sig instanceof BreakSignal) break;
            if (!(sig instanceof ContinueSignal)) throw sig;
          }
          if (stmt.update) evalExpr(stmt.update, forScope, state);
        }
        break;
      }
      case 'break':
        throw new BreakSignal();
      case 'continue':
        throw new ContinueSignal();
    }
  }
  return lastVal;
}

function evalSingleStmt(
  stmt: StmtNode,
  scope: ScopeFrame,
  state: EvalState,
  insideFunction: boolean,
): unknown {
  if (stmt.kind === 'block') {
    const blockScope = createScope(scope);
    return evalStatements(stmt.body, blockScope, state, insideFunction);
  }
  return evalStatements([stmt], scope, state, insideFunction);
}

function evalExpr(node: ExprNode, scope: ScopeFrame, state: EvalState): unknown {
  step(state);
  switch (node.kind) {
    case 'lit':
      return node.value;
    case 'this':
      return undefined;
    case 'id':
      return resolveBinding(scope, node.name).value;
    case 'arr':
      return node.elements.map((el) => evalExpr(el, scope, state));
    case 'obj': {
      const obj = Object.create(null) as Record<string, unknown>;
      for (const entry of node.entries) {
        if (!FORBIDDEN_PROPS.has(entry.key)) {
          obj[entry.key] = evalExpr(entry.value, scope, state);
        }
      }
      return obj;
    }
    case 'fn': {
      const closure: SafeClosure = {
        name: node.name,
        params: node.params,
        body: node.body,
        closureScope: scope,
      };
      safeClosures.add(closure);
      return closure;
    }
    case 'seq': {
      let res: unknown = undefined;
      for (const ex of node.exprs) {
        res = evalExpr(ex, scope, state);
      }
      return res;
    }
    case 'unary': {
      const val = evalExpr(node.arg, scope, state);
      switch (node.op) {
        case '+':
          return safeToNumber(val, state);
        case '-':
          return -safeToNumber(val, state);
        case '!':
          return !val;
        case '~':
          return ~safeToNumber(val, state);
        case 'typeof':
          return isSafeClosure(val) ? 'function' : typeof val;
        default:
          throw new Error(`Unsupported unary op: ${node.op}`);
      }
    }
    case 'update': {
      const current = safeToNumber(resolveBinding(scope, node.name).value, state);
      const next = node.op === '++' ? current + 1 : current - 1;
      updateBinding(scope, node.name, next);
      return node.prefix ? next : current;
    }
    case 'assign': {
      if (node.op === '=') {
        const rhs = evalExpr(node.value, scope, state);
        updateBinding(scope, node.name, rhs);
        return rhs;
      }
      const curVal = resolveBinding(scope, node.name).value;
      const rhs = evalExpr(node.value, scope, state);
      if (node.op === '+=') {
        let nextVal: string | number;
        if (typeof curVal === 'string' || typeof rhs === 'string') {
          const lStr = safeToString(curVal, state);
          const rStr = safeToString(rhs, state);
          if (lStr.length + rStr.length > MAX_SAFE_STRING_LENGTH) {
            throw new Error('Safe expression string length limit exceeded');
          }
          nextVal = lStr + rStr;
        } else {
          nextVal = safeToNumber(curVal, state) + safeToNumber(rhs, state);
        }
        updateBinding(scope, node.name, nextVal);
        return nextVal;
      }
      const cur = safeToNumber(curVal, state);
      const rNum = safeToNumber(rhs, state);
      let next: number;
      if (node.op === '-=') next = cur - rNum;
      else if (node.op === '*=') next = cur * rNum;
      else if (node.op === '/=') next = cur / rNum;
      else if (node.op === '%=') next = cur % rNum;
      else throw new Error(`Unsupported assign op: ${node.op}`);
      updateBinding(scope, node.name, next);
      return next;
    }
    case 'cond':
      return evalExpr(node.test, scope, state)
        ? evalExpr(node.consequent, scope, state)
        : evalExpr(node.alternate, scope, state);
    case 'bin': {
      if (node.op === '&&') {
        const l = evalExpr(node.left, scope, state);
        return l ? evalExpr(node.right, scope, state) : l;
      }
      if (node.op === '||') {
        const l = evalExpr(node.left, scope, state);
        return l ? l : evalExpr(node.right, scope, state);
      }
      if (node.op === '??') {
        const l = evalExpr(node.left, scope, state);
        return l !== null && l !== undefined ? l : evalExpr(node.right, scope, state);
      }
      const l = evalExpr(node.left, scope, state);
      const r = evalExpr(node.right, scope, state);
      switch (node.op) {
        case '+': {
          if (typeof l === 'string' || typeof r === 'string') {
            const lStr = safeToString(l, state);
            const rStr = safeToString(r, state);
            if (lStr.length + rStr.length > MAX_SAFE_STRING_LENGTH) {
              throw new Error('Safe expression string length limit exceeded');
            }
            return lStr + rStr;
          }
          return safeToNumber(l, state) + safeToNumber(r, state);
        }
        case '-':
          return safeToNumber(l, state) - safeToNumber(r, state);
        case '*':
          return safeToNumber(l, state) * safeToNumber(r, state);
        case '/':
          return safeToNumber(l, state) / safeToNumber(r, state);
        case '%':
          return safeToNumber(l, state) % safeToNumber(r, state);
        case '**':
          return safeToNumber(l, state) ** safeToNumber(r, state);
        case '<<':
          return safeToNumber(l, state) << safeToNumber(r, state);
        case '>>':
          return safeToNumber(l, state) >> safeToNumber(r, state);
        case '>>>':
          return safeToNumber(l, state) >>> safeToNumber(r, state);
        case '&':
          return safeToNumber(l, state) & safeToNumber(r, state);
        case '|':
          return safeToNumber(l, state) | safeToNumber(r, state);
        case '^':
          return safeToNumber(l, state) ^ safeToNumber(r, state);
        case '<':
        case '<=':
        case '>':
        case '>=':
          return safeRelationalCompare(node.op, l, r, state);
        case '==':
          return safeLooseEqual(l, r, state);
        case '!=':
          return !safeLooseEqual(l, r, state);
        case '===':
          return l === r;
        case '!==':
          return l !== r;
        default:
          throw new Error(`Unsupported binary op: ${node.op}`);
      }
    }
    case 'member': {
      const obj = evalExpr(node.obj, scope, state);
      const prop = node.computed
        ? evalExpr(node.prop, scope, state)
        : (node.prop as { kind: 'lit'; value: string }).value;
      return safeGetProp(obj, prop);
    }
    case 'call': {
      const callee = evalExpr(node.callee, scope, state);
      const args = node.args.map((a) => evalExpr(a, scope, state));
      if (isSafeClosure(callee)) {
        if (++state.callDepth > MAX_CALL_DEPTH) {
          throw new Error('Safe expression call depth exceeded');
        }
        try {
          const fnScope: ScopeFrame = {
            parent: callee.closureScope,
            fnScope: scope, // marks function boundary
            bindings: new Map(),
          };
          // Mark fnScope self-referentially so nested blocks resolve `var` to this frame
          fnScope.fnScope = fnScope;
          if (callee.name) {
            fnScope.bindings.set(callee.name, { value: callee, constant: true });
          }
          for (let i = 0; i < callee.params.length; i++) {
            fnScope.bindings.set(callee.params[i], { value: args[i], constant: false });
          }
          try {
            evalStatements(callee.body, fnScope, state, true);
            return undefined;
          } catch (sig) {
            if (sig instanceof ReturnSignal) return sig.value;
            throw sig;
          }
        } finally {
          state.callDepth--;
        }
      }
      if (
        typeof callee === 'function' &&
        state.allowedNativeFns.has(callee as (...args: never[]) => unknown)
      ) {
        assertBoundedNativeArgs(args, state);
        return (callee as (...a: unknown[]) => unknown)(...args);
      }
      throw new Error('Blocked invocation of unapproved callee');
    }
  }
}

export interface SafeExpressionEnv {
  bindings: Record<string, unknown>;
  extraNativeFns: ((...args: never[]) => unknown)[];
}

export function evaluateSafeExpression(
  expr: string,
  env: SafeExpressionEnv,
  fallbackValue: unknown,
): unknown {
  const ast = compileSafeExpressionAst(expr);
  if (!ast) return fallbackValue;

  const rootScope: ScopeFrame = {
    parent: null,
    fnScope: null,
    bindings: new Map(),
  };
  rootScope.fnScope = rootScope;

  for (const [k, v] of Object.entries(env.bindings)) {
    rootScope.bindings.set(k, { value: v, constant: false });
  }

  const allowedNativeFns = new Set<(...args: never[]) => unknown>(
    SAFE_MATH_FNS as readonly ((...args: never[]) => unknown)[],
  );
  for (const fn of env.extraNativeFns) {
    allowedNativeFns.add(fn);
  }

  const state: EvalState = {
    steps: 0,
    callDepth: 0,
    allowedNativeFns,
  };

  try {
    const out = evalStatements(ast, rootScope, state, false);
    return out ?? fallbackValue;
  } catch (sig) {
    if (sig instanceof ReturnSignal) {
      return sig.value ?? fallbackValue;
    }
    return fallbackValue;
  }
}
