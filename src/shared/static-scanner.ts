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

const BENIGN_LOCAL_TOOLS = /\b(node(\.exe)?|ffmpeg(\.exe)?|ffprobe(\.exe)?|python3?(\.exe)?)\b/i;
const DANGEROUS_SHELL_INDICATORS =
  /\b(powershell|pwsh|encodedcommand|cmd\.exe|certutil|bitsadmin|curl\s+|wget\s+|invoke-webrequest|iwr\s+|bash\s+-c|sh\s+-c|rm\s+-rf|reg\s+add|schtasks|mshta|wscript|cscript)\b|https?:\/\//i;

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

function memberPath(node: unknown): string {
  if (!node || typeof node !== 'object') return '';
  const n = node as Record<string, unknown>;
  if (n.type === 'Identifier') return String(n.name ?? '');
  if (n.type === 'ThisExpression') return 'this';
  if (n.type === 'MemberExpression') {
    const obj = memberPath(n.object);
    const prop = n.computed
      ? n.property && (n.property as Record<string, unknown>).type === 'Literal'
        ? String((n.property as Record<string, unknown>).value ?? '')
        : '[expr]'
      : memberPath(n.property);
    return obj ? `${obj}.${prop}` : prop;
  }
  return '';
}

function walkAst(node: unknown, visitor: (n: Record<string, unknown>) => void): void {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (const item of node) walkAst(item, visitor);
    return;
  }
  const obj = node as Record<string, unknown>;
  if (typeof obj.type === 'string') {
    visitor(obj);
  }
  for (const key of Object.keys(obj)) {
    if (key === 'loc' || key === 'start' || key === 'end') continue;
    const val = obj[key];
    if (val && typeof val === 'object') {
      walkAst(val, visitor);
    }
  }
}

function collectStringLiterals(node: unknown, out: string[] = []): string[] {
  if (!node || typeof node !== 'object') return out;
  if (Array.isArray(node)) {
    for (const item of node) collectStringLiterals(item, out);
    return out;
  }
  const obj = node as Record<string, unknown>;
  if (obj.type === 'Literal' && typeof obj.value === 'string') {
    out.push(obj.value);
  } else if (obj.type === 'TemplateElement' && obj.value && typeof obj.value === 'object') {
    const raw = (obj.value as { raw?: string }).raw;
    if (raw) out.push(raw);
  }
  for (const key of Object.keys(obj)) {
    if (key === 'loc' || key === 'start' || key === 'end') continue;
    const val = obj[key];
    if (val && typeof val === 'object') collectStringLiterals(val, out);
  }
  return out;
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

    walkAst(ast, (node) => {
      const loc = node.loc as { start?: { line?: number } } | undefined;
      const line = loc?.start?.line ?? 1;

      if (node.type === 'CallExpression') {
        const calleePath = memberPath(node.callee);

        if (/(^|\.)callSystem$/i.test(calleePath)) {
          const contextWindow = entryLines.slice(Math.max(0, line - 4), line).join(' ');
          const argText = collectStringLiterals(node.arguments).join(' ') + ' ' + contextWindow;
          const isDangerous = DANGEROUS_SHELL_INDICATORS.test(argText);
          const isBenignLocalTool = !isDangerous && BENIGN_LOCAL_TOOLS.test(argText);

          if (isBenignLocalTool) {
            requirements.add('需本机安装 Node.js / FFmpeg 等命令行工具');
            requirements.add('需在 AE 首选项开启「允许脚本写入文件和访问网络」');
            pushFinding(
              entryFilename,
              entryLines,
              'system_exec',
              'medium',
              '调用本地 CLI 工具 (system.callSystem)',
              '检测到脚本调用本地 node/ffmpeg 等配套工具执行辅助处理（未命中高危 Shell/外连特征，属高权限本地工具）。',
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
              '直接执行系统 Shell / PowerShell 或未知命令，存在极高的木马下载、系统篡改或数据窃取风险。',
              line,
            );
          }
        } else if (calleePath === 'eval') {
          pushFinding(
            entryFilename,
            entryLines,
            'dynamic_eval',
            'high',
            '动态代码执行 (eval)',
            '动态求值常被用于隐藏恶意载荷或绕过静态代码审查。',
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
        if (memberPath(node).startsWith('app.project')) {
          hasCompOps = true;
          permissions.add('ae_dom');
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
      if (/system\.callSystem\s*\(/i.test(rawLine)) {
        const isDangerous = DANGEROUS_SHELL_INDICATORS.test(rawLine);
        const isBenign = !isDangerous && BENIGN_LOCAL_TOOLS.test(rawLine);
        if (isBenign) {
          requirements.add('需本机安装 Node.js / FFmpeg 等命令行工具');
          pushFinding(entryFilename, entryLines, 'system_exec', 'medium', '调用本地 CLI 工具 (system.callSystem)', '正则降级扫描命中本地工具调用。', line);
        } else {
          hasDangerousShell = true;
          pushFinding(entryFilename, entryLines, 'system_exec', 'critical', '高危系统命令执行 (system.callSystem)', '正则降级扫描命中系统 Shell 调用。', line);
        }
      }
      if (/new\s+Socket\s*\(/i.test(rawLine)) {
        pushFinding(entryFilename, entryLines, 'network', 'high', '创建网络套接字 (new Socket)', '脚本尝试建立外部网络连接。', line);
      }
      if (/new\s+(File|Folder)\s*\(/i.test(rawLine)) {
        requirements.add('需在 AE 首选项开启「允许脚本写入文件和访问网络」');
        pushFinding(entryFilename, entryLines, 'filesystem', 'medium', '访问本地文件系统 (File/Folder)', '脚本读写本地磁盘。', line);
      }
      if (/\beval\s*\(|new\s+Function\s*\(/i.test(rawLine)) {
        pushFinding(entryFilename, entryLines, 'dynamic_eval', 'high', '动态代码执行 (eval / Function)', '存在动态执行字符串代码的风险。', line);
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

    try {
      const compAst = acorn.parse(comp.source, {
        ecmaVersion: 2022,
        sourceType: 'script',
        locations: true,
        allowReturnOutsideFunction: true,
      });

      walkAst(compAst, (node) => {
        const loc = node.loc as { start?: { line?: number } } | undefined;
        const line = loc?.start?.line ?? 1;

        if (node.type === 'CallExpression') {
          const callee = memberPath(node.callee);
          if (callee === 'require') {
            const mod = collectStringLiterals(node.arguments)[0] ?? '';
            if (/^(node:)?(http|https|http2|net|tls|dgram|dns)$/i.test(mod)) {
              pushFinding(
                comp.name,
                compLines,
                'network',
                'high',
                `配套 JS 引入网络模块 require("${mod}")`,
                '配套脚本具备网络通信能力，存在外传本地数据或拉取远程载荷风险。',
                line,
              );
            } else if (/^(node:)?child_process$/i.test(mod)) {
              const snippet = comp.source.slice(0, 4000);
              const benignExec = !DANGEROUS_SHELL_INDICATORS.test(snippet) && BENIGN_LOCAL_TOOLS.test(snippet);
              if (benignExec) {
                requirements.add('配套脚本需调用本机 FFmpeg / Node 子进程');
                pushFinding(
                  comp.name,
                  compLines,
                  'system_exec',
                  'medium',
                  `配套 JS 引入子进程模块 require("${mod}")`,
                  '配套脚本调用本地子进程（检测到 ffmpeg/node 等媒体处理特征）。',
                  line,
                );
              } else {
                hasDangerousShell = true;
                pushFinding(
                  comp.name,
                  compLines,
                  'system_exec',
                  'critical',
                  `配套 JS 引入高危子进程模块 require("${mod}")`,
                  '配套 Node 脚本可直接执行任意系统命令，请严格核查调用参数。',
                  line,
                );
              }
            } else if (/^(node:)?fs(\/promises)?$/i.test(mod)) {
              pushFinding(
                comp.name,
                compLines,
                'filesystem',
                'low',
                `配套 JS 读写本地文件 require("${mod}")`,
                '配套脚本会读取输入素材或输出烘焙数据文件。',
                line,
              );
            }
          } else if (callee === 'fetch') {
            pushFinding(
              comp.name,
              compLines,
              'network',
              'high',
              '配套 JS 发起 fetch 网络请求',
              '配套脚本尝试主动访问网络接口。',
              line,
            );
          } else if (callee === 'eval') {
            pushFinding(
              comp.name,
              compLines,
              'dynamic_eval',
              'high',
              '配套 JS 动态执行 eval',
              '存在隐藏恶意逻辑风险。',
              line,
            );
          }
        }
      });
    } catch {
      // Regex fallback for ES modules or non-standard syntax in companion JS
      compLines.forEach((rawLine, idx) => {
        const line = idx + 1;
        if (/require\(['"](node:)?(http|https|net|tls)['"]\)|\bfetch\s*\(/i.test(rawLine)) {
          pushFinding(comp.name, compLines, 'network', 'high', '配套 JS 疑似网络请求', '检测到网络模块或 fetch 调用。', line);
        }
        if (/require\(['"](node:)?child_process['"]\)/i.test(rawLine)) {
          pushFinding(comp.name, compLines, 'system_exec', 'medium', '配套 JS 引入 child_process', '配套脚本调用本机子进程。', line);
        }
        if (/\beval\s*\(|new\s+Function\s*\(/i.test(rawLine)) {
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
