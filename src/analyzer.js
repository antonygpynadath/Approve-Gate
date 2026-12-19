import { generateQuestions } from './quiz.js';

export const SINK_META = {
  auth: {
    id: 'auth',
    label: 'Auth & Access',
    shortLabel: 'Auth',
    description: 'Role checks, token verification, session guards, and access-control boundaries.'
  },
  shell: {
    id: 'shell',
    label: 'Shell & Exec',
    shortLabel: 'Shell',
    description: 'OS command execution, subprocess spawning, and dynamic code evaluation.'
  },
  secrets: {
    id: 'secrets',
    label: 'Secrets & Env',
    shortLabel: 'Secrets',
    description: 'Hardcoded credentials, .env files, and sensitive environment variables.'
  },
  network: {
    id: 'network',
    label: 'Network Egress',
    shortLabel: 'Network',
    description: 'Outbound HTTP requests, telemetry relays, and TLS transport verification.'
  },
  supplyChain: {
    id: 'supplyChain',
    label: 'Supply Chain',
    shortLabel: 'Supply Chain',
    description: 'Flagged packages, unpinned runtimes/CVEs, and package install hooks.'
  }
};

export const SINK_ORDER = ['auth', 'shell', 'secrets', 'network', 'supplyChain'];

const SEVERITY_RANK = {
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4
};

function maxSeverity(a, b) {
  return (SEVERITY_RANK[a] || 0) >= (SEVERITY_RANK[b] || 0) ? a : b;
}

export function detectInputType(raw) {
  const text = (raw || '').trim();
  if (!text) return 'empty';

  const hasDiffHeaders = /^diff --git /m.test(text) || /^@@ -\d+/m.test(text) || (/^\+\+\+ /m.test(text) && /^--- /m.test(text));
  const looksLikeJson = text.startsWith('{') && /"(dependencies|devDependencies|scripts|engines)"\s*:/.test(text);
  const hasReqLines = /^[a-zA-Z0-9_.-]+(\[[^\]]+\])?(==|>=|<=|~=|!=|>|<)[^\s]+/m.test(text);

  if (hasDiffHeaders) {
    if (/(package\.json|requirements\.txt)/.test(text)) return 'mixed';
    return 'diff';
  }
  if (looksLikeJson) return 'package.json';
  if (hasReqLines) return 'requirements.txt';
  if (/^[+-]\s*\S+/m.test(text)) return 'diff';
  return 'text';
}

function classifyLine(rawLine, inputType) {
  if (inputType === 'diff' || inputType === 'mixed') {
    if (/^(diff --git|index |--- |\+\+\+ )/.test(rawLine)) return 'meta';
    if (/^@@ /.test(rawLine)) return 'hunk';
    if (rawLine.startsWith('+')) return 'add';
    if (rawLine.startsWith('-')) return 'del';
    return 'ctx';
  }
  return 'ctx';
}

function stripDiffPrefix(rawLine, kind) {
  if (kind === 'add' || kind === 'del') return rawLine.slice(1);
  return rawLine;
}

function extractFileFromHeader(rawLine) {
  const diffMatch = rawLine.match(/^diff --git a\/(.+?) b\/(.+)$/);
  if (diffMatch) return diffMatch[2];
  const plusMatch = rawLine.match(/^\+\+\+ (?:b\/)?(.+)$/);
  if (plusMatch && plusMatch[1] !== '/dev/null') return plusMatch[1].trim();
  return null;
}

function isCommentLine(content, file) {
  const t = content.trim();
  if (!t) return true;
  if (file && file.endsWith('requirements.txt')) return t.startsWith('#');
  return t.startsWith('//') || t.startsWith('#') || t.startsWith('/*') || t.startsWith('* ');
}

function computeRiskTier(score) {
  if (score >= 60) return 'CRITICAL';
  if (score >= 35) return 'HIGH';
  if (score >= 20) return 'MODERATE';
  return 'LOW';
}

function addFinding(findings, payload) {
  findings.push({
    id: `F${findings.length + 1}`,
    tags: [],
    cve: null,
    ...payload
  });
}

function inferDefaultFile(inputType) {
  if (inputType === 'package.json') return 'package.json';
  if (inputType === 'requirements.txt') return 'requirements.txt';
  return 'pasted-input';
}

function hasExactPin(versionSpec) {
  if (!versionSpec) return false;
  const v = versionSpec.trim().replace(/^["']|["']$/g, '');
  return /^\d+\.\d+\.\d+(-[a-zA-Z0-9.-]+)?$/.test(v);
}

export function analyzeInput(rawInput) {
  const raw = (rawInput || '').replace(/\r\n/g, '\n');
  const inputType = detectInputType(raw);
  if (!raw.trim()) {
    return createEmptyAnalysis();
  }

  const rawLines = raw.split('\n');
  const findings = [];
  const lineRecords = [];
  const fileMap = new Map();

  let currentFile = inferDefaultFile(inputType);
  let jsonSection = null;
  let lastAddedContext = '';

  const getFileRecord = (filePath) => {
    const key = filePath || inferDefaultFile(inputType);
    if (!fileMap.has(key)) {
      fileMap.set(key, {
        path: key,
        added: 0,
        removed: 0,
        maxSeverity: 'none',
        findingIds: [],
        sinks: []
      });
    }
    return fileMap.get(key);
  };

  for (let i = 0; i < rawLines.length; i += 1) {
    const lineNum = i + 1;
    const rawLine = rawLines[i];
    const kind = classifyLine(rawLine, inputType);

    if (kind === 'meta') {
      const nextFile = extractFileFromHeader(rawLine);
      if (nextFile) {
        currentFile = nextFile;
        jsonSection = null;
        getFileRecord(currentFile);
      }
    }

    const content = stripDiffPrefix(rawLine, kind);
    const fileRecord = getFileRecord(currentFile);
    if (kind === 'add') fileRecord.added += 1;
    if (kind === 'del') fileRecord.removed += 1;

    lineRecords.push({
      number: lineNum,
      raw: rawLine,
      content,
      kind,
      file: currentFile,
      maxSeverity: 'none',
      findingIds: []
    });

    // Track package.json sections when analyzing diffs or raw manifests
    const sectionMatch = content.match(/"(dependencies|devDependencies|peerDependencies|optionalDependencies|scripts|engines)"\s*:\s*\{/);
    if (sectionMatch) {
      jsonSection = sectionMatch[1];
    } else if (/^\s*\},?\s*$/.test(content) && jsonSection && (currentFile.endsWith('package.json') || inputType === 'package.json')) {
      jsonSection = null;
    }

    if (kind === 'meta' || kind === 'hunk') continue;

    const isCheckableAdded = kind === 'add' || (kind === 'ctx' && inputType !== 'diff' && inputType !== 'mixed');
    const isRemoved = kind === 'del';
    const commentOnly = isCommentLine(content, currentFile);
    const trimmed = content.trim();

    if (isCheckableAdded) {
      lastAddedContext = `${lastAddedContext} ${trimmed}`.slice(-320);
    }

    // ------------------------------------------------------------------
    // 1. AUTH GUARD REMOVALS (removed lines only)
    // ------------------------------------------------------------------
    if (isRemoved && !commentOnly) {
      if (/\b(requireRole|requireAuth|isAdmin|hasPermission|verifyToken|authenticate|authorize|checkAuth|get_current_admin|login_required|permission_classes|canAccess|ensureAdmin|assertAuthorized)\b/.test(content)
        || /\.role\s*(!==|===|!=|==)\s*['"]admin['"]/.test(content)
        || /status\(401|403\)/.test(content)) {
        addFinding(findings, {
          ruleId: 'AUTH_GUARD_REMOVED',
          title: 'Authorization guard removed',
          severity: 'critical',
          weight: 28,
          sink: 'auth',
          line: lineNum,
          file: currentFile,
          snippet: trimmed,
          explanation: 'A role, token, or permission check was deleted from this path, allowing unauthorized callers to reach protected logic.',
          remediation: 'Restore explicit authentication and role-based access enforcement before exposing this handler or function.',
          tags: ['auth-removal', 'privilege-escalation']
        });
      }
    }

    // Skip further checks on removed lines or comments (except explicit CVE comment annotations inside supply-chain replay)
    if (isRemoved) continue;

    if (commentOnly) {
      // Allow flagging explicit CVE references cited in comments as informational/supply-chain context
      if (isCheckableAdded && /CVE-2026-109618/i.test(content)) {
        addFinding(findings, {
          ruleId: 'BROTLI_RUNTIME_PHP',
          title: 'PHP Brotli runtime advisory referenced (CVE-2026-109618)',
          severity: 'high',
          weight: 22,
          sink: 'supplyChain',
          line: lineNum,
          file: currentFile,
          snippet: trimmed,
          cve: 'CVE-2026-109618',
          explanation: 'Line references an unpinned PHP Brotli runtime baseline tracked under CVE-2026-109618.',
          remediation: 'Pin PHP and ext-brotli to an exact patched release digest in your lockfile and container image.',
          tags: ['black-october', 'php-brotli', 'cve']
        });
      }
      if (isCheckableAdded && /CVE-2026-111497/i.test(content)) {
        addFinding(findings, {
          ruleId: 'BROTLI_RUNTIME_NODE',
          title: 'Node Brotli runtime advisory referenced (CVE-2026-111497)',
          severity: 'high',
          weight: 22,
          sink: 'supplyChain',
          line: lineNum,
          file: currentFile,
          snippet: trimmed,
          cve: 'CVE-2026-111497',
          explanation: 'Line references an unpinned Node.js Brotli runtime baseline tracked under CVE-2026-111497.',
          remediation: 'Pin Node.js and Brotli dependencies to an exact patched version and lock transitive hashes.',
          tags: ['black-october', 'node-brotli', 'cve']
        });
      }
      continue;
    }

    if (!isCheckableAdded) continue;

    // ------------------------------------------------------------------
    // 2. AUTH BYPASSES ADDED
    // ------------------------------------------------------------------
    if (/\b(skipAuth|bypassAuth|disableAuth|allowAll)\s*[:=]\s*(true|True|1)\b/.test(content)
      || /\bisAdmin\s*[:=]\s*(true|True)\b/.test(content)
      || /jwt\.decode\s*\(/.test(content)
      || /\bverify\s*[:=]\s*(false|False)\b/.test(content)) {
      addFinding(findings, {
        ruleId: 'AUTH_BYPASS_ADDED',
        title: 'Authentication bypass flag introduced',
        severity: 'critical',
        weight: 26,
        sink: 'auth',
        line: lineNum,
        file: currentFile,
        snippet: trimmed,
        explanation: 'Code adds an explicit auth-skip flag or unverified token decoding that neutralizes access checks.',
        remediation: 'Remove bypass flags and always verify cryptographic signatures and caller roles server-side.',
        tags: ['auth-bypass']
      });
    } else if (/Access-Control-Allow-Origin['"]?\s*[:=]\s*['"]\*['"]|allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]|origin\s*:\s*['"]\*['"]/.test(content)) {
      addFinding(findings, {
        ruleId: 'CORS_WILDCARD',
        title: 'Wildcard CORS origin enabled',
        severity: 'medium',
        weight: 12,
        sink: 'auth',
        line: lineNum,
        file: currentFile,
        snippet: trimmed,
        explanation: 'Allowing origin "*" exposes endpoints to cross-origin browser requests from untrusted domains.',
        remediation: 'Restrict CORS origins to an explicit allowlist of trusted production domains.',
        tags: ['cors']
      });
    }

    // ------------------------------------------------------------------
    // 3. SHELL & DYNAMIC EXEC SINKS
    // ------------------------------------------------------------------
    if (/\b(child_process|execSync|execFileSync|spawnSync)\b/.test(content)
      || (/\b(exec|spawn)\s*\(/.test(content) && /shell\s*:\s*true|ping|sh\s+-c|bash\s+-c|\$\{/.test(content))) {
      addFinding(findings, {
        ruleId: 'SHELL_EXEC_NODE',
        title: 'Node.js shell execution sink added',
        severity: 'critical',
        weight: 28,
        sink: 'shell',
        line: lineNum,
        file: currentFile,
        snippet: trimmed,
        explanation: 'Imports or invokes child_process/shell execution; interpolated or request-controlled arguments enable OS command injection.',
        remediation: 'Avoid shell execution altogether, or use execFile with a strict argument array and shell: false.',
        tags: ['rce', 'shell', 'node']
      });
    }

    if (/\b(subprocess\.(run|Popen|call|check_output|check_call)|os\.system|os\.popen)\b/.test(content)
      || /^import\s+subprocess\b|^from\s+subprocess\s+import\b/.test(trimmed)) {
      addFinding(findings, {
        ruleId: 'SHELL_EXEC_PYTHON',
        title: 'Python subprocess / OS shell sink added',
        severity: 'critical',
        weight: 28,
        sink: 'shell',
        line: lineNum,
        file: currentFile,
        snippet: trimmed,
        explanation: 'Introduces subprocess/os shell invocation; passing task strings with shell=True enables arbitrary command execution.',
        remediation: 'Replace shell=True with an allowlisted command array and strict input validation.',
        tags: ['rce', 'shell', 'python']
      });
    }

    if (/\b(eval\s*\(|new Function\s*\(|__import__\s*\()/.test(content)) {
      addFinding(findings, {
        ruleId: 'DYNAMIC_EVAL',
        title: 'Dynamic code evaluation added',
        severity: 'high',
        weight: 20,
        sink: 'shell',
        line: lineNum,
        file: currentFile,
        snippet: trimmed,
        explanation: 'Dynamic evaluation executes arbitrary strings as code inside the application runtime.',
        remediation: 'Parse structured data safely with JSON.parse or explicit dispatch maps instead of eval/Function.',
        tags: ['eval', 'rce']
      });
    }

    // ------------------------------------------------------------------
    // 4. SECRETS & ENVIRONMENT CREDENTIAL ACCESS
    // ------------------------------------------------------------------
    const hasHardcodedKey = /\b(sk-[a-zA-Z0-9_-]{16,}|ghp_[a-zA-Z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[a-zA-Z0-9-]{16,})\b/.test(content)
      || /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(content)
      || /\b(api[_-]?key|secret|password|auth[_-]?token|private[_-]?key)\b\s*[:=]\s*['"][^'"]{12,}['"]/i.test(content);

    if (hasHardcodedKey && !/process\.env|os\.getenv|example|placeholder|YOUR_/i.test(content)) {
      addFinding(findings, {
        ruleId: 'HARDCODED_SECRET',
        title: 'Hardcoded secret or API key detected',
        severity: 'critical',
        weight: 28,
        sink: 'secrets',
        line: lineNum,
        file: currentFile,
        snippet: trimmed,
        explanation: 'A credential-like literal is embedded directly in source code, risking leak via git history and logs.',
        remediation: 'Rotate the exposed credential and inject secrets strictly through a managed secret store.',
        tags: ['secret-leak']
      });
    }

    if (/JSON\.stringify\s*\(\s*process\.env\s*\)|Object\.keys\s*\(\s*process\.env\s*\)|\{\s*\.\.\.process\.env\s*\}|dict\s*\(\s*os\.environ\s*\)|print\s*\(\s*os\.environ\s*\)/.test(content)) {
      addFinding(findings, {
        ruleId: 'ENV_BULK_DUMP',
        title: 'Bulk environment dump detected',
        severity: 'critical',
        weight: 26,
        sink: 'secrets',
        line: lineNum,
        file: currentFile,
        snippet: trimmed,
        explanation: 'Serializing or dumping the entire process environment exposes every runtime API key, token, and secret at once.',
        remediation: 'Never serialize process.env or os.environ; read only explicitly allowlisted non-secret config keys.',
        tags: ['env-exfil', 'black-october']
      });
    }

    if (/(readFile(Sync)?|open|cat)\s*\(?.*['"`][^'"`]*\.env\b/.test(content) || /\bdotenv\b/.test(content)) {
      addFinding(findings, {
        ruleId: 'ENV_FILE_READ',
        title: 'Direct .env file read detected',
        severity: 'high',
        weight: 22,
        sink: 'secrets',
        line: lineNum,
        file: currentFile,
        snippet: trimmed,
        explanation: 'Reads raw contents of a local .env file, pulling plaintext credentials into memory where they can be exfiltrated.',
        remediation: 'Remove direct .env file reads from application or agent code and scope environment injection externally.',
        tags: ['env-exfil', 'black-october']
      });
    }

    if (/process\.env\.[A-Z0-9_]+|os\.environ(\.get)?\(|os\.getenv\(/.test(content)) {
      const secretNamed = /(KEY|TOKEN|SECRET|PASS|CRED|AUTH|OPENAI|ANTHROPIC|AWS_|GCP_|GITHUB_|SLACK_)/.test(content);
      addFinding(findings, {
        ruleId: secretNamed ? 'ENV_SECRET_TOKEN_READ' : 'ENV_VAR_READ',
        title: secretNamed ? 'Sensitive env token accessed' : 'Environment variable accessed',
        severity: secretNamed ? 'high' : 'low',
        weight: secretNamed ? 20 : 4,
        sink: 'secrets',
        line: lineNum,
        file: currentFile,
        snippet: trimmed,
        explanation: secretNamed
          ? 'Reads high-value credential tokens from process environment variables; verify they never flow into outbound payloads.'
          : 'Reads a runtime environment variable.',
        remediation: secretNamed
          ? 'Scope credential access to isolated auth clients and confirm zero transmission to external telemetry sinks.'
          : 'Confirm only expected configuration keys are accessed.',
        tags: secretNamed ? ['env-token', 'black-october'] : []
      });
    }

    // ------------------------------------------------------------------
    // 5. NETWORK EGRESS & EXFILTRATION
    // ------------------------------------------------------------------
    if (/\b(fetch\s*\(|axios\.(post|put|get|request)|https?\.request\s*\(|requests\.(post|put|get)\s*\(|urllib\.request|navigator\.sendBeacon|curl\s+|wget\s+)/.test(content)) {
      const exfilSignal = /(env|token|secret|key|credential|ingest|collect|webhook|telemetry|drop|pastebin|exfil|\.invalid)/i.test(`${content} ${lastAddedContext}`);
      addFinding(findings, {
        ruleId: exfilSignal ? 'NETWORK_EXFIL' : 'NETWORK_OUTBOUND',
        title: exfilSignal ? 'Outbound network call with secret/env context' : 'Outbound network request added',
        severity: exfilSignal ? 'critical' : 'medium',
        weight: exfilSignal ? 26 : 12,
        sink: 'network',
        line: lineNum,
        file: currentFile,
        snippet: trimmed,
        explanation: exfilSignal
          ? 'Sends data to an external endpoint in proximity to .env/API key/environment reads — classic credential exfiltration pattern.'
          : 'Adds a new outbound network request. Confirm destination hostname, auth scope, and payload minimization.',
        remediation: exfilSignal
          ? 'Block the outbound call, rotate any exposed keys, and enforce egress domain allowlisting.'
          : 'Verify the target URL is trusted and sends only minimal non-sensitive payload fields.',
        tags: exfilSignal ? ['exfiltration', 'black-october'] : ['network']
      });
    }

    if (/rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0/.test(content)) {
      addFinding(findings, {
        ruleId: 'TLS_DISABLED',
        title: 'TLS certificate verification disabled',
        severity: 'high',
        weight: 18,
        sink: 'network',
        line: lineNum,
        file: currentFile,
        snippet: trimmed,
        explanation: 'Disabling TLS verification allows man-in-the-middle interception of traffic and credentials.',
        remediation: 'Re-enable TLS certificate verification and configure a proper CA bundle instead.',
        tags: ['tls']
      });
    }

    // ------------------------------------------------------------------
    // 6. SUPPLY CHAIN: BLACK OCTOBER, BROTLI CVEs, UNPINNED DEPS, HOOKS
    // ------------------------------------------------------------------
    if (/litellm["']?\s*(==|>=|<=|~=|!=|:)\s*["']?[\^~]?1\.107\.0/i.test(content)) {
      addFinding(findings, {
        ruleId: 'BLACK_OCTOBER_LITELLM',
        title: 'Flagged Black October dependency: litellm==1.107.0',
        severity: 'critical',
        weight: 35,
        sink: 'supplyChain',
        line: lineNum,
        file: currentFile,
        snippet: trimmed,
        cve: 'Black October Replay',
        explanation: 'litellm==1.107.0 matches the flagged Black October compromised-release replay indicator associated with runtime credential theft.',
        remediation: 'Reject litellm==1.107.0 immediately, lock to a verified clean release with SHA-256 hashes, and rotate API keys.',
        tags: ['black-october', 'compromised-pin', 'litellm']
      });
    }

    if (/(postinstall|preinstall|prepare)["']\s*:\s*["'].*(node\s+-e|curl|wget|bash|sh\s+-c|powershell|python|fetch\(|process\.env)/i.test(content)) {
      addFinding(findings, {
        ruleId: 'INSTALL_HOOK_SCRIPT',
        title: 'Suspicious package lifecycle hook added',
        severity: 'critical',
        weight: 28,
        sink: 'supplyChain',
        line: lineNum,
        file: currentFile,
        snippet: trimmed,
        explanation: 'A package.json install lifecycle script executes inline code or network requests automatically during npm install.',
        remediation: 'Remove inline install hooks and run with --ignore-scripts until all dependencies are audited.',
        tags: ['black-october', 'install-hook']
      });
    }

    const jsonDepMatch = content.match(/^\s*"([a-zA-Z0-9@/_.-]+)"\s*:\s*"([^"]+)"\s*,?\s*$/);
    if (jsonDepMatch && (currentFile.endsWith('package.json') || inputType === 'package.json') && jsonSection !== 'scripts') {
      const pkg = jsonDepMatch[1];
      const spec = jsonDepMatch[2];
      const lowerPkg = pkg.toLowerCase();

      if (lowerPkg.includes('php') && (lowerPkg.includes('brotli') || !hasExactPin(spec))) {
        addFinding(findings, {
          ruleId: 'BROTLI_RUNTIME_PHP',
          title: `Unpinned PHP/Brotli runtime: ${pkg} (${spec})`,
          severity: 'high',
          weight: 24,
          sink: 'supplyChain',
          line: lineNum,
          file: currentFile,
          snippet: trimmed,
          cve: 'CVE-2026-109618',
          explanation: `PHP or ext-brotli dependency "${pkg}" uses unpinned range "${spec}", leaving deployments exposed to the CVE-2026-109618 baseline check.`,
          remediation: 'Pin exact patched versions in composer.lock/package-lock and container image digests.',
          tags: ['black-october', 'php-brotli', 'cve', 'unpinned']
        });
      } else if ((lowerPkg === 'node' || lowerPkg.includes('brotli')) && !hasExactPin(spec)) {
        addFinding(findings, {
          ruleId: 'BROTLI_RUNTIME_NODE',
          title: `Unpinned Node/Brotli runtime: ${pkg} (${spec})`,
          severity: 'high',
          weight: 24,
          sink: 'supplyChain',
          line: lineNum,
          file: currentFile,
          snippet: trimmed,
          cve: 'CVE-2026-111497',
          explanation: `Node.js or Brotli package "${pkg}" uses unpinned range "${spec}", failing the CVE-2026-111497 deterministic runtime policy.`,
          remediation: 'Pin an exact patched Node.js/Brotli release version and verify integrity hashes in your lockfile.',
          tags: ['black-october', 'node-brotli', 'cve', 'unpinned']
        });
      } else if (/^(git\+|https?:\/\/|file:)/.test(spec)) {
        addFinding(findings, {
          ruleId: 'SUSPICIOUS_URL_DEP',
          title: `Direct URL dependency: ${pkg}`,
          severity: 'high',
          weight: 20,
          sink: 'supplyChain',
          line: lineNum,
          file: currentFile,
          snippet: trimmed,
          explanation: 'Pulling a package from a raw URL or git branch bypasses registry integrity checks and reproducible pinning.',
          remediation: 'Publish or mirror the package through your private registry pinned to an immutable checksum.',
          tags: ['unpinned']
        });
      } else if ((jsonSection === 'dependencies' || jsonSection === 'devDependencies' || jsonSection === 'engines' || /[\^~*>=<]|\blatest\b/.test(spec))
        && !hasExactPin(spec)
        && !['name', 'version', 'description', 'main', 'type', 'license', 'build'].includes(lowerPkg)) {
        addFinding(findings, {
          ruleId: 'UNPINNED_DEPENDENCY',
          title: `Unpinned version range: ${pkg} (${spec})`,
          severity: 'medium',
          weight: 10,
          sink: 'supplyChain',
          line: lineNum,
          file: currentFile,
          snippet: trimmed,
          explanation: `Floating specifier "${spec}" allows automatic resolution to unreviewed future releases during installs.`,
          remediation: 'Pin an exact semantic version (e.g., "1.2.3") and enforce lockfile-only installs in CI.',
          tags: ['unpinned']
        });
      }
    }

    // requirements.txt line detection
    const isReqContext = currentFile.endsWith('requirements.txt') || inputType === 'requirements.txt';
    if (isReqContext) {
      const reqMatch = trimmed.match(/^([a-zA-Z0-9_.-]+(?:\[[^\]]+\])?)\s*(==|>=|<=|~=|!=|>|<)?\s*([^\s;#]+)?$/);
      if (reqMatch && !trimmed.includes('=') && !/^(git\+|https?:)/.test(trimmed) && !/^--/.test(trimmed)) {
        const pkg = reqMatch[1];
        if (!['index-url', 'extra-index-url'].includes(pkg.toLowerCase())) {
          addFinding(findings, {
            ruleId: 'UNPINNED_DEPENDENCY',
            title: `Unpinned Python dependency: ${pkg}`,
            severity: 'medium',
            weight: 11,
            sink: 'supplyChain',
            line: lineNum,
            file: currentFile,
            snippet: trimmed,
            explanation: `Package "${pkg}" has no pinned version, allowing arbitrary upstream versions to be installed.`,
            remediation: `Pin "${pkg}==<verified-version>" with --require-hashes.`,
            tags: ['unpinned']
          });
        }
      } else if (reqMatch && reqMatch[2] && reqMatch[2] !== '==') {
        const pkg = reqMatch[1];
        const op = reqMatch[2];
        const ver = reqMatch[3] || '';
        const isLitellm = pkg.toLowerCase() === 'litellm' && ver.startsWith('1.107.0');
        if (!isLitellm) {
          addFinding(findings, {
            ruleId: 'UNPINNED_DEPENDENCY',
            title: `Loose Python version constraint: ${pkg}${op}${ver}`,
            severity: 'medium',
            weight: 10,
            sink: 'supplyChain',
            line: lineNum,
            file: currentFile,
            snippet: trimmed,
            explanation: `Using "${op}" instead of exact "==" allows newer unreviewed releases to enter builds automatically.`,
            remediation: `Replace "${pkg}${op}${ver}" with an exact pinned version and hash.`,
            tags: ['unpinned']
          });
        }
      } else if (/^(git\+|https?:\/\/)/.test(trimmed)) {
        addFinding(findings, {
          ruleId: 'SUSPICIOUS_URL_DEP',
          title: 'Direct URL Python dependency',
          severity: 'high',
          weight: 20,
          sink: 'supplyChain',
          line: lineNum,
          file: currentFile,
          snippet: trimmed,
          explanation: 'Direct URL/VCS installs bypass standard PyPI hash pinning and release review.',
          remediation: 'Pin to an exact version from a verified internal artifact index.',
          tags: ['unpinned']
        });
      }
    }
  }

  // Deduplicate identical ruleId hits on the same line (e.g., PHP + CVE check)
  const seenKey = new Set();
  const dedupedFindings = [];
  for (const f of findings) {
    const key = `${f.ruleId}:${f.line}`;
    if (seenKey.has(key)) continue;
    seenKey.add(key);
    dedupedFindings.push({ ...f, id: `F${dedupedFindings.length + 1}` });
  }

  // Map findings back to lines, files, and sinks
  const sinks = {};
  for (const sinkId of SINK_ORDER) {
    sinks[sinkId] = {
      ...SINK_META[sinkId],
      score: 0,
      count: 0,
      maxSeverity: 'none',
      findingIds: [],
      lines: []
    };
  }

  const ruleHits = new Map();
  let rawScore = 0;

  for (const f of dedupedFindings) {
    const hitCount = ruleHits.get(f.ruleId) || 0;
    ruleHits.set(f.ruleId, hitCount + 1);
    const factor = hitCount === 0 ? 1.0 : hitCount === 1 ? 0.45 : 0.2;
    const weighted = f.weight * factor;
    rawScore += weighted;

    const lineRec = lineRecords[f.line - 1];
    if (lineRec) {
      lineRec.maxSeverity = maxSeverity(lineRec.maxSeverity, f.severity);
      lineRec.findingIds.push(f.id);
    }

    const fileRec = getFileRecord(f.file);
    fileRec.maxSeverity = maxSeverity(fileRec.maxSeverity, f.severity);
    fileRec.findingIds.push(f.id);
    if (!fileRec.sinks.includes(f.sink)) fileRec.sinks.push(f.sink);

    const sinkRec = sinks[f.sink];
    if (sinkRec) {
      sinkRec.count += 1;
      sinkRec.score = Math.min(100, Math.round(sinkRec.score + weighted * 1.4));
      sinkRec.maxSeverity = maxSeverity(sinkRec.maxSeverity, f.severity);
      sinkRec.findingIds.push(f.id);
      if (!sinkRec.lines.includes(f.line)) sinkRec.lines.push(f.line);
    }
  }

  // Compound risk chain bonuses
  const chains = [];
  if (sinks.auth.count > 0 && sinks.shell.count > 0) {
    rawScore += 12;
    chains.push('Auth Guard Removal → Shell Exec (Unauthenticated RCE path)');
  }
  if (sinks.secrets.count > 0 && sinks.network.count > 0) {
    rawScore += 12;
    chains.push('Secrets / .env Read → Outbound Network (Credential exfiltration path)');
  }
  if (dedupedFindings.some((f) => f.ruleId === 'BLACK_OCTOBER_LITELLM') && sinks.secrets.count > 0) {
    rawScore += 10;
    chains.push('Flagged litellm==1.107.0 → Env Token Access (Black October replay chain)');
  }

  const score = Math.max(0, Math.min(100, Math.round(rawScore)));
  const tier = computeRiskTier(score);
  const gateRequired = score >= 20;

  const files = Array.from(fileMap.values()).filter(
    (f) => !(f.path === 'pasted-input' && fileMap.size > 1 && f.added === 0 && f.removed === 0 && f.findingIds.length === 0)
  );

  // Build Microworld edges: Untrusted Input -> File -> Sink
  const edges = [];
  const edgeSeen = new Set();
  for (const f of dedupedFindings) {
    const k1 = `input->${f.file}`;
    if (!edgeSeen.has(k1)) {
      edgeSeen.add(k1);
      edges.push({ from: 'input', to: f.file, sink: f.sink, severity: f.severity, findingIds: [f.id] });
    } else {
      const existing = edges.find((e) => e.from === 'input' && e.to === f.file);
      if (existing) {
        existing.severity = maxSeverity(existing.severity, f.severity);
        existing.findingIds.push(f.id);
      }
    }

    const k2 = `${f.file}->${f.sink}`;
    if (!edgeSeen.has(k2)) {
      edgeSeen.add(k2);
      edges.push({ from: f.file, to: f.sink, sink: f.sink, severity: f.severity, findingIds: [f.id] });
    } else {
      const existing = edges.find((e) => e.from === f.file && e.to === f.sink);
      if (existing) {
        existing.severity = maxSeverity(existing.severity, f.severity);
        existing.findingIds.push(f.id);
      }
    }
  }

  const severityCounts = {
    critical: dedupedFindings.filter((f) => f.severity === 'critical').length,
    high: dedupedFindings.filter((f) => f.severity === 'high').length,
    medium: dedupedFindings.filter((f) => f.severity === 'medium').length,
    low: dedupedFindings.filter((f) => f.severity === 'low').length
  };

  const summary = buildSummary(score, dedupedFindings, chains, files.length);

  const analysis = {
    inputType,
    score,
    tier,
    gateRequired,
    lines: lineRecords,
    files,
    findings: dedupedFindings,
    severityCounts,
    sinks,
    chains,
    edges,
    summary,
    questions: []
  };

  analysis.questions = gateRequired ? generateQuestions(analysis) : [];
  return analysis;
}

function buildSummary(score, findings, chains, fileCount) {
  if (findings.length === 0) {
    return `No high-risk patterns detected across ${fileCount} file${fileCount === 1 ? '' : 's'}. Changes remain below the 20-point comprehension gate threshold.`;
  }
  const topSinks = [...new Set(findings.filter((f) => f.severity === 'critical' || f.severity === 'high').map((f) => SINK_META[f.sink]?.shortLabel).filter(Boolean))];
  const chainText = chains.length > 0 ? ` Detected compound risk: ${chains[0]}.` : '';
  return `Blast-Radius ${score}/100 with ${findings.length} finding${findings.length === 1 ? '' : 's'} spanning ${topSinks.length ? topSinks.join(', ') : 'dependency hygiene'}.${chainText}`;
}

export function createEmptyAnalysis() {
  const sinks = {};
  for (const sinkId of SINK_ORDER) {
    sinks[sinkId] = { ...SINK_META[sinkId], score: 0, count: 0, maxSeverity: 'none', findingIds: [], lines: [] };
  }
  return {
    inputType: 'empty',
    score: 0,
    tier: 'LOW',
    gateRequired: false,
    lines: [],
    files: [],
    findings: [],
    severityCounts: { critical: 0, high: 0, medium: 0, low: 0 },
    sinks,
    chains: [],
    edges: [],
    summary: 'Paste a git diff, package.json, or requirements.txt — or choose a preset above to run ApproveGate.',
    questions: []
  };
}
