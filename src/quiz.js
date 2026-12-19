function hashString(str) {
  let hash = 2166136261;
  for (let i = 0; i < str.length; i += 1) {
    hash ^= str.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
}

function makeQuestion({ id, badge, prompt, correct, distractors, explanation, linkedLine, sink }) {
  const uniqueDistractors = [];
  for (const d of distractors) {
    if (d && d !== correct && !uniqueDistractors.includes(d)) {
      uniqueDistractors.push(d);
    }
    if (uniqueDistractors.length === 3) break;
  }

  const rawOptions = [correct, ...uniqueDistractors];
  const seed = hashString(`${id}:${prompt}:${correct}`);

  // Deterministic Fisher-Yates shuffle so options don't jump on re-render
  const indexed = rawOptions.map((text, idx) => ({ text, isCorrect: idx === 0 }));
  for (let i = indexed.length - 1; i > 0; i -= 1) {
    const j = (seed + i * 2654435761) % (i + 1);
    const tmp = indexed[i];
    indexed[i] = indexed[j];
    indexed[j] = tmp;
  }

  const correctIndex = indexed.findIndex((o) => o.isCorrect);
  return {
    id,
    badge,
    prompt,
    options: indexed.map((o) => o.text),
    correctIndex,
    explanation,
    linkedLine: linkedLine || null,
    sink: sink || null
  };
}

function extractGuardName(snippet) {
  const match = snippet.match(/\b(requireRole|requireAuth|isAdmin|hasPermission|verifyToken|authenticate|authorize|checkAuth|get_current_admin|login_required|permission_classes|canAccess)\b/);
  return match ? match[1] : 'role/auth check';
}

function extractShellName(snippet) {
  const match = snippet.match(/\b(execSync|execFileSync|spawnSync|child_process|subprocess\.\w+|os\.system|os\.popen|eval|new Function)\b/);
  return match ? match[1] : 'shell execution';
}

export function generateQuestions(analysis) {
  const { findings, sinks, files } = analysis;
  if (!findings || findings.length === 0) return [];

  const candidates = [];
  const usedTopics = new Set();

  const litellmFinding = findings.find((f) => f.ruleId === 'BLACK_OCTOBER_LITELLM');
  const phpBrotli = findings.find((f) => f.ruleId === 'BROTLI_RUNTIME_PHP');
  const nodeBrotli = findings.find((f) => f.ruleId === 'BROTLI_RUNTIME_NODE');
  const installHook = findings.find((f) => f.ruleId === 'INSTALL_HOOK_SCRIPT');
  const authRemoved = findings.find((f) => f.ruleId === 'AUTH_GUARD_REMOVED');
  const authBypass = findings.find((f) => f.ruleId === 'AUTH_BYPASS_ADDED');
  const shellFinding = findings.find((f) => f.sink === 'shell');
  const secretDumpOrFile = findings.find((f) => f.ruleId === 'ENV_BULK_DUMP' || f.ruleId === 'ENV_FILE_READ');
  const envTokenRead = findings.find((f) => f.ruleId === 'ENV_SECRET_TOKEN_READ');
  const hardcodedSecret = findings.find((f) => f.ruleId === 'HARDCODED_SECRET');
  const netExfil = findings.find((f) => f.ruleId === 'NETWORK_EXFIL');
  const tlsDisabled = findings.find((f) => f.ruleId === 'TLS_DISABLED');
  const unpinnedDep = findings.find((f) => f.ruleId === 'UNPINNED_DEPENDENCY' || f.ruleId === 'SUSPICIOUS_URL_DEP');

  // 1. Black October litellm pin
  if (litellmFinding) {
    usedTopics.add('litellm');
    candidates.push(makeQuestion({
      id: `q-litellm-L${litellmFinding.line}`,
      badge: 'SUPPLY CHAIN',
      prompt: `On line L${litellmFinding.line} (${litellmFinding.file}), why is adding \`litellm==1.107.0\` blocked?`,
      correct: 'It matches the flagged Black October supply-chain replay indicator tied to runtime credential theft.',
      distractors: [
        'It only breaks dark-mode CSS contrast in browser bundles.',
        'Python forbids exact == pins inside requirements.txt.',
        'It reduces build caching speed without any security impact.'
      ],
      explanation: 'Reject litellm==1.107.0, pin a verified clean release with hashes, and rotate any exposed tokens.',
      linkedLine: litellmFinding.line,
      sink: 'supplyChain'
    }));
  }

  // 2. CVE-2026-109618 & CVE-2026-111497 unpinned Brotli runtimes
  if (phpBrotli || nodeBrotli) {
    usedTopics.add('cve-brotli');
    const cveList = [
      phpBrotli ? 'PHP Brotli (CVE-2026-109618)' : null,
      nodeBrotli ? 'Node Brotli (CVE-2026-111497)' : null
    ].filter(Boolean).join(' and ');
    const targetFinding = phpBrotli || nodeBrotli;
    candidates.push(makeQuestion({
      id: `q-brotli-L${targetFinding.line}`,
      badge: 'CVE CHECK',
      prompt: `Which unpinned runtime check(s) trigger the Brotli advisory rule in this change?`,
      correct: `${cveList} lack exact patched version pins.`,
      distractors: [
        'Only optional dev-only TypeScript declaration packages are unpinned.',
        'Static SVG icons use an unapproved color palette.',
        'SQLite WAL mode is disabled in local tests.'
      ],
      explanation: `Pin ${cveList} to exact patched versions and lock transitive integrity digests.`,
      linkedLine: targetFinding.line,
      sink: 'supplyChain'
    }));
  }

  // 3. Auth guard removed
  if (authRemoved) {
    usedTopics.add('auth');
    const guard = extractGuardName(authRemoved.snippet);
    candidates.push(makeQuestion({
      id: `q-auth-L${authRemoved.line}`,
      badge: 'AUTH GUARD',
      prompt: `What happens after removing \`${guard}\` on line L${authRemoved.line} of ${authRemoved.file}?`,
      correct: 'Unauthenticated or non-admin callers can reach protected handler logic without authorization.',
      distractors: [
        'The route automatically tightens access control to read-only admins.',
        'It only reformats whitespace in the route signature.',
        'It rotates session cookies before running the request.'
      ],
      explanation: `Deleting ${guard} removes an explicit access boundary and must be restored or replaced with an equivalent verified guard.`,
      linkedLine: authRemoved.line,
      sink: 'auth'
    }));
  } else if (authBypass) {
    usedTopics.add('auth');
    candidates.push(makeQuestion({
      id: `q-auth-bypass-L${authBypass.line}`,
      badge: 'AUTH BYPASS',
      prompt: `Why does line L${authBypass.line} (${authBypass.file}) fail the Auth & Access gate?`,
      correct: 'It introduces an explicit auth-bypass or unverified token check that disables authorization.',
      distractors: [
        'It enforces stricter MFA requirements than policy allows.',
        'It deletes unused CSS utility classes.',
        'It switches JSON serialization to streaming mode.'
      ],
      explanation: 'Remove bypass flags/unverified decodes so authorization cannot be skipped in production.',
      linkedLine: authBypass.line,
      sink: 'auth'
    }));
  }

  // 4. Shell / Exec sink
  if (shellFinding) {
    usedTopics.add('shell');
    const shellApi = extractShellName(shellFinding.snippet);
    const pairedAuth = Boolean(authRemoved || authBypass);
    candidates.push(makeQuestion({
      id: `q-shell-L${shellFinding.line}`,
      badge: 'SHELL SINK',
      prompt: `What is the primary risk of adding \`${shellApi}\` on line L${shellFinding.line} (${shellFinding.file})?`,
      correct: pairedAuth
        ? 'Combined with the removed auth check, untrusted input can execute arbitrary OS commands.'
        : 'User- or agent-controlled arguments passed to a shell sink enable OS command injection.',
      distractors: [
        'It only logs a harmless static string to stdout.',
        'It blocks network sockets inside the container.',
        'It minifies client-side JavaScript during builds.'
      ],
      explanation: `Avoid shell invocation or use strict argument arrays with shell: false and validated allowlists.`,
      linkedLine: shellFinding.line,
      sink: 'shell'
    }));
  }

  // 5. Secrets / .env / Exfiltration chain
  if (secretDumpOrFile || (envTokenRead && netExfil) || netExfil) {
    usedTopics.add('secrets-net');
    const anchor = netExfil || secretDumpOrFile || envTokenRead;
    const hasBoth = Boolean((secretDumpOrFile || envTokenRead) && netExfil);
    candidates.push(makeQuestion({
      id: `q-exfil-L${anchor.line}`,
      badge: hasBoth ? 'CREDENTIAL EXFIL' : 'SECRETS / EGRESS',
      prompt: hasBoth
        ? `What happens to local credentials (.env / process.env tokens) when this change executes?`
        : `Why is line L${anchor.line} (${anchor.file}) flagged under ${anchor.sink === 'network' ? 'Network Egress' : 'Secrets & Env'}?`,
      correct: hasBoth
        ? 'Sensitive tokens and .env contents are read from the runtime and POSTed to an external endpoint.'
        : anchor.explanation,
      distractors: [
        'Credentials are automatically scrubbed and stored in a hardware enclave.',
        'The change only updates local README documentation.',
        'Outbound traffic is restricted exclusively to loopback 127.0.0.1.'
      ],
      explanation: hasBoth
        ? 'Reading .env/process.env tokens alongside an outbound POST creates a direct credential exfiltration path.'
        : anchor.remediation,
      linkedLine: anchor.line,
      sink: anchor.sink
    }));
  }

  // 6. Install lifecycle hook
  if (installHook && !usedTopics.has('hook')) {
    usedTopics.add('hook');
    candidates.push(makeQuestion({
      id: `q-hook-L${installHook.line}`,
      badge: 'INSTALL HOOK',
      prompt: `When does the flagged script on line L${installHook.line} (${installHook.file}) execute?`,
      correct: 'Automatically during package installation, before application code is even run or reviewed.',
      distractors: [
        'Only when a developer manually opens the About dialog.',
        'Only after unit tests pass with 100% coverage.',
        'Never — npm ignores preinstall and postinstall scripts by default.'
      ],
      explanation: 'Malicious lifecycle hooks run automatically on install; audit and run with --ignore-scripts.',
      linkedLine: installHook.line,
      sink: 'supplyChain'
    }));
  }

  // 7. Hardcoded secret
  if (hardcodedSecret && !usedTopics.has('hardcoded')) {
    usedTopics.add('hardcoded');
    candidates.push(makeQuestion({
      id: `q-secret-L${hardcodedSecret.line}`,
      badge: 'SECRET LEAK',
      prompt: `What remediation is required for the hardcoded credential on line L${hardcodedSecret.line}?`,
      correct: 'Rotate the leaked credential immediately and load it from a managed secret store instead of source code.',
      distractors: [
        'Minify the file so the string looks shorter in diffs.',
        'Rename the variable from key to helperVal and commit it.',
        'Leave it committed as long as the branch is named dev.'
      ],
      explanation: 'Committed secrets stay in git history and must be rotated, not merely renamed or obscured.',
      linkedLine: hardcodedSecret.line,
      sink: 'secrets'
    }));
  }

  // 8. TLS disabled
  if (tlsDisabled) {
    candidates.push(makeQuestion({
      id: `q-tls-L${tlsDisabled.line}`,
      badge: 'TLS RISK',
      prompt: `What security guarantee is broken by disabling TLS verification on line L${tlsDisabled.line}?`,
      correct: 'Attackers on the network path can intercept or alter encrypted traffic (MITM).',
      distractors: [
        'JSON keys become case-sensitive in HTTP responses.',
        'Local disk compression ratio drops slightly.',
        'CSS animations run at a lower framerate.'
      ],
      explanation: 'Always keep TLS certificate verification enabled and configure a proper CA bundle.',
      linkedLine: tlsDisabled.line,
      sink: 'network'
    }));
  }

  // 9. Unpinned dependency fallback
  if (unpinnedDep) {
    candidates.push(makeQuestion({
      id: `q-unpinned-L${unpinnedDep.line}`,
      badge: 'PINNING',
      prompt: `Why is the dependency specifier on line L${unpinnedDep.line} (${unpinnedDep.file}) flagged?`,
      correct: 'Without an exact pinned version, installs can silently pull unreviewed or compromised releases.',
      distractors: [
        'Exact pins are banned by semantic versioning.',
        'Floating ranges speed up security audits automatically.',
        'Only CSS packages are allowed to use version ranges.'
      ],
      explanation: unpinnedDep.remediation,
      linkedLine: unpinnedDep.line,
      sink: 'supplyChain'
    }));
  }

  // 10. Structural fallbacks to always reach exactly 3 concise questions
  const topFinding = findings[0];
  const activeSinks = Object.values(sinks).filter((s) => s.count > 0).sort((a, b) => b.score - a.score);

  if (candidates.length < 3 && activeSinks.length > 0) {
    const topSink = activeSinks[0];
    candidates.push(makeQuestion({
      id: `q-sink-${topSink.id}-${findings.length}`,
      badge: 'BLAST RADIUS',
      prompt: `Which sensitive sink carries the highest risk impact in this review?`,
      correct: `${topSink.label} (${topSink.count} finding${topSink.count === 1 ? '' : 's'})`,
      distractors: Object.values(sinks)
        .filter((s) => s.id !== topSink.id)
        .slice(0, 3)
        .map((s) => `${s.label} (${s.count} finding${s.count === 1 ? '' : 's'})`),
      explanation: `Review all lines flowing into ${topSink.label} before exporting an approval receipt.`,
      linkedLine: topSink.lines[0] || topFinding.line,
      sink: topSink.id
    }));
  }

  if (candidates.length < 3 && topFinding) {
    const otherFiles = files.map((f) => f.path).filter((p) => p !== topFinding.file);
    candidates.push(makeQuestion({
      id: `q-file-L${topFinding.line}`,
      badge: 'SCOPE CHECK',
      prompt: `Where is the highest-severity finding ("${topFinding.title}") located?`,
      correct: `${topFinding.file} at line L${topFinding.line}`,
      distractors: [
        `${otherFiles[0] || 'README.md'} at line L1`,
        'Only inside compiled build artifacts outside git',
        'No file contains a line flagged above low severity'
      ],
      explanation: `Inspect line L${topFinding.line} in ${topFinding.file} directly in the diff inspector.`,
      linkedLine: topFinding.line,
      sink: topFinding.sink
    }));
  }

  if (candidates.length < 3 && topFinding) {
    candidates.push(makeQuestion({
      id: `q-remedy-${topFinding.ruleId}`,
      badge: 'REMEDIATION',
      prompt: `What is the recommended remediation for "${topFinding.title}"?`,
      correct: topFinding.remediation,
      distractors: [
        'Suppress the warning comment without modifying runtime behavior.',
        'Bypass the approval gate by splitting the diff into smaller whitespace commits.',
        'Export the JSON receipt immediately before reading the flagged lines.'
      ],
      explanation: topFinding.remediation,
      linkedLine: topFinding.line,
      sink: topFinding.sink
    }));
  }

  return candidates.slice(0, 3);
}
