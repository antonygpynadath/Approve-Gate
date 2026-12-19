import { analyzeInput, SINK_ORDER } from './analyzer.js';
import { PRESETS } from './presets.js';
import { renderMicroworld, renderScoreGauge } from './microworld.js';

function esc(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatInlineCode(text) {
  return esc(text).replace(/`([^`]+)`/g, '<code class="inline-code">$1</code>');
}

function fallbackHash(str) {
  let h1 = 0xdeadbeef ^ str.length;
  let h2 = 0x41c6ce57 ^ str.length;
  for (let i = 0; i < str.length; i += 1) {
    const ch = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return `fnv-${(h2 >>> 0).toString(16).padStart(8, '0')}${(h1 >>> 0).toString(16).padStart(8, '0')}`;
}

async function computeSha256(text) {
  try {
    if (globalThis.crypto && globalThis.crypto.subtle) {
      const data = new TextEncoder().encode(text);
      const hashBuffer = await globalThis.crypto.subtle.digest('SHA-256', data);
      return Array.from(new Uint8Array(hashBuffer))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    }
  } catch {
    // Fallback below
  }
  return fallbackHash(text);
}

const state = {
  raw: '',
  activePresetId: null,
  analysis: null,
  selectedNode: null,       // { type: 'input'|'file'|'sink', id, label, lines }
  selectedFindingId: null,
  answers: {},              // { [questionId]: { selectedIndex, correct, attempts } }
  receipt: null,
  inputExpanded: false,
  skillText: null
};

const el = {
  presetButtons: document.getElementById('presetButtons'),
  statusPill: document.getElementById('statusPill'),
  statusText: document.getElementById('statusText'),
  inputTypeBadge: document.getElementById('inputTypeBadge'),
  rawInput: document.getElementById('rawInput'),
  lineCountLabel: document.getElementById('lineCountLabel'),
  expandInputBtn: document.getElementById('expandInputBtn'),
  clearInputBtn: document.getElementById('clearInputBtn'),
  filterBanner: document.getElementById('filterBanner'),
  filterBannerText: document.getElementById('filterBannerText'),
  clearFilterBtn: document.getElementById('clearFilterBtn'),
  diffViewer: document.getElementById('diffViewer'),
  findingsList: document.getElementById('findingsList'),
  findingsCountLabel: document.getElementById('findingsCountLabel'),
  scoreGaugeWrap: document.getElementById('scoreGaugeWrap'),
  scoreSummary: document.getElementById('scoreSummary'),
  metricStrip: document.getElementById('metricStrip'),
  sinkBars: document.getElementById('sinkBars'),
  microworldWrap: document.getElementById('microworldWrap'),
  mwCaption: document.getElementById('mwCaption'),
  resetNodeBtn: document.getElementById('resetNodeBtn'),
  quizProgress: document.getElementById('quizProgress'),
  gateContent: document.getElementById('gateContent'),
  approveBtn: document.getElementById('approveBtn'),
  receiptPanel: document.getElementById('receiptPanel'),
  resetBtn: document.getElementById('resetBtn'),
  viewSkillBtn: document.getElementById('viewSkillBtn'),
  skillModal: document.getElementById('skillModal'),
  skillModalPre: document.getElementById('skillModalPre'),
  copySkillBtn: document.getElementById('copySkillBtn'),
  downloadSkillBtn: document.getElementById('downloadSkillBtn'),
  closeSkillModalBtn: document.getElementById('closeSkillModalBtn'),
  toast: document.getElementById('toast')
};

let toastTimer = null;
function showToast(msg) {
  el.toast.textContent = msg;
  el.toast.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    el.toast.hidden = true;
  }, 2400);
}

function getQuizStatus() {
  const { analysis, answers } = state;
  if (!analysis || !analysis.gateRequired) {
    return { required: false, total: 0, correct: 0, unlocked: Boolean(analysis && analysis.inputType !== 'empty') };
  }
  const questions = analysis.questions;
  const correct = questions.filter((q) => answers[q.id]?.correct).length;
  return {
    required: true,
    total: questions.length,
    correct,
    unlocked: questions.length > 0 && correct === questions.length
  };
}

function getHighlightedLinesSet() {
  const set = new Set();
  const { selectedNode, selectedFindingId, analysis } = state;
  if (!analysis) return set;

  if (selectedNode) {
    if (selectedNode.type === 'input') {
      analysis.findings.forEach((f) => set.add(f.line));
    } else if (selectedNode.type === 'file') {
      analysis.findings.filter((f) => f.file === selectedNode.id).forEach((f) => set.add(f.line));
    } else if (selectedNode.type === 'sink') {
      analysis.findings.filter((f) => f.sink === selectedNode.id).forEach((f) => set.add(f.line));
    }
  }
  if (selectedFindingId) {
    const f = analysis.findings.find((item) => item.id === selectedFindingId);
    if (f) set.add(f.line);
  }
  return set;
}

function scrollToLine(lineNumber) {
  if (!lineNumber) return;
  const row = el.diffViewer.querySelector(`[data-line="${lineNumber}"]`);
  if (row) {
    row.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }
}

function runAnalysis(raw, presetId = null, resetQuiz = true) {
  state.raw = raw;
  state.activePresetId = presetId;
  state.analysis = analyzeInput(raw);
  state.selectedNode = null;
  state.selectedFindingId = null;
  if (resetQuiz) {
    state.answers = {};
    state.receipt = null;
  }
  renderAll();
}

function selectNode(type, id) {
  if (!state.analysis || state.analysis.inputType === 'empty') return;
  if (state.selectedNode && state.selectedNode.type === type && state.selectedNode.id === id) {
    state.selectedNode = null;
    state.selectedFindingId = null;
    renderInspector();
    renderFindings();
    renderMicroworldPanel();
    return;
  }

  let label = id;
  let lines = [];
  let severity = 'safe';

  if (type === 'input') {
    label = 'Untrusted Input (all flagged lines)';
    lines = [...new Set(state.analysis.findings.map((f) => f.line))];
    severity = state.analysis.score >= 60 ? 'critical' : state.analysis.score >= 20 ? 'amber' : 'safe';
  } else if (type === 'file') {
    const fileRec = state.analysis.files.find((f) => f.path === id);
    label = id;
    lines = [...new Set(state.analysis.findings.filter((f) => f.file === id).map((f) => f.line))];
    severity = fileRec?.maxSeverity === 'critical' ? 'critical' : lines.length ? 'amber' : 'safe';
  } else if (type === 'sink') {
    const sinkRec = state.analysis.sinks[id];
    label = sinkRec ? sinkRec.label : id;
    lines = sinkRec ? sinkRec.lines : [];
    severity = sinkRec?.maxSeverity === 'critical' ? 'critical' : lines.length ? 'amber' : 'safe';
  }

  state.selectedNode = { type, id, label, lines, severity };
  state.selectedFindingId = null;
  renderInspector();
  renderFindings();
  renderMicroworldPanel();
  if (lines.length > 0) {
    scrollToLine(Math.min(...lines));
  }
}

function renderPresets() {
  el.presetButtons.innerHTML = PRESETS.map((p) => {
    const active = state.activePresetId === p.id ? 'active' : '';
    return `
      <button type="button" class="preset-btn ${p.tone} ${active}" data-preset-id="${esc(p.id)}" title="${esc(p.description)}">
        <span class="preset-dot ${p.tone}"></span>
        <span>${esc(p.label)}</span>
      </button>
    `;
  }).join('');
}

function renderHeaderAndScore() {
  const { analysis } = state;
  const quiz = getQuizStatus();

  el.inputTypeBadge.textContent = analysis.inputType;
  el.lineCountLabel.textContent = `${analysis.lines.length} line${analysis.lines.length === 1 ? '' : 's'}`;

  let pillClass = 'pass';
  let pillLabel = `PASS · ${analysis.score}/100`;
  if (analysis.inputType === 'empty') {
    pillClass = '';
    pillLabel = 'IDLE · 0/100';
  } else if (analysis.gateRequired && !quiz.unlocked) {
    pillClass = analysis.score >= 60 ? 'blocked' : 'gated';
    pillLabel = `${analysis.score >= 60 ? 'BLOCKED' : 'GATED'} · ${analysis.score}/100`;
  } else if (analysis.gateRequired && quiz.unlocked) {
    pillClass = 'pass';
    pillLabel = `VERIFIED · ${analysis.score}/100`;
  }

  el.statusPill.className = `status-pill ${pillClass}`;
  el.statusText.textContent = pillLabel;

  el.scoreGaugeWrap.innerHTML = renderScoreGauge(analysis.score, analysis.tier);
  el.scoreSummary.textContent = analysis.summary;

  const { critical, high, medium, low } = analysis.severityCounts;
  el.metricStrip.innerHTML = `
    <span class="metric-pill critical"><strong>${critical}</strong> Critical</span>
    <span class="metric-pill amber"><strong>${high + medium}</strong> High/Med</span>
    <span class="metric-pill safe"><strong>${low}</strong> Low</span>
    <span class="metric-pill"><strong>${analysis.files.length}</strong> File${analysis.files.length === 1 ? '' : 's'}</span>
  `;

  el.sinkBars.innerHTML = SINK_ORDER.map((id) => {
    const s = analysis.sinks[id];
    const barColor = s.maxSeverity === 'critical' ? '#EF4444' : (s.maxSeverity === 'high' || s.maxSeverity === 'medium') ? '#F59E0B' : s.count > 0 ? '#38BDF8' : '#334155';
    return `
      <div class="sink-bar-item" data-sink-jump="${esc(id)}" title="${esc(`${s.label}: ${s.count} finding${s.count === 1 ? '' : 's'}`)}">
        <span class="sink-bar-label">${esc(s.shortLabel)}</span>
        <div class="sink-bar-track">
          <div class="sink-bar-fill" style="width:${s.score}%;background:${barColor}"></div>
        </div>
      </div>
    `;
  }).join('');
}

function renderInspector() {
  const { analysis, selectedNode } = state;
  const highlighted = getHighlightedLinesSet();
  const hasFilter = highlighted.size > 0 || Boolean(selectedNode);

  if (selectedNode) {
    el.filterBanner.hidden = false;
    el.filterBanner.className = `filter-banner ${selectedNode.severity === 'critical' ? 'critical' : selectedNode.severity === 'safe' ? 'safe' : ''}`;
    el.filterBannerText.textContent = selectedNode.lines.length > 0
      ? `Filtered by ${selectedNode.label} · ${selectedNode.lines.length} offending line${selectedNode.lines.length === 1 ? '' : 's'} (${selectedNode.lines.map((n) => `L${n}`).join(', ')})`
      : `Filtered by ${selectedNode.label} · 0 offending lines`;
  } else if (state.selectedFindingId) {
    const f = analysis.findings.find((item) => item.id === state.selectedFindingId);
    if (f) {
      el.filterBanner.hidden = false;
      el.filterBanner.className = `filter-banner ${f.severity === 'critical' ? 'critical' : ''}`;
      el.filterBannerText.textContent = `Focused ${f.id}: ${f.title} (L${f.line})`;
    }
  } else {
    el.filterBanner.hidden = true;
  }

  if (analysis.lines.length === 0) {
    el.diffViewer.innerHTML = `<div class="empty-state">Paste a git diff, <code class="inline-code">package.json</code>, or <code class="inline-code">requirements.txt</code> above — or click one of the 3 presets.</div>`;
    return;
  }

  el.diffViewer.innerHTML = analysis.lines.map((line) => {
    const isHit = highlighted.has(line.number);
    const dim = hasFilter && highlighted.size > 0 && !isHit && line.kind !== 'meta' && line.kind !== 'hunk';
    const sevClass = line.maxSeverity !== 'none' ? `sev-${line.maxSeverity}` : '';
    const lineFindings = line.findingIds.map((id) => analysis.findings.find((f) => f.id === id)).filter(Boolean);
    const badgeHtml = lineFindings.length > 0
      ? `<span class="diff-flag ${esc(line.maxSeverity)}" title="${esc(lineFindings.map((f) => f.title).join(' | '))}">${esc(lineFindings[0].cve ? lineFindings[0].cve : line.maxSeverity)}</span>`
      : '';

    const sigil = line.kind === 'add' ? '+' : line.kind === 'del' ? '-' : ' ';
    const displayText = (line.kind === 'add' || line.kind === 'del') ? line.content : line.raw;

    return `
      <div
        class="diff-row kind-${line.kind} ${sevClass} ${lineFindings.length > 0 ? 'clickable' : ''} ${isHit ? 'highlighted' : ''} ${dim ? 'dimmed' : ''}"
        data-line="${line.number}"
        ${lineFindings.length > 0 ? `data-finding-id="${esc(lineFindings[0].id)}"` : ''}
      >
        <span class="diff-ln">${line.number}</span>
        <span class="diff-sigil">${sigil}</span>
        <span class="diff-code">${esc(displayText || ' ')}</span>
        ${badgeHtml}
      </div>
    `;
  }).join('');
}

function renderFindings() {
  const { analysis, selectedNode, selectedFindingId } = state;
  let visible = analysis.findings;

  if (selectedNode && selectedNode.type === 'sink') {
    visible = visible.filter((f) => f.sink === selectedNode.id);
  } else if (selectedNode && selectedNode.type === 'file') {
    visible = visible.filter((f) => f.file === selectedNode.id);
  }

  el.findingsCountLabel.textContent = selectedNode
    ? `${visible.length} of ${analysis.findings.length} shown`
    : `${analysis.findings.length} finding${analysis.findings.length === 1 ? '' : 's'}`;

  if (analysis.inputType === 'empty') {
    el.findingsList.innerHTML = `<div class="empty-state">No input analyzed yet.</div>`;
    return;
  }

  if (visible.length === 0) {
    el.findingsList.innerHTML = `<div class="empty-state">No flagged patterns match this view.</div>`;
    return;
  }

  el.findingsList.innerHTML = visible.map((f) => {
    const selected = selectedFindingId === f.id ? 'selected' : '';
    return `
      <article class="finding-card ${esc(f.severity)} ${selected}" data-finding-card="${esc(f.id)}" data-line-jump="${f.line}">
        <div class="finding-top">
          <span class="finding-title">${esc(f.title)}</span>
          <div class="finding-meta">
            <span class="chip line">L${f.line}</span>
            <span class="chip ${esc(f.severity)}">${esc(f.severity)}</span>
            ${f.cve ? `<span class="chip cve">${esc(f.cve)}</span>` : ''}
          </div>
        </div>
        <p class="finding-desc">${esc(f.explanation)}</p>
        <p class="finding-remedy"><strong>Fix:</strong> ${esc(f.remediation)}</p>
      </article>
    `;
  }).join('');
}

function renderMicroworldPanel() {
  const { analysis, selectedNode } = state;
  el.microworldWrap.innerHTML = renderMicroworld(analysis, selectedNode);
  el.resetNodeBtn.hidden = !selectedNode;

  if (selectedNode) {
    const lineSummary = selectedNode.lines.length
      ? `${selectedNode.lines.length} linked line${selectedNode.lines.length === 1 ? '' : 's'} highlighted in diff viewer.`
      : 'No risky lines linked to this node.';
    el.mwCaption.innerHTML = `<span>Selected: <strong style="color:#f8fafc">${esc(selectedNode.label)}</strong> — ${esc(lineSummary)}</span>`;
  } else if (analysis.chains.length > 0) {
    el.mwCaption.innerHTML = `<span>Active chain: <strong style="color:#fca5a5">${esc(analysis.chains[0])}</strong></span>`;
  } else if (analysis.findings.length === 0 && analysis.inputType !== 'empty') {
    el.mwCaption.innerHTML = `<span style="color:#6ee7b7">Clean flow: zero sensitive sinks reached.</span>`;
  } else {
    el.mwCaption.innerHTML = `<span>Dataflow: Untrusted Input &rarr; Changed File &rarr; Sensitive Sink</span>`;
  }
}

function renderGateAndReceipt() {
  const { analysis, answers, receipt } = state;
  const quiz = getQuizStatus();

  if (analysis.inputType === 'empty') {
    el.quizProgress.innerHTML = '';
    el.gateContent.innerHTML = `<div class="empty-state">Load a preset or paste a diff/manifest to evaluate the approval gate.</div>`;
    el.approveBtn.disabled = true;
    el.approveBtn.textContent = 'Approve & Export Receipt';
    el.receiptPanel.hidden = true;
    return;
  }

  if (!analysis.gateRequired) {
    el.quizProgress.innerHTML = `<span class="chip" style="background:rgba(16,137,129,0.16);color:#6ee7b7;border:1px solid rgba(16,137,129,0.45)">PASS</span>`;
    el.gateContent.innerHTML = `
      <div class="pass-banner">
        <div>
          <strong>Low Blast Radius (${analysis.score}/100)</strong> — Below the 20-point gate threshold. Comprehension checks are not required for this safe change.
        </div>
      </div>
    `;
    el.approveBtn.disabled = false;
    el.approveBtn.textContent = '✓ Approve & Export Receipt';
  } else {
    const pct = quiz.total ? Math.round((quiz.correct / quiz.total) * 100) : 0;
    el.quizProgress.innerHTML = `
      <span class="panel-sub">${quiz.correct}/${quiz.total} verified</span>
      <div class="quiz-track"><div class="quiz-fill" style="width:${pct}%"></div></div>
    `;

    el.gateContent.innerHTML = `
      <div class="quiz-list">
        ${analysis.questions.map((q, qIdx) => {
          const record = answers[q.id];
          const cardState = record ? (record.correct ? 'correct' : 'wrong') : '';
          return `
            <div class="quiz-card ${cardState}" data-qid="${esc(q.id)}">
              <div class="quiz-q-head">
                <span class="quiz-q-badge">Q${qIdx + 1} · ${esc(q.badge)}</span>
                ${q.linkedLine ? `<button type="button" class="btn btn-sm btn-ghost" data-jump-line="${q.linkedLine}" data-jump-sink="${esc(q.sink || '')}">Line L${q.linkedLine}</button>` : ''}
              </div>
              <p class="quiz-q-prompt">${formatInlineCode(q.prompt)}</p>
              <div class="quiz-options">
                ${q.options.map((opt, optIdx) => {
                  const chosen = record && record.selectedIndex === optIdx;
                  const optClass = chosen ? (record.correct ? 'selected-correct' : 'selected-wrong') : '';
                  const letter = String.fromCharCode(65 + optIdx);
                  return `
                    <button
                      type="button"
                      class="quiz-opt ${optClass}"
                      data-answer-qid="${esc(q.id)}"
                      data-answer-index="${optIdx}"
                    >
                      <span class="quiz-key">${letter}</span>
                      <span>${esc(opt)}</span>
                    </button>
                  `;
                }).join('')}
              </div>
              ${record
                ? record.correct
                  ? `<p class="quiz-feedback">✓ Verified — ${esc(q.explanation)}</p>`
                  : `<p class="quiz-feedback wrong">✗ Not quite — inspect L${q.linkedLine || 1} and try again.</p>`
                : ''}
            </div>
          `;
        }).join('')}
      </div>
    `;

    el.approveBtn.disabled = !quiz.unlocked;
    el.approveBtn.textContent = quiz.unlocked
      ? '✓ Approve & Export Receipt'
      : `🔒 Locked — Answer ${quiz.correct}/${quiz.total} checks`;
  }

  if (receipt) {
    const jsonText = JSON.stringify(receipt, null, 2);
    el.receiptPanel.hidden = false;
    el.receiptPanel.innerHTML = `
      <div class="receipt-head">
        <span>JSON Review Receipt exported</span>
        <div class="preset-group">
          <button type="button" class="btn btn-sm btn-ghost" id="copyReceiptBtn">Copy JSON</button>
          <button type="button" class="btn btn-sm btn-ghost" id="downloadReceiptBtn">Download</button>
        </div>
      </div>
      <pre class="receipt-pre">${esc(jsonText)}</pre>
    `;
    document.getElementById('copyReceiptBtn')?.addEventListener('click', () => {
      copyText(jsonText, 'Receipt JSON copied');
    });
    document.getElementById('downloadReceiptBtn')?.addEventListener('click', () => {
      triggerJsonDownload(receipt);
    });
  } else {
    el.receiptPanel.hidden = true;
  }
}

function renderAll() {
  renderPresets();
  renderHeaderAndScore();
  renderInspector();
  renderFindings();
  renderMicroworldPanel();
  renderGateAndReceipt();
}

function triggerJsonDownload(receipt) {
  const filename = `approvegate-receipt-${receipt.approvedAt.replace(/[:.]/g, '-')}.json`;
  const blob = new Blob([JSON.stringify(receipt, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function copyText(text, successMsg) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(successMsg);
  } catch {
    showToast('Copy unavailable in this context');
  }
}

async function handleApprove() {
  const quiz = getQuizStatus();
  if (!quiz.unlocked || !state.analysis) return;

  const { analysis, answers } = state;
  const inputSha256 = await computeSha256(state.raw);

  const receipt = {
    schemaVersion: '1.0.0',
    tool: 'ApproveGate',
    approvedAt: new Date().toISOString(),
    presetId: state.activePresetId,
    inputType: analysis.inputType,
    inputSha256,
    blastRadiusScore: analysis.score,
    riskTier: analysis.tier,
    gateStatus: analysis.gateRequired ? 'APPROVED_AFTER_COMPREHENSION' : 'AUTO_ELIGIBLE_LOW_RISK',
    summary: analysis.summary,
    filesTouched: analysis.files.map((f) => ({ path: f.path, added: f.added, removed: f.removed })),
    compoundRiskChains: analysis.chains,
    findings: analysis.findings.map((f) => ({
      id: f.id,
      ruleId: f.ruleId,
      severity: f.severity,
      sink: f.sink,
      file: f.file,
      line: f.line,
      title: f.title,
      cve: f.cve
    })),
    comprehensionCheck: {
      required: analysis.gateRequired,
      totalQuestions: quiz.total,
      correctAnswers: quiz.correct,
      responses: analysis.questions.map((q) => ({
        id: q.id,
        badge: q.badge,
        attempts: answers[q.id]?.attempts || 0,
        verified: Boolean(answers[q.id]?.correct)
      }))
    }
  };

  state.receipt = receipt;
  renderGateAndReceipt();
  triggerJsonDownload(receipt);
  showToast('JSON Review Receipt downloaded');
}

async function openSkillModal() {
  el.skillModal.hidden = false;
  if (state.skillText !== null) {
    el.skillModalPre.textContent = state.skillText;
    return;
  }
  try {
    const res = await fetch('./skills/approve-gate.md');
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    state.skillText = await res.text();
    el.skillModalPre.textContent = state.skillText;
  } catch (err) {
    el.skillModalPre.textContent = `Could not load ./skills/approve-gate.md (${err.message}). Open skills/approve-gate.md directly in the project folder.`;
  }
}

// Event delegation & listeners
el.presetButtons.addEventListener('click', (e) => {
  const btn = e.target.closest('[data-preset-id]');
  if (!btn) return;
  const preset = PRESETS.find((p) => p.id === btn.dataset.presetId);
  if (!preset) return;
  el.rawInput.value = preset.content;
  runAnalysis(preset.content, preset.id, true);
  showToast(`Loaded "${preset.label}"`);
});

let inputDebounce = null;
el.rawInput.addEventListener('input', () => {
  clearTimeout(inputDebounce);
  inputDebounce = setTimeout(() => {
    runAnalysis(el.rawInput.value, null, true);
  }, 160);
});

el.expandInputBtn.addEventListener('click', () => {
  state.inputExpanded = !state.inputExpanded;
  el.rawInput.classList.toggle('expanded', state.inputExpanded);
  el.expandInputBtn.textContent = state.inputExpanded ? 'Collapse Editor' : 'Expand Editor';
});

el.clearInputBtn.addEventListener('click', () => {
  el.rawInput.value = '';
  runAnalysis('', null, true);
});

el.clearFilterBtn.addEventListener('click', () => {
  state.selectedNode = null;
  state.selectedFindingId = null;
  renderInspector();
  renderFindings();
  renderMicroworldPanel();
});

el.resetNodeBtn.addEventListener('click', () => {
  state.selectedNode = null;
  state.selectedFindingId = null;
  renderInspector();
  renderFindings();
  renderMicroworldPanel();
});

el.microworldWrap.addEventListener('click', (e) => {
  const node = e.target.closest('[data-node-id]');
  if (!node || !node.classList.contains('mw-clickable')) return;
  selectNode(node.dataset.nodeType, node.dataset.nodeId);
});

el.microworldWrap.addEventListener('keydown', (e) => {
  if (e.key !== 'Enter' && e.key !== ' ') return;
  const node = e.target.closest('[data-node-id]');
  if (!node || !node.classList.contains('mw-clickable')) return;
  e.preventDefault();
  selectNode(node.dataset.nodeType, node.dataset.nodeId);
});

el.sinkBars.addEventListener('click', (e) => {
  const item = e.target.closest('[data-sink-jump]');
  if (!item) return;
  selectNode('sink', item.dataset.sinkJump);
});

el.diffViewer.addEventListener('click', (e) => {
  const row = e.target.closest('[data-finding-id]');
  if (!row) return;
  state.selectedFindingId = row.dataset.findingId;
  renderInspector();
  renderFindings();
});

el.findingsList.addEventListener('click', (e) => {
  const card = e.target.closest('[data-finding-card]');
  if (!card) return;
  const fid = card.dataset.findingCard;
  const line = Number(card.dataset.lineJump);
  state.selectedFindingId = state.selectedFindingId === fid ? null : fid;
  renderInspector();
  renderFindings();
  if (state.selectedFindingId) scrollToLine(line);
});

el.gateContent.addEventListener('click', (e) => {
  const jumpBtn = e.target.closest('[data-jump-line]');
  if (jumpBtn) {
    const lineNum = Number(jumpBtn.dataset.jumpLine);
    const sink = jumpBtn.dataset.jumpSink;
    if (sink) selectNode('sink', sink);
    scrollToLine(lineNum);
    return;
  }

  const optBtn = e.target.closest('[data-answer-qid]');
  if (!optBtn || !state.analysis) return;
  const qid = optBtn.dataset.answerQid;
  const optIndex = Number(optBtn.dataset.answerIndex);
  const question = state.analysis.questions.find((q) => q.id === qid);
  if (!question) return;

  const prev = state.answers[qid] || { attempts: 0 };
  const correct = optIndex === question.correctIndex;
  state.answers[qid] = {
    selectedIndex: optIndex,
    correct,
    attempts: prev.attempts + 1
  };
  renderHeaderAndScore();
  renderGateAndReceipt();
});

el.approveBtn.addEventListener('click', handleApprove);

el.resetBtn.addEventListener('click', () => {
  const initial = PRESETS[2];
  el.rawInput.value = initial.content;
  runAnalysis(initial.content, initial.id, true);
  showToast('Reset to Black October replay preset');
});

el.viewSkillBtn.addEventListener('click', openSkillModal);
el.closeSkillModalBtn.addEventListener('click', () => { el.skillModal.hidden = true; });
el.skillModal.addEventListener('click', (e) => {
  if (e.target === el.skillModal) el.skillModal.hidden = true;
});
el.copySkillBtn.addEventListener('click', () => {
  if (state.skillText) copyText(state.skillText, 'Skill markdown copied');
});
el.downloadSkillBtn.addEventListener('click', () => {
  if (!state.skillText) return;
  const blob = new Blob([state.skillText], { type: 'text/markdown' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'approve-gate.md';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

// Boot with Black October Supply-Chain Replay preset
const initialPreset = PRESETS[2];
el.rawInput.value = initialPreset.content;
runAnalysis(initialPreset.content, initialPreset.id, true);
