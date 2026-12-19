import { SINK_ORDER } from './analyzer.js';

function esc(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function truncateMiddle(str, maxLen = 22) {
  if (!str || str.length <= maxLen) return str;
  const parts = str.split('/');
  const base = parts[parts.length - 1];
  if (base.length <= maxLen) {
    const budget = maxLen - base.length - 2;
    if (budget > 2) return `…/${base}`;
    return base;
  }
  return `${base.slice(0, maxLen - 1)}…`;
}

function toneForSeverity(sev) {
  if (sev === 'critical') return 'critical';
  if (sev === 'high' || sev === 'medium') return 'amber';
  if (sev === 'low') return 'info';
  return 'clean';
}

function colorForTone(tone) {
  switch (tone) {
    case 'critical':
      return { stroke: '#EF4444', fill: 'rgba(239, 68, 68, 0.14)', text: '#FCA5A5', dot: '#EF4444' };
    case 'amber':
      return { stroke: '#F59E0B', fill: 'rgba(245, 158, 11, 0.13)', text: '#FCD34D', dot: '#F59E0B' };
    case 'info':
      return { stroke: '#38BDF8', fill: 'rgba(56, 189, 248, 0.12)', text: '#7DD3FC', dot: '#38BDF8' };
    case 'safe':
      return { stroke: '#108981', fill: 'rgba(16, 137, 129, 0.14)', text: '#6EE7B7', dot: '#108981' };
    default:
      return { stroke: '#334155', fill: '#111C31', text: '#64748B', dot: '#475569' };
  }
}

export function renderScoreGauge(score, tier) {
  const radius = 42;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, score));
  const offset = circumference - (clamped / 100) * circumference;

  const stroke = clamped >= 60 ? '#EF4444' : clamped >= 20 ? '#F59E0B' : '#108981';
  const glow = clamped >= 60 ? 'rgba(239,68,68,0.28)' : clamped >= 20 ? 'rgba(245,158,11,0.25)' : 'rgba(16,137,129,0.28)';

  return `
    <svg class="score-gauge" viewBox="0 0 110 110" role="img" aria-label="Blast-Radius Score ${clamped} out of 100, tier ${esc(tier)}">
      <defs>
        <filter id="gaugeGlow" x="-30%" y="-30%" width="160%" height="160%">
          <feDropShadow dx="0" dy="0" stdDeviation="3.5" flood-color="${glow}" />
        </filter>
      </defs>
      <circle cx="55" cy="55" r="${radius}" fill="none" stroke="#1E293B" stroke-width="9" />
      <circle
        cx="55"
        cy="55"
        r="${radius}"
        fill="none"
        stroke="${stroke}"
        stroke-width="9"
        stroke-linecap="round"
        stroke-dasharray="${circumference.toFixed(2)}"
        stroke-dashoffset="${offset.toFixed(2)}"
        transform="rotate(-90 55 55)"
        filter="url(#gaugeGlow)"
        class="score-gauge-ring"
      />
      <text x="55" y="53" text-anchor="middle" class="score-gauge-value" fill="#F8FAFC">${clamped}</text>
      <text x="55" y="69" text-anchor="middle" class="score-gauge-sub" fill="${stroke}">${esc(tier)}</text>
    </svg>
  `;
}

export function renderMicroworld(analysis, selectedNode) {
  const width = 660;
  const height = 310;
  const files = analysis.files.slice(0, 4);
  const extraFilesCount = Math.max(0, analysis.files.length - 4);
  const isEmpty = analysis.inputType === 'empty';

  const inputTone = analysis.findings.length === 0
    ? (isEmpty ? 'clean' : 'safe')
    : analysis.score >= 60 ? 'critical' : analysis.score >= 20 ? 'amber' : 'info';

  const inputLines = [...new Set(analysis.findings.map((f) => f.line))];
  const inputNode = {
    type: 'input',
    id: 'input',
    label: isEmpty ? 'Untrusted Input' : analysis.inputType === 'package.json' ? 'package.json' : analysis.inputType === 'requirements.txt' ? 'requirements.txt' : 'Untrusted Input',
    sublabel: isEmpty ? 'awaiting input' : `${analysis.lines.length} line${analysis.lines.length === 1 ? '' : 's'}`,
    x: 84,
    y: height / 2,
    w: 132,
    h: 58,
    tone: inputTone,
    count: analysis.findings.length,
    lines: inputLines
  };

  // Layout middle column (files)
  const fileCount = Math.max(1, files.length);
  const fileGap = fileCount === 1 ? 0 : Math.min(70, (height - 90) / Math.max(1, fileCount - 1));
  const fileStartY = height / 2 - ((fileCount - 1) * fileGap) / 2;

  const fileNodes = files.length > 0
    ? files.map((file, idx) => {
        const lines = [...new Set(analysis.findings.filter((f) => f.file === file.path).map((f) => f.line))];
        const tone = file.findingIds.length > 0 ? toneForSeverity(file.maxSeverity) : 'safe';
        return {
          type: 'file',
          id: file.path,
          label: truncateMiddle(file.path, 22),
          fullLabel: file.path,
          sublabel: file.findingIds.length > 0
            ? `${file.findingIds.length} hit${file.findingIds.length === 1 ? '' : 's'} · +${file.added}/-${file.removed}`
            : `clean · +${file.added}/-${file.removed}`,
          x: 322,
          y: fileStartY + idx * fileGap,
          w: 168,
          h: 50,
          tone,
          count: file.findingIds.length,
          lines,
          sinks: file.sinks
        };
      })
    : [{
        type: 'file',
        id: 'none',
        label: 'No files yet',
        fullLabel: 'No files parsed yet',
        sublabel: 'paste diff or manifest',
        x: 322,
        y: height / 2,
        w: 168,
        h: 50,
        tone: 'clean',
        count: 0,
        lines: [],
        sinks: []
      }];

  // Layout right column (5 sensitive sinks)
  const sinkGap = 52;
  const sinkStartY = height / 2 - ((SINK_ORDER.length - 1) * sinkGap) / 2;
  const sinkNodes = SINK_ORDER.map((sinkId, idx) => {
    const s = analysis.sinks[sinkId];
    const tone = s.count > 0 ? toneForSeverity(s.maxSeverity) : 'clean';
    return {
      type: 'sink',
      id: sinkId,
      label: s.shortLabel,
      fullLabel: s.label,
      sublabel: s.count > 0 ? `${s.count} hit${s.count === 1 ? '' : 's'} · L${s.lines[0]}${s.lines.length > 1 ? '+' : ''}` : 'no hits',
      x: 568,
      y: sinkStartY + idx * sinkGap,
      w: 138,
      h: 40,
      tone,
      count: s.count,
      lines: s.lines
    };
  });

  // Determine active/highlighted set when a node is clicked
  const hasSelection = Boolean(selectedNode && selectedNode.id);
  const isNodeActive = (node) => {
    if (!hasSelection) return true;
    if (selectedNode.type === node.type && selectedNode.id === node.id) return true;
    if (selectedNode.type === 'input') return node.type === 'input' || node.count > 0 || (analysis.findings.length === 0 && node.type === 'file');
    if (selectedNode.type === 'file') {
      if (node.type === 'input') return true;
      if (node.type === 'sink') {
        const fNode = fileNodes.find((fn) => fn.id === selectedNode.id);
        return Boolean(fNode && fNode.sinks.includes(node.id));
      }
    }
    if (selectedNode.type === 'sink') {
      if (node.type === 'input') return true;
      if (node.type === 'file') return Boolean(node.sinks && node.sinks.includes(selectedNode.id));
    }
    return false;
  };

  const makeCurve = (x1, y1, x2, y2) => {
    const cx = (x1 + x2) / 2;
    return `M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`;
  };

  // Build edges SVG
  const edgesSvg = [];

  if (!isEmpty) {
    for (const fNode of fileNodes) {
      if (fNode.id === 'none') continue;
      const edgeTone = fNode.tone;
      const palette = colorForTone(edgeTone);
      const active = !hasSelection
        || selectedNode.type === 'input'
        || (selectedNode.type === 'file' && selectedNode.id === fNode.id)
        || (selectedNode.type === 'sink' && fNode.sinks.includes(selectedNode.id));

      const x1 = inputNode.x + inputNode.w / 2;
      const y1 = inputNode.y;
      const x2 = fNode.x - fNode.w / 2;
      const y2 = fNode.y;
      const pathD = makeCurve(x1, y1, x2, y2);
      const animated = fNode.count > 0 && active;
      edgesSvg.push(`
        <path
          d="${pathD}"
          fill="none"
          stroke="${palette.stroke}"
          stroke-width="${active ? (fNode.count > 0 ? 2.4 : 1.7) : 1.1}"
          stroke-opacity="${active ? (fNode.count > 0 ? 0.85 : 0.55) : 0.16}"
          ${animated ? 'stroke-dasharray="6 5" class="mw-edge-animated"' : ''}
        />
      `);
    }

    for (const fNode of fileNodes) {
      for (const sinkId of fNode.sinks || []) {
        const sNode = sinkNodes.find((sn) => sn.id === sinkId);
        if (!sNode) continue;
        const pairFindings = analysis.findings.filter((f) => f.file === fNode.id && f.sink === sinkId);
        const worst = pairFindings.some((f) => f.severity === 'critical')
          ? 'critical'
          : pairFindings.some((f) => f.severity === 'high' || f.severity === 'medium')
            ? 'amber'
            : 'info';
        const palette = colorForTone(worst);
        const active = !hasSelection
          || selectedNode.type === 'input'
          || (selectedNode.type === 'file' && selectedNode.id === fNode.id)
          || (selectedNode.type === 'sink' && selectedNode.id === sinkId);
        const x1 = fNode.x + fNode.w / 2;
        const y1 = fNode.y;
        const x2 = sNode.x - sNode.w / 2;
        const y2 = sNode.y;
        const pathD = makeCurve(x1, y1, x2, y2);
        edgesSvg.push(`
          <path
            d="${pathD}"
            fill="none"
            stroke="${palette.stroke}"
            stroke-width="${active ? 2.6 : 1.1}"
            stroke-opacity="${active ? 0.92 : 0.14}"
            marker-end="url(#arrow-${worst})"
            ${active ? 'stroke-dasharray="6 5" class="mw-edge-animated"' : ''}
          />
        `);
      }
    }
  } else {
    // Subtle neutral guide line when empty
    edgesSvg.push(`
      <path d="${makeCurve(inputNode.x + inputNode.w / 2, inputNode.y, fileNodes[0].x - fileNodes[0].w / 2, fileNodes[0].y)}"
        fill="none" stroke="#334155" stroke-width="1.5" stroke-dasharray="4 4" opacity="0.6" />
    `);
  }

  const renderNodeBox = (node) => {
    const palette = colorForTone(node.tone);
    const active = isNodeActive(node);
    const isSelected = Boolean(selectedNode && selectedNode.type === node.type && selectedNode.id === node.id);
    const clickable = node.id !== 'none' && !isEmpty;
    const x = node.x - node.w / 2;
    const y = node.y - node.h / 2;

    return `
      <g
        class="mw-node ${clickable ? 'mw-clickable' : ''} ${isSelected ? 'mw-selected' : ''} ${!active ? 'mw-dim' : ''}"
        data-node-type="${esc(node.type)}"
        data-node-id="${esc(node.id)}"
        data-node-label="${esc(node.fullLabel || node.label)}"
        tabindex="${clickable ? '0' : '-1'}"
        role="${clickable ? 'button' : 'presentation'}"
        aria-label="${esc(`${node.fullLabel || node.label}: ${node.sublabel}`)}"
      >
        <title>${esc(node.fullLabel || node.label)} — ${esc(node.sublabel)}${node.lines.length ? ` (click to highlight ${node.lines.length} line${node.lines.length === 1 ? '' : 's'})` : ''}</title>
        ${isSelected ? `<rect x="${x - 4}" y="${y - 4}" width="${node.w + 8}" height="${node.h + 8}" rx="12" fill="none" stroke="${palette.stroke}" stroke-width="2" stroke-opacity="0.7" />` : ''}
        <rect
          x="${x}"
          y="${y}"
          width="${node.w}"
          height="${node.h}"
          rx="9"
          fill="${palette.fill}"
          stroke="${palette.stroke}"
          stroke-width="${isSelected ? 2 : node.count > 0 ? 1.5 : 1.1}"
        />
        <circle cx="${x + 12}" cy="${node.y - (node.h > 44 ? 6 : 5)}" r="3.5" fill="${palette.dot}" />
        <text x="${x + 22}" y="${node.y - (node.h > 44 ? 2 : 2)}" class="mw-label" fill="${node.count > 0 || node.tone === 'safe' ? '#F8FAFC' : '#94A3B8'}">${esc(node.label)}</text>
        <text x="${x + 12}" y="${node.y + (node.h > 44 ? 14 : 11)}" class="mw-sublabel" fill="${node.count > 0 ? palette.text : '#64748B'}">${esc(node.sublabel)}</text>
        ${node.count > 0 ? `
          <g transform="translate(${x + node.w - 18}, ${y + 2})">
            <rect x="-2" y="-8" width="22" height="16" rx="8" fill="${palette.dot}" />
            <text x="9" y="3.5" text-anchor="middle" class="mw-badge">${node.count}</text>
          </g>
        ` : ''}
      </g>
    `;
  };

  return `
    <svg class="microworld-svg" viewBox="0 0 ${width} ${height}" role="img" aria-label="Interactive blast-radius dataflow diagram">
      <defs>
        <marker id="arrow-critical" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#EF4444" />
        </marker>
        <marker id="arrow-amber" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#F59E0B" />
        </marker>
        <marker id="arrow-info" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M 0 1 L 10 5 L 0 9 z" fill="#38BDF8" />
        </marker>
        <pattern id="mwGrid" width="20" height="20" patternUnits="userSpaceOnUse">
          <circle cx="1" cy="1" r="0.7" fill="#1E293B" />
        </pattern>
      </defs>

      <rect width="${width}" height="${height}" fill="url(#mwGrid)" rx="10" />

      <text x="${inputNode.x}" y="22" text-anchor="middle" class="mw-col-head">UNTRUSTED INPUT</text>
      <text x="322" y="22" text-anchor="middle" class="mw-col-head">CHANGED FILE${files.length === 1 ? '' : 'S'}</text>
      <text x="568" y="22" text-anchor="middle" class="mw-col-head">SENSITIVE SINKS</text>

      <g class="mw-edges">
        ${edgesSvg.join('')}
      </g>

      <g class="mw-nodes">
        ${renderNodeBox(inputNode)}
        ${fileNodes.map(renderNodeBox).join('')}
        ${sinkNodes.map(renderNodeBox).join('')}
      </g>

      ${extraFilesCount > 0 ? `<text x="322" y="${height - 10}" text-anchor="middle" class="mw-sublabel" fill="#64748B">+${extraFilesCount} more file${extraFilesCount === 1 ? '' : 's'} analyzed</text>` : ''}
      ${!isEmpty && analysis.findings.length === 0 ? `<text x="322" y="${height - 12}" text-anchor="middle" class="mw-safe-banner" fill="#108981">All flow paths terminate cleanly — zero sensitive sinks triggered</text>` : ''}
    </svg>
  `;
}
