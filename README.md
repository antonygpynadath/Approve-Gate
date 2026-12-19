# ApproveGate

Lightweight, **zero-backend** developer review gate for AI-generated diffs and dependency manifests. Runs 100% locally in your browser with zero external API keys, zero Docker, and zero runtime dependencies.

## Features

- **Diff & Manifest Input Panel**: Paste any `git diff`, `package.json`, or `requirements.txt`, or load one of 3 one-click presets:
  1. **Safe UI Refactor** — low risk (`< 20`), approval unlocked immediately.
  2. **Sneaky Agent Auth Bypass** — removes role/admin checks and introduces `child_process` (`execSync`) & `subprocess` (`shell=True`).
  3. **Black October Supply-Chain Replay** — introduces `litellm==1.107.0`, reads `process.env` / `.env` tokens with outbound POST exfiltration, and flags unpinned PHP/Node Brotli runtimes (`CVE-2026-109618` & `CVE-2026-111497`).
- **Static Risk Engine (`src/analyzer.js`)**: Pure ES module with zero DOM dependencies. Detects auth-guard removals, shell/exec sinks, hardcoded secrets, `.env`/env token exfiltration, suspicious install hooks, flagged packages, unpinned dependencies/runtimes, computes a **0–100 Blast-Radius Score**, and outputs exact line numbers + plain-English explanations.
- **Interactive Blast-Radius Microworld (inline SVG)**: Visual dataflow diagram (`Untrusted Input → Changed File → Sensitive Sink`) with animated risk paths. Click any node to filter, scroll, and highlight exact offending diff lines in red/amber.
- **Comprehension-Gated Approve Button**: Locked whenever `score >= 20`. Generates 3 concise multiple-choice questions dynamically from the detected risks. Unlocks **Approve & Export Receipt** only after **3/3 correct**, then downloads a structured **JSON Review Receipt** (with SHA-256 input digest).
- **Reusable Antigravity Skill (`skills/approve-gate.md`)**: Drop into any repo at `.agents/skills/approve-gate/SKILL.md` to enforce `/explain-diff`, Black October checks, and the 3-question approval protocol inside Antigravity.

## Quick Start

```bash
node scripts/serve.mjs
# Open http://127.0.0.1:4173
```

Or with Python:

```bash
python -m http.server 4173 --bind 127.0.0.1
# Open http://127.0.0.1:4173
```

## Run Analyzer Unit Tests

```bash
node scripts/test-analyzer.mjs
```

## Project Structure

```text
approve-gate/
├── index.html
├── styles.css
├── src/
│   ├── analyzer.js       # Pure static risk engine (0-100 score, line mapping)
│   ├── quiz.js           # Dynamic 3-question comprehension generator
│   ├── microworld.js     # Interactive inline SVG dataflow diagram & gauge
│   ├── presets.js        # 3 built-in review presets
│   └── app.js            # UI wiring, diff highlighter, receipt exporter
├── skills/
│   └── approve-gate.md   # Reusable Antigravity custom skill
└── scripts/
    ├── serve.mjs         # Zero-dep static file server
    └── test-analyzer.mjs # Node built-in assertion test suite
```
