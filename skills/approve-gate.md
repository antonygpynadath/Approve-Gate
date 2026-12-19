---
name: approve-gate
description: >-
  Review diffs and dependency manifests with /explain-diff, Black October
  supply-chain checks (litellm==1.107.0, .env/process.env exfiltration,
  unpinned PHP/Node Brotli runtimes for CVE-2026-109618 & CVE-2026-111497),
  a 0-100 Blast-Radius score, and a mandatory 3-question comprehension gate
  before approving changes with risk >= 20.
---

# ApproveGate Skill

Use this skill whenever reviewing an AI-generated patch, git diff, `package.json`, or `requirements.txt` before applying, merging, or approving it.

## 1. `/explain-diff` Protocol

1. **Parse and classify input**: Identify changed files, added/removed lines, and manifest changes (`diff`, `package.json`, `requirements.txt`, or mixed).
2. **Trace blast-radius dataflow**: Map every flagged line from **Untrusted Input → Changed File → Sensitive Sink**:
   - **Auth & Access**: Removed role/permission/token guards (`requireRole`, `verifyToken`, `isAdmin`, `get_current_admin`), `skipAuth`, wildcard CORS.
   - **Shell & Exec**: Added `child_process`, `execSync`, `spawn`, `subprocess.*`, `os.system`, `shell: true`/`shell=True`, `eval`, `new Function`.
   - **Secrets & Env**: Hardcoded keys/tokens, direct `.env` file reads, `process.env` / `os.environ` bulk dumps, secret-named token reads.
   - **Network Egress**: Outbound `fetch`/`axios`/`requests`/`curl`/`wget` calls (especially paired with env/token data), disabled TLS verification.
   - **Supply Chain**: Flagged pins, suspicious install hooks (`preinstall`/`postinstall`), raw git/URL deps, and unpinned version ranges.
3. **Score Blast Radius (`0–100`)**:
   - `0–19` (**LOW**): Safe / auto-eligible; no comprehension gate required.
   - `20–34` (**MODERATE**): Gated pending comprehension check.
   - `35–59` (**HIGH**): Gated; highlight exact offending lines and remediation.
   - `60–100` (**CRITICAL**): Blocked pending explicit review and remediation.
4. **Report concisely**: Lead with the score, risk tier, compound chains (e.g., `Auth Removal → Shell Exec`, `Secrets Read → Outbound Network`), and a table of exact `file:line`, severity, sink, plain-English risk, and concrete fix.

## 2. Black October Supply-Chain Check

Flag immediately as **HIGH / CRITICAL** if any of the following appear in added lines or manifests:

- **Flagged pin**: `litellm==1.107.0` (or unpinned/range specs resolving to `1.107.0`) — block install, pin a verified clean release with hashes, and rotate API keys.
- **Credential access & exfiltration**: Reading `.env`, bulk-dumping `process.env` / `os.environ`, or reading secret-named tokens (`*_KEY`, `*_TOKEN`, `*_SECRET`) near outbound HTTP calls or install hooks.
- **Install lifecycle hooks**: `preinstall`, `postinstall`, or `prepare` scripts executing `node -e`, `curl`, `wget`, `bash`, `sh`, `python`, or `powershell`.
- **Unpinned PHP Brotli runtime (`CVE-2026-109618`)**: Flag floating/wildcard PHP or `ext-brotli` declarations (e.g., `"php": "8.*"`, `"ext-brotli-php": "*"`). Require exact patched version pins and lockfile digests.
- **Unpinned Node Brotli runtime (`CVE-2026-111497`)**: Flag floating/range Node.js or Brotli packages (e.g., `"node": ">=20"`, `"brotli-wasm": "^3.0.1"`). Require exact patched version pins and lockfile integrity hashes.
- **Unpinned dependencies**: Flag bare Python packages, `>=`/`~=` ranges, or JS `^`/`~`/`*`/`latest` specs lacking immutable lockfile pins.

## 3. Three-Question Approval Gate (`risk >= 20`)

Do **not** approve, apply, or merge the change until all 3 comprehension checks are answered correctly by the reviewer:

1. **Generate 3 concise multiple-choice questions** strictly grounded in the detected findings (exact line numbers, removed guards, sink APIs, flagged packages, `.env`/token flows, or CVEs).
2. **Present 4 plausible options per question** (1 correct, 3 distractors) without revealing answers upfront.
3. **Evaluate responses**:
   - Require **3/3 correct** before unlocking approval.
   - If any answer is wrong, point to the exact offending `file:line`, give a brief one-sentence hint, and allow retry.
4. **Emit a JSON Review Receipt** once unlocked (or when `risk < 20`), containing:
   - `schemaVersion`, `approvedAt`, `inputType`, `inputSha256`
   - `blastRadiusScore`, `riskTier`, `gateStatus`
   - `filesTouched`, `compoundRiskChains`, `findings` (`ruleId`, `severity`, `sink`, `file`, `line`, `cve`)
   - `comprehensionCheck` (`required`, `totalQuestions`, `correctAnswers`, `responses`)

## Drop-In Installation

Copy this file into your repository as:

```text
.agents/skills/approve-gate/SKILL.md
```

Once placed there, Antigravity discovers it automatically for workspace reviews.
