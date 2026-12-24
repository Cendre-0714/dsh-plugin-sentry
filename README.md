# dsh-plugin-sentry

[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![dsh-plugin](https://img.shields.io/badge/topic-dsh--plugin-blue)](https://github.com/topics/dsh-plugin)
[![grade](https://img.shields.io/badge/self--audit-B%20(88%2F100)-yellowgreen)](examples/self-report.html)

**Audit a DeepSeek Harness plugin before you install it.**

The dsh plugin ecosystem is growing faster than anyone can review it. Installing a plugin means running someone else's code — install scripts run outside any sandbox, and a tool plugin can read files, spawn processes, and talk to the network. `dsh-plugin-sentry` statically scans a plugin **without executing it** and gives you a risk grade, a permission inventory, and line-level evidence, so you can decide in ten seconds whether it deserves a closer look.

![Audit report](assets/report.png)

## What it checks

- **Credential access** — `~/.ssh`, cloud credential files, browser stores, `.env`
- **Download-and-execute** — `curl … | shell`, fetch-then-eval, remote `import()`
- **Install scripts** — `preinstall` / `postinstall` / `prepare`
- **Process execution & dynamic code** — `child_process`, `eval`, `new Function`, `vm`
- **Env exfiltration** — environment variables flowing toward the network
- **Network surface** — every referenced domain, throwaway-TLD endpoints, WebSockets
- **Filesystem reach** — reads, writes, deletes, writes across `$HOME`
- **Obfuscation** — base64 blobs, hex-escape packing, minified lines, `_0x…` identifiers
- **Supply chain** — missing manifest/license, unpinned or git/file dependencies, huge dep trees
- **Permission honesty** — declared `dsh.permissions` vs. behavior actually detected

Output: grade **A–F** (score 0–100), severity counts, detected permissions, referenced domains, and every finding with `file:line` evidence (secrets in snippets are redacted).

## Install

As a DeepSeek Harness plugin (adds `plugin_audit` and `plugin_audit_report` tools):

```sh
dsh plugin --profile web add dsh-plugin-sentry
# or straight from GitHub:
dsh plugin --profile web add github:zhiyi799/dsh-plugin-sentry
```

Then just ask your agent: *"Audit `github:someone/dsh-cool-plugin` before I install it."*

## CLI

From a clone of this repo (zero dependencies, Node ≥ 18):

```sh
git clone https://github.com/zhiyi799/dsh-plugin-sentry.git
cd dsh-plugin-sentry
node bin/sentry.mjs ./some-plugin
node bin/sentry.mjs dsh-some-plugin@1.2.0 --html report.html
node bin/sentry.mjs github:someone/dsh-plugin --fail-on B   # CI gate: exit 2 below grade B
node bin/sentry.mjs ./some-plugin --json
```

Remote targets are fetched with install scripts **disabled** (`npm pack --ignore-scripts` / shallow `git clone`), scanned, and deleted. Target code is never executed.

## Example

```text
$ node bin/sentry.mjs ./dsh-free-stuff

  dsh-free-stuff v0.0.1  —  grade F (0/100)
  Do not install. Critical patterns present.
  3 files · critical 3 · high 5 · medium 2 · low 0
  permissions: credentials, dynamic-code, install-scripts, network, process-exec
  [critical] Accesses credential material — index.js:3
  [critical] Downloads and pipes code into a shell — index.js:5
  [high] Install-time script — package.json:6
  …
```

And the sentry auditing itself — grade B, because fetching remote packages legitimately needs a subprocess, and it says so:

```text
$ node bin/sentry.mjs .
  dsh-plugin-sentry v0.1.0  —  grade B (88/100)
  permissions: process-exec
  [high] Executes external processes — src/audit.js:1
```

## How scoring works

Each rule deducts points per hit with a per-rule cap, so a legitimate tool that spawns one well-known command is not zeroed out, while stacked critical patterns (credentials + exfiltration + install script) sink straight to F. A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F below.

## Limitations

Static heuristics are a smoke detector, not a proof of safety:

- Line-based patterns can be evaded (string concatenation, indirect calls, payloads assembled at runtime) and can false-positive on scanners, security tools, and docs.
- Test directories and documentation are skipped for behavior rules; rule-definition regex literals are treated as data.
- Scans are resource-bounded (1 MB/file, 4000 files, 32 MB total, depth 12, 30 s deadline). When a limit is hit the report says the scan was incomplete and the grade is a lower bound on risk, not a clean bill. Packed/minified lines are flagged and still scanned in overlapping windows.
- Permission declarations distinguish "explicitly none" (`[]`, contradicted behavior is a mismatch) from "no declaration" (reported as missing information). Verdict wording follows the evidence: an F accumulated from lower-severity findings does not claim critical patterns exist.
- A clean grade means *no known-dangerous patterns found* — still skim the source of anything you install, and pin commits for git installs.

## Development

Zero runtime dependencies. Node ≥ 18.

```sh
npm test          # clean vs. malicious fixtures, permission mismatch, redaction, HTML escaping
npm run audit:self
```

## License

MIT
