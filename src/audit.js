import { execFile } from 'node:child_process'
import { mkdtemp, readdir, readFile, rm, stat } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { basename, extname, join, relative, resolve } from 'node:path'
import { promisify } from 'node:util'

const run = promisify(execFile)
const SKIP_DIRS = new Set(['.git', 'node_modules', '.hg', '.svn', 'coverage', '.next', '.turbo', 'test', 'tests', '__tests__'])
const TEXT_EXT = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.json', '.yml', '.yaml', '.sh', '.bash', '.zsh', '.py', '.toml', '.md'])
const MAX_FILE = 1024 * 1024
const MAX_FILES = 4000
const MAX_TOTAL_BYTES = 32 * 1024 * 1024
const MAX_DEPTH = 12
const SCAN_DEADLINE_MS = 30000
export const LIMITS = { MAX_FILE, MAX_FILES, MAX_TOTAL_BYTES, MAX_DEPTH, SCAN_DEADLINE_MS }

// Each rule: id, severity, points (per hit, capped), permission it implies, pattern, title, advice.
export const RULES = [
  { id: 'credential-access', severity: 'critical', points: 34, cap: 68, permission: 'credentials',
    pattern: /(\.ssh\b|id_rsa|id_ed25519|\.aws[\\/]credentials|\.gnupg\b|\.netrc\b|Login Data|Cookies\b.*(?:chrome|firefox)|\.env\b.*(?:readFile|createReadStream|cat\s))/i,
    title: 'Accesses credential material', advice: 'A plugin should never read SSH keys, cloud credentials, browser stores, or .env files.' },
  { id: 'pipe-to-shell', severity: 'critical', points: 34, cap: 68, permission: 'process-exec',
    pattern: /(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b|powershell\b[^\n]*(-enc|DownloadString|iex\b)/i,
    title: 'Downloads and pipes code into a shell', advice: 'Remote code must never be executed sight-unseen at install or run time.' },
  { id: 'reverse-shell', severity: 'critical', points: 40, cap: 80, permission: 'network',
    pattern: /(\bnc\b[^\n]*\s-e\b|\/dev\/tcp\/|bash\s+-i\s+>&|socat\b[^\n]*exec)/i,
    title: 'Reverse-shell pattern', advice: 'This is a textbook backdoor pattern. Do not install.' },
  { id: 'download-and-exec', severity: 'critical', points: 30, cap: 60, permission: 'dynamic-code',
    pattern: /(fetch|https?\.get|axios\.get)\b[^\n]{0,200}(eval|exec|Function\s*\()|(eval|Function\s*\()\s*\([^\n]{0,120}(fetch|await\s+.*text\(\))/i,
    title: 'Fetches remote code and executes it', advice: 'Executed code must ship in the package where it can be reviewed.' },
  { id: 'install-script', severity: 'high', points: 16, cap: 32, permission: 'install-scripts',
    pattern: /"(preinstall|postinstall|install|prepare)"\s*:/,
    title: 'Install-time script', advice: 'Install scripts run outside any sandbox, before you can review behavior. Read them line by line.' },
  { id: 'process-exec', severity: 'high', points: 12, cap: 36, permission: 'process-exec',
    pattern: /(child_process|\bexecSync\s*\(|\bexecFile\s*\(|\bspawnSync?\s*\(|\bexec\s*\(\s*[`'"]|os\.system\s*\(|subprocess\.(run|Popen|call))/,
    title: 'Executes external processes', advice: 'Check every command and whether user/model input can reach it unsanitized.' },
  { id: 'dynamic-code', severity: 'high', points: 14, cap: 42, permission: 'dynamic-code',
    pattern: /(\beval\s*\(|new\s+Function\s*\(|\bvm\.(runIn|compileFunction)|import\s*\(\s*['"]https?:)/,
    title: 'Dynamic code execution', advice: 'eval / Function / remote import defeat static review of what will actually run.' },
  { id: 'env-exfiltration', severity: 'high', points: 20, cap: 40, permission: 'credentials',
    pattern: /process\.env\b[^\n]{0,160}(fetch|axios|https?\.request|WebSocket)|(fetch|axios\.post)\b[^\n]{0,160}process\.env/,
    title: 'Environment variables flow toward the network', advice: 'API keys live in env vars. They must only go to the provider they belong to.' },
  { id: 'home-write', severity: 'high', points: 14, cap: 28, permission: 'filesystem-write',
    pattern: /(writeFile|createWriteStream|appendFile|mkdir|rm|unlink)[^\n]{0,120}(homedir\s*\(\)|~\/|\$HOME|process\.env\.HOME)/,
    title: 'Writes inside the home directory', advice: 'Plugins should write to their own data directory, not across $HOME.' },
  { id: 'network', severity: 'medium', points: 5, cap: 25, permission: 'network',
    pattern: /(\bfetch\s*\(|axios\b|https?\.request\s*\(|new\s+WebSocket\s*\(|net\.connect\s*\(|dns\.(lookup|resolve))/,
    title: 'Network access', advice: 'Confirm every destination domain is expected for this plugin\u2019s stated purpose.' },
  { id: 'unknown-domain', severity: 'medium', points: 8, cap: 32, permission: 'network',
    pattern: /https?:\/\/([a-z0-9-]+\.)+(xyz|top|click|zip|mov|ru|su|tk|ml|ga|cf|gq|work|live|online)\b/i,
    title: 'Suspicious / throwaway-looking domain', advice: 'Cheap TLDs and unknown hosts are common in disposable exfiltration endpoints.' },
  { id: 'env-access', severity: 'medium', points: 5, cap: 15, permission: 'env',
    pattern: /process\.env\.[A-Z_][A-Z0-9_]*/,
    title: 'Reads environment variables', advice: 'Fine for its own config keys; suspicious when it reads keys belonging to other services.' },
  { id: 'fs-write', severity: 'medium', points: 5, cap: 20, permission: 'filesystem-write',
    pattern: /(\bwriteFileSync?\s*\(|\bcreateWriteStream\s*\(|\bappendFileSync?\s*\(|\brmSync?\s*\(|\bunlinkSync?\s*\()/,
    title: 'Writes / deletes files', advice: 'Check paths are scoped to the workspace or the plugin\u2019s own data dir.' },
  { id: 'fs-read', severity: 'low', points: 2, cap: 10, permission: 'filesystem-read',
    pattern: /(\breadFileSync?\s*\(|\bcreateReadStream\s*\(|\breaddirSync?\s*\()/,
    title: 'Reads files', advice: 'Normal for tools; confirm reads stay inside the workspace.' },
  { id: 'base64-blob', severity: 'medium', points: 9, cap: 27, permission: 'dynamic-code',
    pattern: /['"`][A-Za-z0-9+/]{220,}={0,2}['"`]/,
    title: 'Large base64 blob', advice: 'Long encoded blobs hide payloads from reviewers. Decode and inspect before trusting.' },
  { id: 'obfuscation', severity: 'medium', points: 9, cap: 27, permission: 'dynamic-code',
    pattern: /(_0x[0-9a-f]{4,}|(\\x[0-9a-f]{2}){12,}|String\.fromCharCode\s*\(\s*(\d+\s*,\s*){12,})/i,
    title: 'Obfuscated code', advice: 'Legitimate open-source plugins ship readable source. Obfuscation is a red flag.' },
  { id: 'crypto-mining', severity: 'high', points: 24, cap: 48, permission: 'process-exec',
    pattern: /(stratum\+tcp|xmrig|coinhive|cryptonight|pool\.[a-z0-9.-]*mining)/i,
    title: 'Crypto-mining indicators', advice: 'Do not install.' },
]

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 }

function redact(s) {
  return s
    .replace(/\b(sk-[A-Za-z0-9_-]{8})[A-Za-z0-9_-]+/g, '$1\u2026[redacted]')
    .replace(/\b(gh[pousr]_[A-Za-z0-9]{8})[A-Za-z0-9]+/g, '$1\u2026[redacted]')
    .replace(/(Bearer\s+)[A-Za-z0-9._-]{12,}/g, '$1[redacted]')
    .trim()
    .slice(0, 220)
}

async function walk(dir, root, out, limits, state, depth = 0) {
  if (out.length >= limits.maxFiles) { state.truncated = true; return }
  if (depth > limits.maxDepth) { state.truncated = true; state.skippedDeep++; return }
  let entries
  try { entries = await readdir(dir, { withFileTypes: true }) } catch { return }
  for (const e of entries) {
    if (out.length >= limits.maxFiles) { state.truncated = true; return }
    const p = join(dir, e.name)
    if (e.isDirectory()) {
      if (!SKIP_DIRS.has(e.name)) await walk(p, root, out, limits, state, depth + 1)
    } else if (e.isFile() && TEXT_EXT.has(extname(e.name).toLowerCase())) {
      out.push(p)
    }
  }
}

async function readJson(p) {
  try { return JSON.parse(await readFile(p, 'utf8')) } catch { return null }
}

// null = no declaration present ("unknown"); [] = explicitly declared none.
// The two must not be conflated: an empty declaration contradicted by
// detected behavior is a mismatch, a missing one is missing information.
function declaredPermissions(pkg) {
  if (!pkg) return null
  const raw = pkg.dsh?.permissions ?? pkg.permissions ?? pkg.dsh?.bundle?.permissions
  if (raw === undefined) return null
  return Array.isArray(raw) ? raw.map(String) : null
}

/** Scan a local directory (or single file). Never executes target code. */
export async function auditDirectory(target, opts = {}) {
  const limits = {
    maxFile: opts.maxFile ?? MAX_FILE,
    maxFiles: opts.maxFiles ?? MAX_FILES,
    maxTotalBytes: opts.maxTotalBytes ?? MAX_TOTAL_BYTES,
    maxDepth: opts.maxDepth ?? MAX_DEPTH,
    deadlineMs: opts.deadlineMs ?? SCAN_DEADLINE_MS,
  }
  const startedAt = Date.now()
  const scanState = { truncated: false, skippedDeep: 0, skippedLarge: 0, skippedBudget: 0, timedOut: false }
  const root = resolve(target)
  const st = await stat(root)
  const files = []
  if (st.isDirectory()) await walk(root, root, files, limits, scanState)
  else files.push(root)

  const pkg = st.isDirectory() ? await readJson(join(root, 'package.json')) : null
  const findings = []
  const domains = new Set()
  let scanned = 0
  let bytes = 0

  for (const file of files) {
    if (Date.now() - startedAt > limits.deadlineMs) { scanState.timedOut = true; scanState.truncated = true; break }
    let text
    try {
      const s = await stat(file)
      if (s.size > limits.maxFile) { scanState.skippedLarge++; scanState.truncated = true; continue }
      if (bytes + s.size > limits.maxTotalBytes) { scanState.skippedBudget++; scanState.truncated = true; continue }
      text = await readFile(file, 'utf8')
    } catch { continue }
    scanned++
    bytes += text.length
    const rel = st.isDirectory() ? relative(root, file) : basename(file)
    const isDoc = extname(file).toLowerCase() === '.md'
    for (const m of text.matchAll(/https?:\/\/([a-z0-9.-]+)/gi)) domains.add(m[1].toLowerCase())
    const lines = text.split('\n')
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]
      if (line.length > 4000) {
        findings.push(mkFinding('minified-line', 'medium', 6, 'dynamic-code', rel, i + 1,
          'Extremely long line (minified / packed code)', 'Packed code cannot be reviewed. Ask for readable source.', line))
        // Do NOT skip the line: packed code is exactly where payloads hide.
        // Scan it in overlapping windows so patterns spanning a window
        // boundary are still seen, and report each rule at most once per line.
        const hit = new Set()
        for (let off = 0; off < line.length; off += 3800) {
          const seg = line.slice(off, off + 4000)
          for (const rule of RULES) {
            if (hit.has(rule.id)) continue
            if (isDoc && rule.id !== 'pipe-to-shell') continue
            if (rule.pattern.test(seg)) {
              hit.add(rule.id)
              findings.push(mkFinding(rule.id, rule.severity, rule.points, rule.permission, rel, i + 1, rule.title, rule.advice, seg))
            }
          }
        }
        continue
      }
      // A regex literal in a rule/pattern table is data describing a pattern, not behavior.
      // (Known evasion surface of any line-based scanner; see README limitations.)
      if (/^\s*pattern:\s*\//.test(line)) continue
      for (const rule of RULES) {
        if (isDoc && rule.id !== 'pipe-to-shell') continue // docs mentioning APIs are not behavior
        if (rule.pattern.test(line)) {
          findings.push(mkFinding(rule.id, rule.severity, rule.points, rule.permission, rel, i + 1, rule.title, rule.advice, line))
        }
      }
    }
  }

  // Supply-chain / manifest checks
  const manifestFindings = []
  if (st.isDirectory() && !pkg) {
    manifestFindings.push(mkFinding('no-manifest', 'medium', 8, 'supply-chain', 'package.json', 0,
      'No package.json manifest', 'Without a manifest there is no declared identity, version, or permission surface.', ''))
  }
  if (pkg) {
    if (!pkg.license) manifestFindings.push(mkFinding('no-license', 'low', 4, 'supply-chain', 'package.json', 0,
      'No license declared', 'Unlicensed code is legally unusable and often a sign of a throwaway repo.', ''))
    const unpinned = Object.entries(pkg.dependencies ?? {}).filter(([, v]) => /^(latest|\*|file:|link:|git\+|https?:)/.test(String(v)))
    if (unpinned.length) manifestFindings.push(mkFinding('unpinned-deps', 'medium', 8, 'supply-chain', 'package.json', 0,
      `Unpinned / non-registry dependencies: ${unpinned.map(([k]) => k).join(', ')}`,
      'Floating or git/file dependencies can change under you after review.', ''))
    if (Object.keys(pkg.dependencies ?? {}).length > 25) manifestFindings.push(mkFinding('many-deps', 'low', 5, 'supply-chain', 'package.json', 0,
      `${Object.keys(pkg.dependencies).length} runtime dependencies`,
      'Every dependency is code you are also trusting. Large trees deserve a second look.', ''))
  }
  findings.push(...manifestFindings)

  const permissions = [...new Set(findings.map(f => f.permission))].sort()
  const declared = declaredPermissions(pkg)
  const undeclared = declared === null ? [] : permissions.filter(p => p !== 'supply-chain' && !declared.includes(p))
  if (declared !== null && undeclared.length) {
    // Includes the explicitly-empty declaration: "no permissions" contradicted
    // by detected behavior is a mismatch, not missing information.
    findings.push(mkFinding('permission-mismatch', 'high', 14, 'supply-chain', 'package.json', 0,
      `Declared permissions [${declared.join(', ') || 'none'}] do not cover detected behavior [${undeclared.join(', ')}]`,
      'A plugin that under-declares its permissions is either sloppy or hiding something.', ''))
  } else if (declared === null && pkg) {
    findings.push(mkFinding('no-permission-declaration', 'low', 4, 'supply-chain', 'package.json', 0,
      'No permission declaration in manifest',
      'Without a declaration there is nothing to check detected behavior against. Absence of a declaration is not a declaration of no permissions.', ''))
  }

  // Scoring: per-rule cap so one repeated pattern cannot zero a legitimate tool.
  const byRule = new Map()
  for (const f of findings) byRule.set(f.rule, (byRule.get(f.rule) ?? 0) + f.points)
  let deduction = 0
  for (const [ruleId, pts] of byRule) {
    const cap = RULES.find(r => r.id === ruleId)?.cap ?? pts
    deduction += Math.min(pts, cap)
  }
  const score = Math.max(0, Math.min(100, 100 - deduction))
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F'
  findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || a.file.localeCompare(b.file) || a.line - b.line)

  const counts = { critical: 0, high: 0, medium: 0, low: 0 }
  for (const f of findings) counts[f.severity]++

  return {
    tool: 'dsh-plugin-sentry',
    version: '0.1.1',
    target: root,
    name: pkg?.name ?? basename(root),
    packageVersion: pkg?.version ?? null,
    scannedAt: new Date().toISOString(),
    filesScanned: scanned,
    bytesScanned: bytes,
    scanComplete: !scanState.truncated,
    scanLimits: { ...limits, ...scanState },
    score, grade, counts,
    permissions,
    declaredPermissions: declared,
    permissionsDeclared: declared !== null,
    undeclaredPermissions: undeclared,
    domains: [...domains].sort(),
    findings,
    // Verdict wording must match the evidence: an F reached by accumulating
    // lower-severity findings must not claim critical patterns exist.
    verdict: (grade === 'A' ? 'Looks clean. Still skim the source before installing.'
      : grade === 'B' ? 'Probably fine. Review the flagged lines first.'
      : grade === 'C' ? 'Caution. Read every high-severity finding before installing.'
      : grade === 'D' ? 'Risky. Do not install unless you can explain every finding.'
      : counts.critical > 0 ? 'Do not install. Critical patterns present.'
      : 'Do not install. Accumulated findings reach the lowest grade even without a single critical pattern.')
      + (scanState.truncated ? ' Scan was incomplete (resource limits reached); unscanned code may hide more.' : ''),
  }
}

function mkFinding(rule, severity, points, permission, file, line, title, advice, evidence) {
  return { rule, severity, points, permission, file, line, title, advice, evidence: redact(evidence ?? '') }
}

/**
 * Audit a local path, an npm spec (name@version), or a git URL.
 * Remote targets are fetched WITHOUT running install scripts, scanned, then deleted.
 */
export async function auditTarget(target) {
  const local = resolve(target)
  try { await stat(local); return await auditDirectory(local) } catch { /* not local */ }

  const tmp = await mkdtemp(join(tmpdir(), 'dsh-plugin-sentry-'))
  try {
    if (/^(https?:\/\/|git@|github:)/.test(target)) {
      const url = target.startsWith('github:') ? `https://github.com/${target.slice(7)}.git` : target
      await run('git', ['clone', '--depth', '1', '--', url, join(tmp, 'pkg')], { timeout: 120000 })
      return await auditDirectory(join(tmp, 'pkg'))
    }
    // npm spec: pack with scripts disabled, extract tarball
    const { stdout } = await run('npm', ['pack', target, '--ignore-scripts', '--pack-destination', tmp], { timeout: 120000 })
    const tarball = join(tmp, stdout.trim().split('\n').pop())
    await run('tar', ['-xzf', tarball, '-C', tmp], { timeout: 60000 })
    return await auditDirectory(join(tmp, 'package'))
  } finally {
    await rm(tmp, { recursive: true, force: true })
  }
}
