#!/usr/bin/env node
import { writeFile } from 'node:fs/promises'
import { auditTarget } from '../src/audit.js'
import { renderReport } from '../src/report.js'

const args = process.argv.slice(2)
const target = args.find(a => !a.startsWith('--'))
const opt = name => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : undefined }

if (!target || args.includes('--help')) {
  console.log(`dsh-plugin-sentry — audit a DeepSeek Harness plugin before you install it.

Usage:
  npx dsh-plugin-sentry <path|npm-spec|git-url> [--html report.html] [--json] [--fail-on C]

Examples:
  npx dsh-plugin-sentry ./some-plugin
  npx dsh-plugin-sentry dsh-some-plugin@1.2.0 --html report.html
  npx dsh-plugin-sentry github:someone/dsh-plugin --fail-on B

Target code is never executed; remote targets are fetched with install scripts disabled.`)
  process.exit(target ? 0 : 1)
}

const r = await auditTarget(target)
if (args.includes('--json')) {
  console.log(JSON.stringify(r, null, 2))
} else {
  console.log(`\n  ${r.name}${r.packageVersion ? ' v' + r.packageVersion : ''}  —  grade ${r.grade} (${r.score}/100)`)
  console.log(`  ${r.verdict}`)
  console.log(`  ${r.filesScanned} files · critical ${r.counts.critical} · high ${r.counts.high} · medium ${r.counts.medium} · low ${r.counts.low}`)
  console.log(`  permissions: ${r.permissions.join(', ') || 'none detected'}`)
  if (r.domains.length) console.log(`  domains: ${r.domains.join(', ')}`)
  for (const f of r.findings.slice(0, 40)) {
    console.log(`  [${f.severity}] ${f.title} — ${f.file}${f.line ? ':' + f.line : ''}`)
  }
  if (r.findings.length > 40) console.log(`  …and ${r.findings.length - 40} more`)
  console.log('')
}
const html = opt('--html')
if (html) { await writeFile(html, renderReport(r), 'utf8'); console.log(`report written: ${html}`) }
const failOn = opt('--fail-on')
if (failOn && 'ABCDF'.indexOf(r.grade) > 'ABCDF'.indexOf(failOn.toUpperCase())) process.exit(2)
