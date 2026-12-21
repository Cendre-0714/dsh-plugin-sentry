import { writeFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import { defineTool } from '@deepseek-ai/dsh-tools'
import { auditTarget } from './src/audit.js'
import { renderReport } from './src/report.js'

export const name = 'dsh-plugin-sentry'
export const inject = ['tools']

function summarize(r) {
  const lines = [
    `${r.name}${r.packageVersion ? ' v' + r.packageVersion : ''}: grade ${r.grade} (${r.score}/100) — ${r.verdict}`,
    `files scanned: ${r.filesScanned}; critical ${r.counts.critical}, high ${r.counts.high}, medium ${r.counts.medium}, low ${r.counts.low}`,
    `permissions: ${r.permissions.join(', ') || 'none detected'}`,
  ]
  if (r.undeclaredPermissions.length) lines.push(`undeclared: ${r.undeclaredPermissions.join(', ')}`)
  if (r.domains.length) lines.push(`domains: ${r.domains.join(', ')}`)
  for (const f of r.findings.slice(0, 30)) {
    lines.push(`[${f.severity}] ${f.title} — ${f.file}${f.line ? ':' + f.line : ''}`)
  }
  if (r.findings.length > 30) lines.push(`…and ${r.findings.length - 30} more findings (use plugin_audit_report for the full list)`)
  return lines.join('\n')
}

export function apply(ctx) {
  ctx.tools.register(defineTool({
    name: 'plugin_audit',
    description: 'Statically audit a DeepSeek Harness plugin BEFORE installing it. Target may be a local directory, an npm package spec (name@version), or a git URL. Target code is never executed; remote targets are fetched with install scripts disabled. Returns a risk grade A-F, detected permissions, referenced domains, and evidence with file:line locations.',
    parameters: {
      target: { type: 'string', required: true, description: 'Local path, npm spec, or git URL of the plugin to audit' },
    },
    output: {
      schema: { type: 'string' },
      render: (_args, value) => [{ type: 'text', text: value }],
    },
    async execute(args) {
      return summarize(await auditTarget(args.target))
    },
  }))

  ctx.tools.register(defineTool({
    name: 'plugin_audit_report',
    description: 'Audit a plugin (local path, npm spec, or git URL) and write a self-contained HTML report that can be opened or shared as a screenshot. Returns the grade and the report file path.',
    parameters: {
      target: { type: 'string', required: true, description: 'Local path, npm spec, or git URL of the plugin to audit' },
      output_path: { type: 'string', description: 'Where to write the HTML report (default: ./dsh-plugin-sentry-report.html)' },
    },
    output: {
      schema: { type: 'string' },
      render: (_args, value) => [{ type: 'text', text: value }],
    },
    async execute(args) {
      const r = await auditTarget(args.target)
      const out = resolve(args.output_path ?? './dsh-plugin-sentry-report.html')
      await writeFile(out, renderReport(r), 'utf8')
      return `${summarize(r)}\nreport: ${out}`
    },
  }))
}
