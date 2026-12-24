const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]))
const GRADE_COLOR = { A: '#34d399', B: '#a3e635', C: '#fbbf24', D: '#fb923c', F: '#f87171' }
const SEV_COLOR = { critical: '#f87171', high: '#fb923c', medium: '#fbbf24', low: '#94a3b8' }

export function renderReport(r) {
  const color = GRADE_COLOR[r.grade]
  const rows = r.findings.map(f => `
    <tr>
      <td><span class="sev" style="color:${SEV_COLOR[f.severity]}">${esc(f.severity)}</span></td>
      <td><div class="title">${esc(f.title)}</div><div class="advice">${esc(f.advice)}</div>
      ${f.evidence ? `<code>${esc(f.evidence)}</code>` : ''}</td>
      <td class="loc">${esc(f.file)}${f.line ? ':' + f.line : ''}</td>
    </tr>`).join('')
  const chips = r.permissions.map(p => `<span class="chip">${esc(p)}</span>`).join('') || '<span class="chip ok">none detected</span>'
  const domains = r.domains.map(d => `<span class="chip">${esc(d)}</span>`).join('') || '<span class="chip ok">none</span>'
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>dsh-plugin-sentry — ${esc(r.name)} — grade ${esc(r.grade)}</title>
<style>
*{box-sizing:border-box}body{margin:0;font:15px/1.55 -apple-system,'Segoe UI',Roboto,'PingFang SC','Microsoft YaHei',sans-serif;background:#0b0e14;color:#e5e9f0}
.wrap{max-width:960px;margin:0 auto;padding:40px 24px 64px}
.head{display:flex;gap:28px;align-items:center;flex-wrap:wrap}
.grade{width:128px;height:128px;border-radius:28px;display:grid;place-items:center;font-size:72px;font-weight:800;color:#0b0e14;background:${color};box-shadow:0 12px 44px ${color}55}
h1{margin:0;font-size:30px}h1 small{color:#8b94a7;font-size:16px;font-weight:500}
.verdict{font-size:18px;margin:6px 0 2px}.meta{color:#8b94a7;font-size:13px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin:28px 0}
.card{background:#131926;border:1px solid #232c3f;border-radius:14px;padding:14px 16px}
.card b{display:block;font-size:26px}.card span{color:#8b94a7;font-size:12px;text-transform:uppercase;letter-spacing:.06em}
h2{font-size:17px;margin:30px 0 10px}.chip{display:inline-block;background:#1a2233;border:1px solid #2a3550;border-radius:999px;padding:3px 12px;margin:0 6px 6px 0;font-size:13px}
.chip.ok{color:#34d399}
table{width:100%;border-collapse:collapse;background:#101623;border:1px solid #232c3f;border-radius:14px;overflow:hidden}
td{padding:12px 14px;border-top:1px solid #1c2536;vertical-align:top}tr:first-child td{border-top:0}
.sev{font-weight:700;text-transform:uppercase;font-size:12px;letter-spacing:.05em}
.title{font-weight:600}.advice{color:#9aa5ba;font-size:13px;margin-top:2px}
code{display:block;margin-top:8px;background:#0b0e14;border:1px solid #232c3f;border-radius:8px;padding:8px 10px;font-size:12.5px;white-space:pre-wrap;word-break:break-all;color:#c4b5fd}
.loc{color:#8b94a7;font-size:13px;white-space:nowrap}
footer{margin-top:36px;color:#69738a;font-size:13px}
</style></head><body><div class="wrap">
<div class="head"><div class="grade">${esc(r.grade)}</div>
<div><h1>${esc(r.name)} ${r.packageVersion ? `<small>v${esc(r.packageVersion)}</small>` : ''}</h1>
<div class="verdict">${esc(r.verdict)}</div>
<div class="meta">Score ${r.score}/100 · ${r.filesScanned} files scanned · ${esc(r.scannedAt.slice(0, 10))} · audited by dsh-plugin-sentry (static analysis, target code was not executed)</div></div></div>
<div class="cards">
<div class="card"><b style="color:${SEV_COLOR.critical}">${r.counts.critical}</b><span>critical</span></div>
<div class="card"><b style="color:${SEV_COLOR.high}">${r.counts.high}</b><span>high</span></div>
<div class="card"><b style="color:${SEV_COLOR.medium}">${r.counts.medium}</b><span>medium</span></div>
<div class="card"><b style="color:${SEV_COLOR.low}">${r.counts.low}</b><span>low</span></div>
<div class="card"><b>${r.score}</b><span>score / 100</span></div>
</div>
<h2>Detected permissions</h2><div>${chips}</div>
<h2>Declared permissions</h2><div>${r.declaredPermissions === null || r.declaredPermissions === undefined
  ? '<span class="chip">no declaration in manifest</span>'
  : r.declaredPermissions.length ? r.declaredPermissions.map(p => `<span class="chip">${esc(p)}</span>`).join('')
  : '<span class="chip">explicitly none</span>'}</div>
${r.scanComplete === false ? '<h2>Scan completeness</h2><p>Scan was <b>incomplete</b> — resource limits (total bytes / depth / deadline / file size) were reached. Unscanned code may hide additional findings; treat the grade as a lower bound on risk, not a clean bill.</p>' : ''}
<h2>Network domains referenced</h2><div>${domains}</div>
<h2>Findings (${r.findings.length})</h2>
${r.findings.length ? `<table>${rows}</table>` : '<p>No findings. </p>'}
<footer>Static heuristics, not a proof of safety. A clean grade means no known-dangerous patterns were found — always skim the source of anything you install. · dsh-plugin-sentry</footer>
</div></body></html>`
}
