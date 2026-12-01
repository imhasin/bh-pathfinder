"""
Self-contained HTML report for `bh-pathfinder audit --html FILE`.

One file, no external requests (a CSP meta tag enforces that): severity
summary tiles that double as filters, findings grouped by severity as
collapsible sections, and a per-finding table of the affected objects with
Export CSV / Export JSON buttons (plus export-all). Every value that came
from AD is HTML-escaped when the tables are built, and the embedded data used
by the export buttons has <, > and & escaped so it can't break out of its
script tag.
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone

from .export import LEAD_COLUMNS, _columns  # noqa: F401  (shared column ordering)
from .misconfigs import OUT_OF_SCOPE, SEVERITIES

_SEV_LABEL = {s: s.capitalize() for s in SEVERITIES}


def _cell(v) -> str:
    if v is None or v == "":
        return ""
    if isinstance(v, bool):
        return "yes" if v else "no"
    return html.escape(str(v))


def _embed_json(obj) -> str:
    return (json.dumps(obj, default=str)
            .replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def _finding_html(f, idx: int) -> str:
    rows = f.rows or [{"object": o} for o in f.objects]
    cols = _columns(rows)
    head = "".join(f"<th>{html.escape(c.replace('_', ' '))}</th>" for c in cols)
    body = "".join(
        "<tr>" + "".join(f"<td>{_cell(r.get(c))}</td>" for c in cols) + "</tr>" for r in rows
    )
    refs = ""
    if f.refs:
        refs = "<p class='refs'><b>References:</b> " + "; ".join(html.escape(r) for r in f.refs) + "</p>"
    return f"""
<details class="finding sev-{f.severity}" data-sev="{f.severity}" data-idx="{idx}">
  <summary>
    <span class="badge">{_SEV_LABEL.get(f.severity, f.severity)}</span>
    <span class="ftitle">{html.escape(f.title)}</span>
    <span class="count">{len(f.objects)} affected</span>
    <span class="rid">{html.escape(f.rule_id)}</span>
  </summary>
  <div class="fbody">
    <p>{html.escape(f.detail)}</p>
    <p class="fix"><b>Fix:</b> {html.escape(f.fix)}</p>
    {refs}
    <div class="actions">
      <button type="button" data-export="csv" data-idx="{idx}">Export CSV</button>
      <button type="button" data-export="json" data-idx="{idx}">Export JSON</button>
    </div>
    <div class="tablewrap"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>
  </div>
</details>"""


def render_html(result, generated: datetime | None = None) -> str:
    generated = generated or datetime.now(timezone.utc)
    counts = {s: sum(1 for f in result.findings if f.severity == s) for s in SEVERITIES}
    objs = {s: sum(len(f.objects) for f in result.findings if f.severity == s) for s in SEVERITIES}
    data_summary = ", ".join(f"{n} {t.lower()}{'s' if n != 1 else ''}" for t, n in sorted(result.counts.items()))

    tiles = "".join(
        f'<button type="button" class="tile sev-{s}" data-filter="{s}" aria-pressed="false">'
        f'<span class="n">{counts[s]}</span><span class="l">{_SEV_LABEL[s]}</span>'
        f'<span class="o">{objs[s]} object(s)</span></button>'
        for s in SEVERITIES
    )

    sections = []
    idx_by_finding = {id(f): i for i, f in enumerate(result.findings)}
    for s in SEVERITIES:
        fs = [f for f in result.findings if f.severity == s]
        if not fs:
            continue
        sections.append(
            f'<section class="sevgroup" data-sev="{s}"><h2 class="sev-{s}">{_SEV_LABEL[s]} ({len(fs)})</h2>'
            + "".join(_finding_html(f, idx_by_finding[id(f)]) for f in fs) + "</section>"
        )
    if not sections:
        sections.append("<p>No misconfigurations found by the checks this data can support.</p>")

    skipped = "".join(f"<li><b>{html.escape(a)}</b>: {html.escape(b)}</li>" for a, b in result.skipped)
    oos = "".join(f"<li><b>{html.escape(a)}</b>: {html.escape(b)}</li>" for a, b in OUT_OF_SCOPE)

    payload = {
        "domain": result.domain,
        "generated": generated.strftime("%Y-%m-%d %H:%M UTC"),
        "findings": [{
            "rule_id": f.rule_id, "severity": f.severity, "category": f.category, "title": f.title,
            "detail": f.detail, "fix": f.fix, "refs": f.refs,
            "rows": f.rows or [{"object": o} for o in f.objects],
        } for f in result.findings],
    }

    return _TEMPLATE.format(
        domain=html.escape(result.domain),
        generated=html.escape(payload["generated"]),
        data_summary=html.escape(data_summary),
        tiles=tiles,
        sections="".join(sections),
        skipped=(f"<h3>Skipped checks</h3><p>Data not present in this collection:</p><ul>{skipped}</ul>"
                 if skipped else ""),
        oos=oos,
        data=_embed_json(payload),
        css=_CSS,
        js=_JS,
        total=len(result.findings),
    )


_CSS = """
:root{--bg:#fff;--fg:#1b1f24;--muted:#5b6571;--card:#f6f8fa;--line:#d0d7de;
--critical:#b4231a;--high:#d1481f;--medium:#b7791f;--low:#2f6f9f;--info:#6b7280}
@media (prefers-color-scheme:dark){:root{--bg:#0f1318;--fg:#e6e9ee;--muted:#9aa4b2;--card:#171d25;--line:#2b3440;
--critical:#ff6b61;--high:#ff8f5e;--medium:#e7b24a;--low:#6fb1e0;--info:#9aa4b2}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header,main,footer{max-width:1200px;margin:0 auto;padding:16px 20px}
h1{margin:0 0 4px;font-size:22px}.sub{color:var(--muted);margin:0}
.tiles{display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin:16px 0}
.tile{background:var(--card);border:1px solid var(--line);border-left-width:6px;border-radius:8px;padding:10px 12px;
text-align:left;color:var(--fg);cursor:pointer;display:flex;flex-direction:column}
.tile[aria-pressed=true]{outline:2px solid var(--fg)}
.tile .n{font-size:26px;font-weight:700}.tile .o{color:var(--muted);font-size:12px}
.sev-critical{border-color:var(--critical)}.sev-high{border-color:var(--high)}
.sev-medium{border-color:var(--medium)}.sev-low{border-color:var(--low)}.sev-info{border-color:var(--info)}
h2.sev-critical{color:var(--critical)}h2.sev-high{color:var(--high)}h2.sev-medium{color:var(--medium)}
h2.sev-low{color:var(--low)}h2.sev-info{color:var(--info)}h2{border-bottom:2px solid;padding-bottom:4px}
.toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:8px}
input[type=search]{flex:1;min-width:200px;padding:6px 10px;border:1px solid var(--line);border-radius:6px;
background:var(--bg);color:var(--fg)}
button{font:inherit;padding:5px 12px;border:1px solid var(--line);border-radius:6px;background:var(--card);
color:var(--fg);cursor:pointer}button:hover{border-color:var(--fg)}
details.finding{border:1px solid var(--line);border-left-width:6px;border-radius:8px;margin:8px 0;background:var(--card)}
summary{cursor:pointer;padding:8px 12px;display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
.badge{font-size:11px;font-weight:700;text-transform:uppercase;padding:1px 8px;border-radius:10px;color:#fff}
.sev-critical .badge{background:var(--critical)}.sev-high .badge{background:var(--high)}
.sev-medium .badge{background:var(--medium)}.sev-low .badge{background:var(--low)}.sev-info .badge{background:var(--info)}
.ftitle{font-weight:600}.count{color:var(--muted)}.rid{margin-left:auto;color:var(--muted);font:12px ui-monospace,monospace}
.fbody{padding:0 14px 12px}.actions{margin:8px 0}.actions button{margin-right:6px}
.tablewrap{overflow:auto;max-height:420px;border:1px solid var(--line);border-radius:6px;background:var(--bg)}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{padding:4px 10px;border-bottom:1px solid var(--line);text-align:left;white-space:nowrap}
th{position:sticky;top:0;background:var(--card);text-transform:capitalize}
td:first-child{white-space:normal;word-break:break-all}
footer{color:var(--muted);font-size:12px}.hidden{display:none!important}
@media print{.toolbar,.actions,.tiles{display:none}details.finding{break-inside:avoid}
details.finding:not([open])>.fbody{display:block}.tablewrap{max-height:none}}
@media (max-width:700px){.tiles{grid-template-columns:repeat(2,1fr)}}
"""

_JS = r"""
(function(){
var D=JSON.parse(document.getElementById('data').textContent);
function safe(v){if(v===null||v===undefined)return'';if(typeof v==='boolean')return v?'true':'false';
 v=String(v);return /^[=+\-@\t\r]/.test(v)?"'"+v:v}
function q(v){v=safe(v);return /[",\n\r]/.test(v)?'"'+v.replace(/"/g,'""')+'"':v}
function cols(rows,lead){var c=lead.slice();rows.forEach(function(r){Object.keys(r).forEach(function(k){
 if(c.indexOf(k)<0)c.push(k)})});var i=c.indexOf('object_id');if(i>=0){c.splice(i,1);c.push('object_id')}return c}
function toCsv(fs){var rows=[];fs.forEach(function(f){f.rows.forEach(function(r){
 var o={rule_id:f.rule_id,severity:f.severity,category:f.category,title:f.title};
 Object.keys(r).forEach(function(k){o[k]=r[k]});rows.push(o)})});
 var c=cols(rows,['rule_id','severity','category','title']);
 return [c.map(q).join(',')].concat(rows.map(function(r){return c.map(function(k){return q(r[k])}).join(',')})).join('\n')+'\n'}
function dl(name,text,type){var b=new Blob([text],{type:type+';charset=utf-8'});var a=document.createElement('a');
 a.href=URL.createObjectURL(b);a.download=name;document.body.appendChild(a);a.click();
 setTimeout(function(){URL.revokeObjectURL(a.href);a.remove()},500)}
function slug(s){return s.replace(/[^A-Za-z0-9._-]+/g,'_')}
document.addEventListener('click',function(e){
 var b=e.target.closest('button');if(!b)return;
 if(b.dataset.export){var f=D.findings[+b.dataset.idx],base=f.severity+'_'+slug(f.rule_id);
  if(b.dataset.export==='csv')dl(base+'.csv',toCsv([f]),'text/csv');
  else dl(base+'.json',JSON.stringify(f,null,2),'application/json');return}
 if(b.id==='all-csv')dl('all-findings.csv',toCsv(visible()),'text/csv');
 if(b.id==='all-json')dl('all-findings.json',JSON.stringify(visible(),null,2),'application/json');
 if(b.id==='expand')document.querySelectorAll('details.finding').forEach(function(d){if(!d.classList.contains('hidden'))d.open=true});
 if(b.id==='collapse')document.querySelectorAll('details.finding').forEach(function(d){d.open=false});
 if(b.id==='print')window.print();
 if(b.dataset.filter){var on=b.getAttribute('aria-pressed')!=='true';
  document.querySelectorAll('.tile').forEach(function(t){t.setAttribute('aria-pressed','false')});
  b.setAttribute('aria-pressed',on?'true':'false');sev=on?b.dataset.filter:'';apply()}
});
var sev='',term='';
function visible(){return D.findings.filter(function(f,i){var el=document.querySelector('details[data-idx="'+i+'"]');
 return el&&!el.classList.contains('hidden')})}
function apply(){document.querySelectorAll('details.finding').forEach(function(d){
 var ok=(!sev||d.dataset.sev===sev)&&(!term||d.textContent.toLowerCase().indexOf(term)>=0);d.classList.toggle('hidden',!ok)});
 document.querySelectorAll('.sevgroup').forEach(function(g){
 g.classList.toggle('hidden',!g.querySelector('details.finding:not(.hidden)'))})}
document.getElementById('search').addEventListener('input',function(e){term=e.target.value.toLowerCase();apply()});
})();
"""

_TEMPLATE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AD misconfiguration audit - {domain}</title>
<style>{css}</style></head><body>
<header>
<h1>AD misconfiguration audit - {domain}</h1>
<p class="sub">Generated {generated} by bh-pathfinder &middot; {total} finding(s) &middot; data: {data_summary}</p>
<div class="tiles">{tiles}</div>
<div class="toolbar">
<input type="search" id="search" placeholder="Filter findings and objects..." aria-label="Filter findings">
<button type="button" id="expand">Expand all</button><button type="button" id="collapse">Collapse all</button>
<button type="button" id="all-csv">Export all (CSV)</button><button type="button" id="all-json">Export all (JSON)</button>
<button type="button" id="print">Print</button>
</div></header>
<main>{sections}
<h3>Not assessable from BloodHound data</h3><ul>{oos}</ul>
{skipped}
</main>
<footer>Findings come from BloodHound collector data only; absence of a finding is not proof the setting is safe.
Exports respect the current severity tile / search filter.</footer>
<script id="data" type="application/json">{data}</script>
<script>{js}</script>
</body></html>
"""
