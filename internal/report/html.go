package report

import (
	"fmt"
	"html/template"
	"io"
	"strings"

	"github.com/yugabyte/yuga-bench/internal/bench"
)

// sectionCounts returns, per section, a summary such as "3 pass · 2 fail".
// States with no results are left out.
func sectionCounts(results []bench.Result) map[string]string {
	counts := map[string]map[bench.State]int{}
	for _, r := range results {
		if counts[r.Group] == nil {
			counts[r.Group] = map[bench.State]int{}
		}
		counts[r.Group][r.State]++
	}
	out := map[string]string{}
	for group, c := range counts {
		var parts []string
		for _, st := range []bench.State{bench.Pass, bench.Fail, bench.Warn, bench.Info, bench.Skip} {
			if c[st] > 0 {
				parts = append(parts, fmt.Sprintf("%d %s", c[st], strings.ToLower(string(st))))
			}
		}
		out[group] = strings.Join(parts, " · ")
	}
	return out
}

// HTML renders a single self-contained file (no external assets, so it works
// on air-gapped hosts and as an audit attachment).
func HTML(w io.Writer, r *bench.Report) error {
	return htmlTmpl.Execute(w, r)
}

var htmlTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"lower":      func(s bench.State) string { return strings.ToLower(string(s)) },
	"join":       strings.Join,
	"trim":       strings.TrimSpace,
	"profile":    ProfileName,
	"policy":     PolicySummary,
	"transition": Transition,
	"sections":   sectionCounts,
	"rows": func(r *bench.Report) []bench.Result {
		return append(append([]bench.Result{}, r.Results...), r.Extras...)
	},
	"add": func(a, b int) int { return a + b },
}).Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>yuga-bench report — {{.Metadata.Hostname}}</title>
<style>
:root{--bg:#fff;--fg:#1d2330;--muted:#5d6678;--line:#e3e6ec;--card:#f7f8fa;
--pass:#1f883d;--fail:#cf222e;--warn:#bf8700;--info:#0969da;--skip:#6e7781}
@media (prefers-color-scheme:dark){:root{--bg:#0f1115;--fg:#e6e8ec;--muted:#9aa3b2;--line:#262b35;--card:#171a21;
--pass:#3fb950;--fail:#f85149;--warn:#d29922;--info:#58a6ff;--skip:#8b949e}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px 16px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 8px;padding-bottom:6px;border-bottom:1px solid var(--line)}
.meta{color:var(--muted);margin-bottom:16px}.meta span{margin-right:16px;white-space:nowrap}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin:16px 0}
.tile{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 12px}
.tile b{display:block;font-size:22px}.tile small{color:var(--muted)}
.state{display:inline-block;min-width:46px;text-align:center;font-weight:600;font-size:12px;border-radius:4px;padding:1px 6px;color:#fff}
.pass{background:var(--pass)}.fail{background:var(--fail)}.warn{background:var(--warn)}.info{background:var(--info)}.skip{background:var(--skip)}
details{border:1px solid var(--line);border-radius:6px;margin:6px 0;background:var(--card)}
summary{cursor:pointer;padding:8px 10px;list-style:none;display:flex;gap:10px;align-items:baseline}
summary::-webkit-details-marker{display:none}.id{font-family:ui-monospace,Menlo,monospace;color:var(--muted);min-width:52px}
.body{padding:0 12px 10px 12px;border-top:1px solid var(--line)}
.body dt{font-weight:600;margin-top:8px}.body dd{margin:2px 0 0 0;white-space:pre-wrap;word-break:break-word}
code,.ev{font-family:ui-monospace,Menlo,monospace;font-size:12.5px}.ev li{margin:2px 0}
.tag{font-size:11px;color:var(--muted);border:1px solid var(--line);border-radius:4px;padding:0 5px}
.filters{margin:8px 0;display:flex;gap:6px;flex-wrap:wrap}.filters label{cursor:pointer;user-select:none}
.manual,.note{background:var(--card);border-left:3px solid var(--line);padding:8px 12px;margin:12px 0}
.manual.bad,.note.bad{border-left-color:var(--fail)}.manual div{margin-top:4px}
summary{flex-wrap:wrap}summary span{min-width:0;overflow-wrap:anywhere}
.cmp{background:var(--card);border-left:3px solid var(--pass);padding:8px 12px;margin:12px 0}
.cmp.bad{border-left-color:var(--fail)}.cmp .base{color:var(--muted);font-size:12.5px;margin-top:4px}
.cmp table{margin:8px 0 2px;max-width:none}.k-regressed{color:var(--fail)}.k-improved{color:var(--pass)}
.tag.was{border-color:var(--muted)}
.meta span.wrap{white-space:normal;word-break:break-word}
.profiles.overrides th,.profiles.overrides td{text-align:left;font-weight:400;word-break:break-word}
.scroll{overflow-x:auto}
.profiles{border-collapse:collapse;margin:16px 0;width:100%;max-width:720px;font-variant-numeric:tabular-nums}
.profiles caption{text-align:left;color:var(--muted);font-size:12px;padding-bottom:4px}
.profiles th,.profiles td{text-align:right;padding:6px 10px;border-bottom:1px solid var(--line)}
.profiles th:first-child{text-align:left}.profiles thead th{color:var(--muted);font-weight:500;font-size:12px}
.profiles td{font-weight:600}
h2 small{font-weight:400;font-size:12px;color:var(--muted);margin-left:8px}
.tools{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:8px 0}
.tools input[type=search]{flex:1;min-width:180px;max-width:360px;padding:5px 8px;font:inherit;color:var(--fg);background:var(--bg);border:1px solid var(--line);border-radius:6px}
.tools button{padding:5px 10px;font:inherit;color:var(--fg);background:var(--card);border:1px solid var(--line);border-radius:6px;cursor:pointer}
.tools button:hover{border-color:var(--muted)}
.tools input:focus-visible,.tools button:focus-visible,summary:focus-visible{outline:2px solid var(--info);outline-offset:1px}
#count{color:var(--muted);font-size:12px}
@media print{
:root{--bg:#fff;--fg:#1d2330;--muted:#5d6678;--line:#e3e6ec;--card:#fff;
--pass:#1f883d;--fail:#cf222e;--warn:#bf8700;--info:#0969da;--skip:#6e7781}
body{font-size:11px}main{max-width:none;padding:0}
.filters,.tools{display:none}
.tiles{grid-template-columns:repeat(6,1fr)}
.state{-webkit-print-color-adjust:exact;print-color-adjust:exact}
details,.tile,tr{break-inside:avoid}h2{break-after:avoid}
details::details-content{display:block;content-visibility:visible}
a{color:inherit;text-decoration:none}
}
.warnings{background:var(--card);border-left:3px solid var(--warn);padding:8px 12px;margin:12px 0}
</style>
</head>
<body><main>
<h1>{{.Metadata.BenchmarkTitle}} v{{.Metadata.BenchmarkVersion}}</h1>
<div class="meta">
<span>Node <b>{{.Metadata.Hostname}}</b></span>
<span>Roles {{join .Metadata.Roles ", "}}</span>
<span>YugabyteDB {{if .Metadata.YBVersion}}{{.Metadata.YBVersion}}{{else}}unknown{{end}}</span>
<span>Profile Level {{.Metadata.Level}}</span>
<span>{{.Metadata.StartedAt.Format "2006-01-02 15:04 MST"}}</span>
<span>{{.Metadata.Tool}} {{.Metadata.ToolVersion}}</span>
{{if .Metadata.Policy}}<span class="wrap">Policy {{policy .Metadata.Policy}}</span>{{end}}
</div>
{{if .Metadata.Policy}}{{if .Metadata.Policy.Overrides}}<div class="scroll"><table class="profiles overrides">
<caption>Policy overrides: these results were judged against values that differ from the benchmark defaults</caption>
<thead><tr><th scope="col">Key</th><th scope="col">Value used</th><th scope="col">Default</th></tr></thead>
<tbody>
{{range .Metadata.Policy.Overrides}}<tr><th scope="row"><code>{{.Key}}</code></th><td><code>{{.Value}}</code></td><td><code>{{.Default}}</code></td></tr>
{{end}}</tbody>
</table></div>{{end}}{{end}}
{{if .Metadata.Warnings}}<div class="warnings">{{range .Metadata.Warnings}}<div>{{.}}</div>{{end}}</div>{{end}}
<div class="tiles">
<div class="tile"><small>Automated compliance</small><b>{{printf "%.1f" .Totals.Score}}%</b><small>{{.Totals.Automated.Pass}} of {{.Totals.Automated.Assessed}} automated controls</small></div>
<div class="tile"><small>Pass</small><b style="color:var(--pass)">{{.Totals.Pass}}</b></div>
<div class="tile"><small>Fail</small><b style="color:var(--fail)">{{.Totals.Fail}}</b></div>
<div class="tile"><small>Warn</small><b style="color:var(--warn)">{{.Totals.Warn}}</b></div>
<div class="tile"><small>Info</small><b style="color:var(--info)">{{.Totals.Info}}</b></div>
<div class="tile"><small>Skip</small><b style="color:var(--skip)">{{.Totals.Skip}}</b></div>
</div>
{{if .Totals.Manual.Checks}}<div class="manual{{if .Totals.Manual.Fail}} bad{{end}}">
<b>Manual controls are not in the score.</b>
{{.Totals.Manual.Pass}} pass, <span{{if .Totals.Manual.Fail}} style="color:var(--fail);font-weight:600"{{end}}>{{.Totals.Manual.Fail}} fail</span>, {{.Totals.Manual.Review}} to review.
{{if .Totals.Manual.Fail}}<div>Failing: {{range .Results}}{{if and (eq .Type "manual") (eq .State "FAIL")}}<span class="tag" title="{{.Text}}">{{.ID}}</span> {{end}}{{end}}</div>{{end}}
</div>{{end}}
{{if or .Totals.Decided.Pass .Totals.Decided.Fail}}<div class="note{{if .Totals.Decided.Fail}} bad{{end}}">
<b>Every control with a verdict, automated and manual: {{printf "%.1f" .Totals.Decided.Score}}%.</b>
{{.Totals.Decided.Pass}} of {{add .Totals.Decided.Pass .Totals.Decided.Fail}} pass. This is not the CIS score; it also counts the manual controls yuga-bench could decide.
</div>{{end}}
{{with .Totals.Extras}}<div class="note{{if .Fail}} bad{{end}}">
<b>Beyond the CIS benchmark, in neither number.</b>
{{.Pass}} pass, <span{{if .Fail}} style="color:var(--fail);font-weight:600"{{end}}>{{.Fail}} fail</span>, {{.Review}} to review. See group X at the end.
</div>{{end}}
{{with .Comparison}}<div class="cmp{{if .Regressed}} bad{{end}}">
<b>Since {{.Baseline.StartedAt.UTC.Format "2006-01-02 15:04 MST"}}:</b>
<span{{if .Regressed}} style="color:var(--fail);font-weight:600"{{end}}>{{.Regressed}} regressed</span>,
<span{{if .Improved}} style="color:var(--pass);font-weight:600"{{end}}>{{.Improved}} improved</span>, {{.Unchanged}} unchanged.
<div class="base">Baseline <code>{{.Baseline.File}}</code>: {{.Baseline.Totals.Pass}} pass, {{.Baseline.Totals.Fail}} fail, automated compliance {{printf "%.1f" .Baseline.Totals.Score}}%</div>
{{range .Warnings}}<div class="base">Note: {{.}}</div>{{end}}
{{if .Changes}}<div class="scroll"><table class="profiles overrides">
<thead><tr><th scope="col">Change</th><th scope="col">Control</th><th scope="col">Was → now</th><th scope="col">Title</th></tr></thead>
<tbody>
{{range .Changes}}<tr><td class="k-{{.Kind}}">{{.Kind}}</td><th scope="row"><code>{{.ID}}</code></th><td><code>{{transition .}}</code></td><td>{{.Text}}</td></tr>
{{end}}</tbody>
</table></div>{{end}}
</div>{{end}}
{{if gt (len .Totals.Profiles) 1}}
<div class="scroll"><table class="profiles">
<caption>By CIS profile</caption>
<thead><tr><th scope="col">Profile</th><th scope="col">Checks</th><th scope="col">Pass</th><th scope="col">Fail</th><th scope="col">Warn</th><th scope="col">Info</th><th scope="col">Skip</th><th scope="col">Automated compliance</th></tr></thead>
<tbody>
{{range .Totals.Profiles}}<tr><th scope="row">{{profile .Level}}</th><td>{{.Checks}}</td><td style="color:var(--pass)">{{.Pass}}</td><td style="color:var(--fail)">{{.Fail}}</td><td style="color:var(--warn)">{{.Warn}}</td><td style="color:var(--info)">{{.Info}}</td><td style="color:var(--skip)">{{.Skip}}</td><td>{{printf "%.1f" .Score}}%</td></tr>
{{end}}</tbody>
</table></div>
{{end}}
<div class="filters" id="filters">
<label><input type="checkbox" value="pass" checked> PASS</label>
<label><input type="checkbox" value="fail" checked> FAIL</label>
<label><input type="checkbox" value="warn" checked> WARN</label>
<label><input type="checkbox" value="info" checked> INFO</label>
<label><input type="checkbox" value="skip" checked> SKIP</label>
{{if .Comparison}}<label><input type="checkbox" id="chg"> Changed since baseline only</label>
{{end}}</div>
<div class="tools">
<input type="search" id="q" placeholder="Search controls, e.g. 5.7 or password" aria-label="Search controls">
<button type="button" id="expand">Expand all</button>
<button type="button" id="collapse">Collapse all</button>
<button type="button" id="print">Print</button>
<span id="count" aria-live="polite"></span>
</div>
{{$rows := rows .}}
{{$sections := sections $rows}}
{{$group := ""}}
{{range $rows}}
{{if ne .Group $group}}{{$group = .Group}}<h2 data-group="{{.Group}}">{{.Group}} {{.GroupText}}<small>{{index $sections .Group}}</small></h2>{{end}}
<details class="row" data-state="{{lower .State}}" data-group="{{.Group}}"{{if .Previous}} data-changed="1"{{end}}>
<summary><span class="state {{lower .State}}">{{.State}}</span><span class="id">{{.ID}}</span><span>{{.Text}}</span>
{{if .Extra}}<span class="tag">Beyond CIS</span>{{else}}<span class="tag">L{{.Level}}</span>{{end}}{{if eq .Type "manual"}}<span class="tag">Manual</span>{{end}}{{if .Previous}}<span class="tag was">was {{.Previous}}</span>{{end}}</summary>
<div class="body"><dl>
<dt>Result</dt><dd>{{.Reason}}</dd>
{{if .Expected}}<dt>Expected</dt><dd><code>{{.Expected}}</code></dd>{{end}}
{{if .Actual}}<dt>Actual</dt><dd><code>{{.Actual}}</code></dd>{{end}}
{{if .Evidence}}<dt>Evidence</dt><dd><ul class="ev">{{range .Evidence}}<li>{{.}}</li>{{end}}</ul></dd>{{end}}
{{if .Audit}}<dt>Audit</dt><dd>{{.Audit}}</dd>{{end}}
{{if .Remediation}}<dt>Remediation</dt><dd>{{trim .Remediation}}</dd>{{end}}
{{if .Notes}}<dt>Note</dt><dd>{{trim .Notes}}</dd>{{end}}
{{if .References}}<dt>References</dt><dd>{{range .References}}<div><a href="{{.}}">{{.}}</a></div>{{end}}</dd>{{end}}
</dl></div>
</details>
{{end}}
</main>
<script>
(function(){
  var rows=[].slice.call(document.querySelectorAll('.row'));
  var q=document.getElementById('q'),count=document.getElementById('count');
  function apply(){
    var on={};document.querySelectorAll('#filters input[value]').forEach(function(i){on[i.value]=i.checked});
    var chg=document.getElementById('chg'),only=chg&&chg.checked;
    var term=q.value.trim().toLowerCase(),shown=0,groups={};
    rows.forEach(function(r){
      var ok=on[r.dataset.state]&&(!only||r.dataset.changed)&&(!term||r.textContent.toLowerCase().indexOf(term)>=0);
      r.style.display=ok?'':'none';
      if(ok){shown++;groups[r.dataset.group]=1}
    });
    document.querySelectorAll('h2[data-group]').forEach(function(h){h.style.display=groups[h.dataset.group]?'':'none'});
    count.textContent=shown===rows.length?'':shown+' of '+rows.length+' controls shown';
  }
  function setOpen(v){rows.forEach(function(r){if(r.style.display!=='none')r.open=v})}
  document.getElementById('filters').addEventListener('change',apply);
  q.addEventListener('input',apply);
  document.getElementById('expand').addEventListener('click',function(){setOpen(true)});
  document.getElementById('collapse').addEventListener('click',function(){setOpen(false)});
  document.getElementById('print').addEventListener('click',function(){window.print()});
  // Paper has no way to open a row: print every visible finding expanded,
  // then put the rows back as they were.
  var was;
  window.addEventListener('beforeprint',function(){was=rows.map(function(r){return r.open});setOpen(true)});
  window.addEventListener('afterprint',function(){if(was)rows.forEach(function(r,i){r.open=was[i]})});
})();
</script>
</body></html>
`))
