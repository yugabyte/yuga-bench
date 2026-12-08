package report

import (
	"html/template"
	"io"
	"strings"

	"github.com/yugabyte/yuga-bench/internal/bench"
)

// HTML renders a single self-contained file (no external assets, so it works
// on air-gapped hosts and as an audit attachment).
func HTML(w io.Writer, r *bench.Report) error {
	return htmlTmpl.Execute(w, r)
}

var htmlTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"lower":   func(s bench.State) string { return strings.ToLower(string(s)) },
	"join":    strings.Join,
	"trim":    strings.TrimSpace,
	"profile": ProfileName,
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
.manual{background:var(--card);border-left:3px solid var(--line);padding:8px 12px;margin:12px 0}
.manual.bad{border-left-color:var(--fail)}.manual div{margin-top:4px}
.scroll{overflow-x:auto}
.profiles{border-collapse:collapse;margin:16px 0;width:100%;max-width:720px;font-variant-numeric:tabular-nums}
.profiles caption{text-align:left;color:var(--muted);font-size:12px;padding-bottom:4px}
.profiles th,.profiles td{text-align:right;padding:6px 10px;border-bottom:1px solid var(--line)}
.profiles th:first-child{text-align:left}.profiles thead th{color:var(--muted);font-weight:500;font-size:12px}
.profiles td{font-weight:600}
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
</div>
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
</div>
{{$group := ""}}
{{range .Results}}
{{if ne .Group $group}}{{$group = .Group}}<h2>{{.Group}} {{.GroupText}}</h2>{{end}}
<details class="row" data-state="{{lower .State}}">
<summary><span class="state {{lower .State}}">{{.State}}</span><span class="id">{{.ID}}</span><span>{{.Text}}</span>
<span class="tag">L{{.Level}}</span>{{if eq .Type "manual"}}<span class="tag">Manual</span>{{end}}</summary>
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
document.getElementById('filters').addEventListener('change',function(){
  var on={};this.querySelectorAll('input').forEach(function(i){on[i.value]=i.checked});
  document.querySelectorAll('.row').forEach(function(r){r.style.display=on[r.dataset.state]?'':'none'});
});
</script>
</body></html>
`))
