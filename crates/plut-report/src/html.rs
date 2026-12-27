//! Self-contained HTML security report (`--format html`).
//!
//! Produces a single standalone HTML file with zero external CDN dependencies: summary
//! cards, interactive filtering by severity/rule/search, exploit & remediation details,
//! CWE links, and source-to-sink traces.

use std::fmt::Write;
use std::time::Duration;

use plut_core::{Finding, Severity};

use crate::Tally;

/// Render findings and summary counts as a standalone HTML document.
#[must_use]
pub fn render(findings: &[Finding], tally: &Tally, elapsed: Duration) -> String {
    let mut out = String::with_capacity(8192);
    out.push_str(HEAD);

    let total = findings.len();
    let _ = write!(
        out,
        "<header class=\"top\">\
         <div class=\"brand\"><span class=\"logo\">Plut</span> Security Report</div>\
         <div class=\"meta\">{} files &middot; {} findings &middot; {}ms</div>\
         </header>\
         <section class=\"cards\">\
         <div class=\"card err\"><div class=\"num\">{}</div><div class=\"lbl\">Errors</div></div>\
         <div class=\"card warn\"><div class=\"num\">{}</div><div class=\"lbl\">Warnings</div></div>\
         <div class=\"card info\"><div class=\"num\">{}</div><div class=\"lbl\">Info</div></div>\
         <div class=\"card muted\"><div class=\"num\">{}</div><div class=\"lbl\">Suppressed</div></div>\
         <div class=\"card muted\"><div class=\"num\">{}</div><div class=\"lbl\">Baselined</div></div>\
         </section>\
         <section class=\"controls\">\
         <input id=\"q\" type=\"search\" placeholder=\"Filter by rule, file, CWE, or message...\" oninput=\"filterFindings()\">\
         <select id=\"sev\" onchange=\"filterFindings()\">\
         <option value=\"\">All severities</option>\
         <option value=\"error\">Error</option>\
         <option value=\"warning\">Warning</option>\
         <option value=\"info\">Info</option>\
         </select>\
         <span id=\"shown\" class=\"shown\">Showing {total} of {total}</span>\
         </section>\
         <main id=\"list\">",
        tally.files,
        total,
        elapsed.as_millis(),
        tally.errors,
        tally.warnings,
        tally.info,
        tally.suppressed,
        tally.baselined,
    );

    if findings.is_empty() {
        out.push_str(
            "<div class=\"empty\">No security findings reported. Run <code>plut surface</code> \
             or <code>plut --profile audit</code> for deeper review.</div>",
        );
    } else {
        for finding in findings {
            render_finding(&mut out, finding);
        }
    }

    out.push_str("</main>");
    out.push_str(SCRIPT);
    out.push_str("</body></html>\n");
    out
}

fn render_finding(out: &mut String, finding: &Finding) {
    let sev = finding.severity.as_str();
    let sev_class = match finding.severity {
        Severity::Error => "err",
        Severity::Warning => "warn",
        Severity::Info => "info",
    };
    let path = escape(&finding.path.display().to_string());
    let rule = escape(&finding.rule);
    let message = escape(&finding.message);
    let cwe_badge = finding.cwe.map_or_else(String::new, |cwe| {
        format!(
            "<a class=\"badge cwe\" href=\"https://cwe.mitre.org/data/definitions/{cwe}.html\" \
             target=\"_blank\" rel=\"noreferrer\">CWE-{cwe}</a>"
        )
    });

    let _ = write!(
        out,
        "<article class=\"finding\" data-sev=\"{sev}\" data-rule=\"{rule}\">\
         <div class=\"row\">\
         <span class=\"badge {sev_class}\">{sev}</span>\
         <span class=\"rule\">{rule}</span>\
         <span class=\"loc\">{path}:{}:{}</span>\
         <span class=\"badge conf\">{}</span>\
         {cwe_badge}\
         </div>\
         <p class=\"msg\">{message}</p>",
        finding.line,
        finding.column,
        finding.confidence.as_str(),
    );

    if let Some(help) = &finding.help {
        let _ = write!(
            out,
            "<div class=\"detail\"><strong>Help:</strong> {}</div>",
            escape(help)
        );
    }
    if let Some(exploit) = &finding.exploit {
        let _ = write!(
            out,
            "<div class=\"detail\"><strong>Exploit vector:</strong> {}</div>",
            escape(exploit)
        );
    }
    if let Some(remediation) = &finding.remediation {
        let _ = write!(
            out,
            "<div class=\"detail\"><strong>Remediation:</strong> {}</div>",
            escape(remediation)
        );
    }
    if !finding.trace.is_empty() {
        out.push_str("<ol class=\"trace\">");
        for step in &finding.trace {
            let _ = write!(
                out,
                "<li><code>{}:{}:{}</code> -- {}</li>",
                escape(&step.path.display().to_string()),
                step.line,
                step.column,
                escape(&step.label),
            );
        }
        out.push_str("</ol>");
    }

    out.push_str("</article>");
}

fn escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

const HEAD: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Plut Security Report</title>
<style>
:root{--bg:#0d1117;--panel:#161b22;--border:#30363d;--text:#e6edf3;--muted:#8b949e;--err:#f85149;--warn:#d29922;--info:#58a6ff;--accent:#79c0ff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:24px;max-width:1120px;margin:0 auto}
.top{display:flex;justify-content:space-between;align-items:baseline;border-bottom:1px solid var(--border);padding-bottom:14px;margin-bottom:20px}
.brand{font-size:20px;font-weight:700}.logo{color:var(--accent)}.meta{color:var(--muted)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-bottom:20px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:14px}
.card .num{font-size:26px;font-weight:700}.card .lbl{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.card.err .num{color:var(--err)}.card.warn .num{color:var(--warn)}.card.info .num{color:var(--info)}
.controls{display:flex;gap:10px;align-items:center;margin-bottom:18px;flex-wrap:wrap}
input,select{background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:8px 10px;font:inherit}
input{flex:1;min-width:220px}.shown{color:var(--muted);font-size:13px}
.finding{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:14px 16px;margin-bottom:12px}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:8px}
.badge{padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600;text-transform:uppercase}
.badge.err{background:rgba(248,81,73,.18);color:var(--err)}.badge.warn{background:rgba(210,153,34,.18);color:var(--warn)}
.badge.info{background:rgba(88,166,255,.18);color:var(--info)}.badge.conf{background:#21262d;color:var(--muted)}
.badge.cwe{background:#1f2d3d;color:var(--accent);text-decoration:none}
.rule{font-weight:700;font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.loc{color:var(--muted);font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px}
.msg{margin:4px 0 8px;font-size:15px}
.detail{color:#c9d1d9;font-size:13px;margin-top:6px}
.trace{margin:10px 0 0 18px;padding:0;color:var(--muted);font-size:13px}
.empty{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:28px;text-align:center;color:var(--muted)}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:#21262d;padding:1px 5px;border-radius:4px}
</style>
</head>
<body>
"#;

const SCRIPT: &str = r"<script>
function filterFindings(){
  const q=document.getElementById('q').value.toLowerCase();
  const sev=document.getElementById('sev').value;
  const items=document.querySelectorAll('.finding');
  let n=0;
  items.forEach(el=>{
    const ok=(!sev||el.dataset.sev===sev)&&(!q||el.textContent.toLowerCase().includes(q));
    el.style.display=ok?'':'none';
    if(ok)n++;
  });
  document.getElementById('shown').textContent='Showing '+n+' of '+items.length;
}
</script>";

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use plut_core::{Finding, Severity};

    use super::render;
    use crate::Tally;

    #[test]
    fn renders_escaped_standalone_html() {
        let finding = Finding {
            rule: "GB101".to_owned(),
            severity: Severity::Warning,
            cwe: Some(862),
            path: PathBuf::from("Shop.server.luau"),
            line: 12,
            column: 2,
            message: "value '<script>' reaches .Value".to_owned(),
            ..Default::default()
        };
        let tally = Tally::new(3, std::slice::from_ref(&finding));
        let html = render(&[finding], &tally, Duration::from_millis(12));
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("GB101"));
        assert!(html.contains("CWE-862"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("value '<script>'"));
    }
}
