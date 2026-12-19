//! Lint private scripts first. Only projected findings and verified source
//! coordinates may reach a formatter. File rewrites stay with the command.
use super::{BLUE, BOLD, DIM, Format, Out, sarif};
use culprit_core::{Finding, Report, ResolvedSnapshot};
use culprit_model::{AdvicePresentation, FindingId};
use culprit_model::{ResolvedEngine, error::Result, t};
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Component, Path};

const INLINE_NAME: &str = "migration.sql";

#[derive(Default)]
pub(crate) struct LintPublication {
    entries: Vec<(Finding, Annotation)>,
    ordinals: BTreeMap<String, usize>,
}

/// Offsets in the original document are diagnostics only. A published range
/// carries no source SQL and cannot authorize an edit to the private document.
#[derive(Serialize)]
pub(crate) struct Annotation {
    #[serde(skip)]
    rule_id: String,
    uri: String,
    start: usize,
    end: usize,
    line: usize,
}

impl LintPublication {
    pub(crate) fn check(&mut self, snapshot: &ResolvedSnapshot<'_>, sql: &str, file: Option<&Path>) -> Result<()> {
        let findings = culprit_workspace::lint_sql_in(snapshot, sql)?;
        if findings.is_empty() {
            return Ok(());
        }
        let source = sql.encode_utf16().collect::<Vec<_>>();
        let uri = file.and_then(relative_uri).unwrap_or_else(|| INLINE_NAME.into());
        for finding in findings {
            let annotation = Annotation::verified(&finding, &source, &uri)?;
            let mut shown = culprit_core::redact::redact_finding_in(&finding, snapshot)?;
            // The producer names the rule. An unrelated diagnostic must not change its
            // fingerprint, and no part of the caller's subject is signed or echoed.
            let ordinal = self.ordinals.entry(annotation.rule_id.clone()).or_default();
            *ordinal += 1;
            shown.id = FindingId::parse(&format!("lint:{}:{ordinal}", annotation.rule_id))?;
            self.entries.push((shown, annotation));
        }
        Ok(())
    }

    pub(crate) fn into_parts(self) -> (Vec<Finding>, Vec<Annotation>) {
        self.entries.into_iter().unzip()
    }
}

impl Annotation {
    fn verified(finding: &Finding, source: &[u16], uri: &str) -> Result<Self> {
        let statement = finding
            .facts
            .statement
            .as_ref()
            .filter(|statement| {
                statement.line > 0
                    && statement.start < statement.end
                    && source
                        .get(statement.start..statement.end)
                        .is_some_and(|units| units.iter().copied().eq(statement.sql.encode_utf16()))
            })
            .ok_or_else(|| culprit_model::error::Error::invalid(t!("collection.invalid_source")))?;
        Ok(Self {
            rule_id: sarif::rule_id_for(finding),
            uri: uri.into(),
            start: statement.start,
            end: statement.end,
            line: statement.line,
        })
    }
}

/// PR annotations use workspace-relative paths. Never publish an absolute
/// local path or follow a parent component outside the working directory.
fn relative_uri(file: &Path) -> Option<String> {
    let relative = if file.is_absolute() { file.strip_prefix(std::env::current_dir().ok()?).ok()? } else { file };
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            Component::CurDir => continue,
            Component::Normal(name) => {
                let name = name.to_str()?;
                if name.contains([':', '\\', '?', '#', '%', '`']) || name.chars().any(char::is_control) {
                    return None;
                }
                parts.push(name);
            }
            _ => return None,
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

impl Out {
    pub(crate) fn lint_sql(&self, report: &Report, annotations: &[Annotation], engine: ResolvedEngine) -> Result<()> {
        let target = AdvicePresentation::redacted_for(engine);
        let diagnostics = report.findings.iter().zip(annotations);
        if self.format == Format::Sarif {
            let rows = diagnostics.map(|(finding, annotation)| sarif::Diagnostic {
                finding,
                rule_id: annotation.rule_id.clone(),
                uri: &annotation.uri,
                start_line: annotation.line,
            });
            self.json(&sarif::diagnostics_sarif(target, rows)?);
            return Ok(());
        }
        if self.format == Format::Json {
            #[derive(Serialize)]
            struct Diagnostic<'a> {
                #[serde(flatten)]
                finding: &'a Finding,
                location: &'a Annotation,
            }
            let rows = diagnostics.map(|(finding, location)| Diagnostic { finding, location }).collect::<Vec<_>>();
            let summary = culprit_model::present_json_value(&report.summary, target)?;
            let findings = culprit_model::present_json_value(&rows, target)?;
            self.json(&json!({ "summary": summary, "findings": findings }));
            return Ok(());
        }
        if self.format == Format::Md {
            // A lint result has no scan sections, original database banner or connection metadata.
            let mut md = format!("**{}**\n", report.summary.headline);
            for (i, (f, annotation)) in diagnostics.enumerate() {
                md.push_str(&format!(
                    "\n### {}. {}\n\n`{}:{}`\n\n{}\n",
                    i + 1,
                    f.title,
                    annotation.uri,
                    annotation.line,
                    f.summary
                ));
                if let Some(fix) = &f.fix {
                    md.push_str(&format!("\n**{}** {}\n", t!("cli.fix"), fix.summary));
                    if let Some(sql) = &fix.sql {
                        let sql = target.present_suggested(sql)?;
                        md.push_str(&format!("\n```sql\n{}\n```\n", sql.trim()));
                    }
                }
            }
            self.text(format_args!("{md}"));
            return Ok(());
        }
        self.line(self.paint(BOLD, &report.summary.headline));
        for (i, (f, annotation)) in report.findings.iter().zip(annotations).enumerate() {
            self.line("");
            self.line(format_args!(
                "{:>3}  {}  {}  {}",
                i + 1,
                self.severity_mark(f.severity),
                self.paint(BOLD, &f.title),
                self.paint(DIM, &format!("· {}", f.impact.label))
            ));
            self.line(format_args!("       {}  {}:{}", self.paint(DIM, &f.id), annotation.uri, annotation.line));
            self.line(format_args!("       {}", f.summary));
            if let Some(fix) = &f.fix {
                self.line(format_args!("       {} {}", self.paint(BOLD, &t!("cli.fix")), fix.summary));
                if let Some(sql) = &fix.sql {
                    for line in target.present_suggested(sql)?.lines() {
                        self.line(format_args!("           {}", self.paint(BLUE, line)));
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_relative_migration_names_can_locate_repo_files() {
        assert_eq!(relative_uri(Path::new("./migrations/step.sql")).as_deref(), Some("migrations/step.sql"));
        for unsafe_path in [
            "../secret.sql",
            "migrations/../../secret.sql",
            "file:secret.sql",
            "bad\nname.sql",
            "migrations/%2e%2e/file.sql",
            "migrations/%2Fsecret.sql",
            "..\\secret.sql",
        ] {
            assert_eq!(relative_uri(Path::new(unsafe_path)), None);
        }
    }
}
