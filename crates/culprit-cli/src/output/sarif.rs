use std::collections::BTreeMap;

use culprit_core::Finding;
use culprit_model::Severity;
use culprit_model::reports::drift::{Drift, DriftKind, DriftPresence};
use serde_json::{Value, json};

pub(crate) fn findings_sarif(
    target: culprit_model::AdvicePresentation,
    findings: &[&Finding],
    sql_text: Option<&str>,
    file_uri: Option<&str>,
) -> culprit_model::error::Result<Value> {
    let owned: Vec<Finding> = findings.iter().map(|f| (*f).clone()).collect();
    let batch = [(file_uri, sql_text, owned.as_slice())];
    findings_sarif_batches(target, &batch)
}

pub(crate) fn findings_sarif_batches(
    target: culprit_model::AdvicePresentation,
    batches: &[(Option<&str>, Option<&str>, &[Finding])],
) -> culprit_model::error::Result<Value> {
    let diagnostics = batches.iter().flat_map(|(file_uri, sql_text, findings)| {
        let uri = file_uri.unwrap_or(if sql_text.is_some() { "migration.sql" } else { "database" });
        findings.iter().map(move |finding| Diagnostic {
            finding,
            rule_id: rule_id_for(finding),
            uri,
            start_line: sql_text.and_then(|sql| locate_finding_line(sql, finding)).unwrap_or(1),
        })
    });
    diagnostics_sarif(target, diagnostics)
}

pub(super) struct Diagnostic<'a> {
    pub finding: &'a Finding,
    pub rule_id: String,
    pub uri: &'a str,
    pub start_line: usize,
}

pub(super) fn diagnostics_sarif<'a>(
    target: culprit_model::AdvicePresentation,
    diagnostics: impl IntoIterator<Item = Diagnostic<'a>>,
) -> culprit_model::error::Result<Value> {
    let mut rules_by_id: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::new();
    for Diagnostic { finding: f, rule_id, uri, start_line } in diagnostics {
        rules_by_id.entry(rule_id.clone()).or_insert_with(|| {
            json!({
                "id": rule_id,
                "shortDescription": { "text": f.title },
                "defaultConfiguration": { "level": sarif_level(f.severity) }
            })
        });

        let mut text = format!("{}\n\n{}", f.title, f.summary);
        if let Some(fix) = &f.fix {
            text.push_str(&format!("\n\n{} {}", culprit_model::t!("cli.fix"), fix.summary));
            if let Some(sql) = &fix.sql {
                let sql = target.present_suggested(sql)?;
                text.push_str(&format!("\n```sql\n{sql}\n```"));
            }
        }

        results.push(json!({
            "ruleId": rule_id,
            "level": sarif_level(f.severity),
            "fingerprints": { "culpritFindingId": f.id },
            "message": { "text": text },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": uri },
                    "region": { "startLine": start_line }
                }
            }]
        }));
    }

    Ok(sarif_envelope(rules_by_id.into_values().collect(), results))
}

pub(crate) fn drift_sarif(
    drift: &Drift,
    policy: culprit_model::AdvicePresentation,
) -> culprit_model::error::Result<Value> {
    let mut rules_by_id: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::with_capacity(drift.items.len());
    let uri = format!("{}-vs-{}", drift.a.connection, drift.b.connection);

    for item in &drift.items {
        let kind_slug = match item.kind {
            DriftKind::Index => "index",
            DriftKind::Table => "table",
            DriftKind::Column => "column",
            DriftKind::Setting => "setting",
            DriftKind::Version => "version",
        };
        let rule_id = format!("drift:{kind_slug}");
        let level = match item.presence {
            DriftPresence::Renamed => "note",
            DriftPresence::Different | DriftPresence::OnlyA | DriftPresence::OnlyB => "warning",
        };
        rules_by_id.entry(rule_id.clone()).or_insert_with(|| {
            json!({
                "id": rule_id,
                "shortDescription": { "text": culprit_model::t!("cli.sarif.drift", kind = kind_slug) },
                "defaultConfiguration": { "level": level }
            })
        });

        let mut text = item.title.clone();
        if let (Some(sql), Some(target)) = (&item.sql, &item.sql_for) {
            let sql = policy.present_suggested(sql)?;
            text.push_str(&format!(
                "\n\n{}\n```sql\n{sql}\n```",
                culprit_model::t!("cli.sarif.align", target = target)
            ));
        }
        results.push(json!({
            "ruleId": rule_id,
            "level": level,
            "fingerprints": { "culpritDriftSubject": format!("{kind_slug}:{}", item.subject) },
            "message": { "text": text },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": uri },
                    "region": { "startLine": 1 }
                }
            }]
        }));
    }

    Ok(sarif_envelope(rules_by_id.into_values().collect(), results))
}

fn sarif_envelope(rules: Vec<Value>, results: Vec<Value>) -> Value {
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Culprit",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://culpritsql.com",
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}

pub(super) fn rule_id_for(f: &Finding) -> String {
    if let Some(rest) = f.id.strip_prefix("sql-lint:")
        && let Some((kind, _)) = rest.split_once(':')
    {
        return format!("sql-lint:{kind}");
    }
    f.check.to_string()
}

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

/// Find the 1-based line number in `sql` where the statement referenced by `f` starts.
fn locate_finding_line(sql: &str, f: &Finding) -> Option<usize> {
    let statement = f.facts.statement.as_ref()?;
    let units: Vec<u16> =
        sql.encode_utf16().skip(statement.start).take(statement.end.saturating_sub(statement.start)).collect();
    (String::from_utf16_lossy(&units) == statement.sql).then_some(statement.line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::Report;

    #[test]
    fn sarif_output_maps_lint_sql_findings_to_migration_file_and_line() {
        let report: Report = serde_json::from_str(include_str!("../../../../fixtures/pg-demo.report.json")).unwrap();
        let mut s = report.snapshot.clone();
        s.tables[0].rows = Some(500_000.0);
        let table = s.tables[0].name.clone();
        let sql = format!("-- migration header\nSELECT 1;\nCREATE INDEX idx_blocking ON {table} (created_at);\n");
        let roster = culprit_portable_roster::builtin_roster();
        let snapshot = culprit_workspace::resolve_snapshot(&s, &roster).unwrap();
        let findings = culprit_workspace::lint_sql_in(&snapshot, &sql).unwrap();
        let refs: Vec<&Finding> = findings.iter().collect();
        let target = culprit_model::AdvicePresentation::granted_for(snapshot.engine());
        let sarif = findings_sarif(target, &refs, Some(&sql), Some("migrations/0042_add_idx.sql")).unwrap();
        assert_eq!(sarif["version"], "2.1.0");
        let result = &sarif["runs"][0]["results"][0];
        assert_eq!(result["ruleId"], "sql-lint:blocking-index");
        assert_eq!(result["level"], "warning");
        assert_eq!(
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "migrations/0042_add_idx.sql"
        );
        assert_eq!(result["locations"][0]["physicalLocation"]["region"]["startLine"], 3);

        // Localized prose and repeated table names never select a source location.
        let mut localized = findings.clone();
        localized[0].summary = "Une autre phrase sans instruction SQL.".into();
        assert_eq!(locate_finding_line(&sql, &localized[0]), Some(3));
        assert_eq!(locate_finding_line(&format!("-- 😀\n{sql}"), &localized[0]), None);

        // Multi-file batches preserve each file's URI and line number independently.
        let sql2 = format!("-- second file\nCREATE INDEX idx_blocking_two ON {table} (created_at);\n");
        let findings2 = culprit_workspace::lint_sql_in(&snapshot, &sql2).unwrap();
        let batches = [
            (Some("migrations/0001_first.sql"), Some(sql.as_str()), findings.as_slice()),
            (Some("migrations/0002_second.sql"), Some(sql2.as_str()), findings2.as_slice()),
        ];
        let multi_sarif = findings_sarif_batches(target, &batches).unwrap();
        let results = multi_sarif["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "migrations/0001_first.sql"
        );
        assert_eq!(results[0]["locations"][0]["physicalLocation"]["region"]["startLine"], 3);
        assert_eq!(
            results[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "migrations/0002_second.sql"
        );
        assert_eq!(results[1]["locations"][0]["physicalLocation"]["region"]["startLine"], 2);
    }
}
