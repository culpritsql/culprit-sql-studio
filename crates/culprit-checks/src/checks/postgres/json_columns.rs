use crate::checks::signals::*;
use culprit_core::{Finding, SnapshotDraft as Snapshot};
use culprit_model::finding::{Category, Confidence, SubjectKind};
use culprit_model::{Fix, Metric, Severity, Unit, format, t};

/// Large PostgreSQL tables (`>= 100k` rows) that use the legacy text-backed `json` type instead of binary `jsonb`.
pub(crate) fn json_columns(snapshot: &Snapshot, access: EngineAccess) -> Vec<JsonColumns<'_>> {
    if access.id() != culprit_core::engine_ids::POSTGRES || snapshot.columns.is_empty() {
        return Vec::new();
    }
    snapshot
        .tables
        .iter()
        .filter(|t| t.partition_of.is_none())
        .filter_map(|t| {
            let rows = crate::checks::signals::large_rows::table_rows(t).filter(|r| *r >= 100_000.0)?;
            let columns: Vec<&str> = snapshot
                .columns
                .iter()
                .filter(|c| {
                    c.schema.eq_ignore_ascii_case(&t.schema)
                        && c.table.eq_ignore_ascii_case(&t.name)
                        && c.data_type.trim().eq_ignore_ascii_case("json")
                })
                .map(|c| c.name.as_str())
                .collect();
            (!columns.is_empty()).then_some(JsonColumns { access, table: t, rows, columns })
        })
        .collect()
}

pub(crate) fn json_finding(json: JsonColumns<'_>) -> Finding {
    let JsonColumns { access, table: t, rows, columns } = json;
    let qual = t.qualified();
    let first_col = columns[0];
    let mut f = finding(
        "large-rows",
        &format!("json-column:{qual}.{}", columns.join(",")),
        Category::Maintenance,
        subject(SubjectKind::Table, &qual),
    );
    f.actionability = culprit_core::Actionability::OptionalImprovement;
    f.severity = Severity::Low;
    f.impact.score = base_score(Severity::Low);
    f.impact.set_label(t!("check.large_rows.json.impact"));
    f.confidence = Confidence::High;
    f.title =
        t!("check.large_rows.json.title", table = &t.name, columns = columns.join(", "), rows = format::count(rows));
    f.summary =
        t!("check.large_rows.json.summary", table = &qual, rows = format::count(rows), columns = columns.join("`, `"));
    f.metrics.push(Metric::said(culprit_core::key!("check.large_rows.json.metric.rows"), rows, Unit::Rows));
    f.metrics.push(Metric::said_text(
        culprit_core::key!("check.large_rows.json.metric.column"),
        format!("{}.{first_col} (json)", t.name),
    ));
    let dialect = access.profile().dialect();
    let target = qualified_in(dialect, &t.schema, &t.name);
    let col_ident = quote_in(dialect, first_col);
    f.fix = Some(Fix {
        summary: t!("check.large_rows.json.fix", columns = columns.join("`, `"), table = &qual),
        sql: Some(format!("ALTER TABLE {target} ALTER COLUMN {col_ident} TYPE jsonb USING {col_ident}::jsonb;")),
        cost: Some(t!("check.large_rows.json.fix_cost")),
    });
    f.verify = vec![t!("check.large_rows.json.verify", table = &qual, column = first_col)];
    f
}
