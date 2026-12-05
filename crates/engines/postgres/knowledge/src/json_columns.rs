//! Identify legacy text-backed JSON columns on a large non-partition table.

use culprit_check_kit::{
    Evidence, MetricEvidence, MetricValue, Wording, Words,
    table_advice::{NativeTableAdvice, TableAdvice},
    workload_finding::number,
};
use culprit_model::{
    Fix, MetricKey, Unit,
    catalog::{ColumnInfo, TableStat},
    finding::{Subject, SubjectKind},
    format, key, t,
};

fn assess(table: &TableStat, rows: f64, catalog: &[ColumnInfo]) -> Option<TableAdvice> {
    if rows < 100_000.0 || rows.is_nan() {
        return None;
    }
    let columns: Vec<_> = catalog
        .iter()
        .filter(|column| {
            column.schema.eq_ignore_ascii_case(&table.schema)
                && column.table.eq_ignore_ascii_case(&table.name)
                && column.data_type.trim().eq_ignore_ascii_case("json")
        })
        .map(|column| column.name.clone())
        .collect();
    let first = columns.first()?;
    let qualified = table.qualified();
    Some(TableAdvice {
        subject_key: format!("json-column:{qualified}.{}", columns.join(",")),
        subject: Subject { kind: SubjectKind::Table, name: qualified },
        evidence: Evidence {
            metrics: vec![
                number(key!("check.large_rows.json.metric.rows"), rows, Unit::Rows),
                MetricEvidence {
                    key: Some(
                        MetricKey::parse(key!("check.large_rows.json.metric.column")).expect("declared metric key"),
                    ),
                    value: MetricValue::Text(format!("{}.{first} (json)", table.name)),
                },
            ],
            ..Default::default()
        },
        schema: table.schema.clone(),
        table: table.name.clone(),
        columns,
        rows,
    })
}

pub static ADVICE: NativeTableAdvice = NativeTableAdvice { decide: assess, word };

fn word(wording: &Wording<'_>, case: &TableAdvice) -> Words {
    let rows = case.rows;
    let qual = &case.subject.name;
    let table = &case.table;
    let schema = &case.schema;
    let columns = &case.columns;
    let first = &columns[0];
    let target = wording.qualified_name(&[schema, table]);
    let column = wording.quote_identifier(first);
    let display = columns.join("`, `");
    Words {
        impact_label: t!("check.large_rows.json.impact"),
        title: t!(
            "check.large_rows.json.title",
            table = table,
            columns = columns.join(", "),
            rows = format::count(rows)
        ),
        summary: t!("check.large_rows.json.summary", table = qual, rows = format::count(rows), columns = &display),
        metric_labels: vec![t!("check.large_rows.json.metric.rows"), t!("check.large_rows.json.metric.column")],
        fix: Some(Fix {
            summary: t!("check.large_rows.json.fix", columns = &display, table = qual),
            sql: Some(format!("ALTER TABLE {target} ALTER COLUMN {column} TYPE jsonb USING {column}::jsonb;")),
            cost: Some(t!("check.large_rows.json.fix_cost")),
        }),
        verify: vec![t!("check.large_rows.json.verify", table = qual, column = first)],
        ..Default::default()
    }
}
