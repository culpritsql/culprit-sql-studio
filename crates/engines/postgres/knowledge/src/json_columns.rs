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

fn assess<'s>(table: &'s TableStat, rows: f64, catalog: &'s [ColumnInfo]) -> Option<TableAdvice<'s>> {
    if !rows.is_finite() || rows < 100_000.0 {
        return None;
    }
    let columns: Vec<_> = catalog
        .iter()
        .filter(|column| {
            column.schema == table.schema
                && column.table == table.name
                && column.data_type.trim().eq_ignore_ascii_case("json")
        })
        .collect();
    let first = &columns.first()?.name;
    let names = columns.iter().map(|column| column.name.as_str()).collect::<Vec<_>>();
    let qualified = table.qualified();
    Some(TableAdvice {
        subject_key: format!("json-column:{qualified}.{}", names.join(",")),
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
        table,
        columns,
        rows,
    })
}

pub static ADVICE: NativeTableAdvice = NativeTableAdvice { decide: assess, word };

fn word(_: &Wording<'_>, case: &TableAdvice<'_>) -> Words {
    let rows = case.rows;
    let qual = &case.subject.name;
    let table = &case.table.name;
    let schema = &case.table.schema;
    let columns = case.columns.iter().map(|column| column.name.as_str()).collect::<Vec<_>>();
    let first = columns[0];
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
            sql: Some(crate::maintenance_advice::convert_json(schema, table, first)),
            cost: Some(t!("check.large_rows.json.fix_cost")),
        }),
        verify: vec![t!("check.large_rows.json.verify", table = qual, column = first)],
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_json_advice_requires_the_exact_native_table_and_schema() {
        let table = crate::catalog_scan::project_table(
            &[("schema_name".into(), "Public".into()), ("table_name".into(), "Orders".into())].into(),
            |_| None,
        );
        let column = |schema: &str, table: &str, name: &str| ColumnInfo {
            schema: schema.into(),
            table: table.into(),
            name: name.into(),
            data_type: "json".into(),
            nullable: false,
            default: None,
            generated: false,
            ordinal: 1,
        };
        let mut catalog =
            vec![column("Public", "orders", "foreign_table"), column("public", "Orders", "foreign_schema")];
        assert!(assess(&table, 100_000.0, &catalog).is_none());
        catalog.push(column("Public", "Orders", "payload"));
        let advice = assess(&table, 100_000.0, &catalog).unwrap();
        assert_eq!(advice.columns.iter().map(|column| column.name.as_str()).collect::<Vec<_>>(), ["payload"]);
        assert_eq!(
            advice.catalog_refs(),
            vec![
                culprit_model::finding::CatalogObjectRef::from(&table),
                culprit_model::finding::CatalogObjectRef::from(&catalog[2]),
            ]
        );
    }
}
