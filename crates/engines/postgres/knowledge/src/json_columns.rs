//! Identify legacy text-backed JSON columns on a large non-partition table.

use culprit_model::{Fix, Metric, Unit, catalog::ColumnInfo, format, key, t};

pub struct JsonColumns<'a> {
    schema: &'a str,
    table: &'a str,
    rows: f64,
    columns: Vec<&'a str>,
}

pub fn assess<'a>(schema: &'a str, table: &'a str, rows: f64, catalog: &'a [ColumnInfo]) -> Option<JsonColumns<'a>> {
    if rows < 100_000.0 || rows.is_nan() {
        return None;
    }
    let columns: Vec<_> = catalog
        .iter()
        .filter(|column| {
            column.schema.eq_ignore_ascii_case(schema)
                && column.table.eq_ignore_ascii_case(table)
                && column.data_type.trim().eq_ignore_ascii_case("json")
        })
        .map(|column| column.name.as_str())
        .collect();
    (!columns.is_empty()).then_some(JsonColumns { schema, table, rows, columns })
}

pub struct Explanation {
    pub key: String,
    pub table: String,
    pub impact: String,
    pub title: String,
    pub summary: String,
    pub metrics: Vec<Metric>,
    pub fix: Fix,
    pub verify: String,
}

impl JsonColumns<'_> {
    pub fn explain(
        self,
        qualified: impl FnOnce(&str, &str) -> String,
        quote: impl FnOnce(&str) -> String,
    ) -> Explanation {
        let Self { schema, table, rows, columns } = self;
        let qual = format!("{schema}.{table}");
        let first = columns[0];
        let target = qualified(schema, table);
        let column = quote(first);
        let display = columns.join("`, `");
        Explanation {
            key: format!("json-column:{qual}.{}", columns.join(",")),
            impact: t!("check.large_rows.json.impact"),
            title: t!(
                "check.large_rows.json.title",
                table = table,
                columns = columns.join(", "),
                rows = format::count(rows)
            ),
            summary: t!("check.large_rows.json.summary", table = &qual, rows = format::count(rows), columns = &display),
            metrics: vec![
                Metric::said(key!("check.large_rows.json.metric.rows"), rows, Unit::Rows),
                Metric::said_text(key!("check.large_rows.json.metric.column"), format!("{table}.{first} (json)")),
            ],
            fix: Fix {
                summary: t!("check.large_rows.json.fix", columns = &display, table = &qual),
                sql: Some(format!("ALTER TABLE {target} ALTER COLUMN {column} TYPE jsonb USING {column}::jsonb;")),
                cost: Some(t!("check.large_rows.json.fix_cost")),
            },
            verify: t!("check.large_rows.json.verify", table = &qual, column = first),
            table: qual,
        }
    }
}
