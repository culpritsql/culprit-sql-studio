//! A large object copied into an INCLUDE list can duplicate most of a table.

use culprit_model::{catalog::ColumnInfo, format, i18n::Message, message};

/// INCLUDE columns left out of a suggestion because they hold large objects.
pub struct LargeIncludes {
    columns: Vec<String>,
    /// What the table keeps apart from its rows (LOB and row-overflow pages), where the scan read it.
    apart: Option<f64>,
}

impl LargeIncludes {
    /// The sentence that says what was left out of the INCLUDE list, and why.
    pub fn note(&self, schema: &str, table: &str) -> String {
        self.message(schema, table).render()
    }

    pub fn message(&self, schema: &str, table: &str) -> Message {
        let n = self.columns.len();
        let columns = format::list(&self.columns);
        match self.apart {
            Some(bytes) if bytes > 0.0 => message!(
                "check.missing_index.caveat.large_apart",
                columns = columns,
                n = n,
                table = format!("{schema}.{table}"),
                size = format::bytes(bytes)
            ),
            apart => message!(
                "check.missing_index.caveat.large",
                columns = columns,
                n = n,
                counted = if apart.is_some() { "yes" } else { "no" },
                table = format!("{schema}.{table}")
            ),
        }
    }
}

pub fn assess(
    catalog: &[ColumnInfo],
    schema: &str,
    table: &str,
    include: &mut Vec<String>,
    apart: Option<f64>,
) -> Option<LargeIncludes> {
    let is_large = |name: &str| {
        catalog
            .iter()
            .find(|c| {
                c.schema.eq_ignore_ascii_case(schema)
                    && c.table.eq_ignore_ascii_case(table)
                    && c.name.eq_ignore_ascii_case(name)
            })
            .is_some_and(|c| {
                let t = c.data_type.to_ascii_lowercase();
                t.contains("(max)") || matches!(t.as_str(), "text" | "ntext" | "image" | "xml" | "json")
            })
    };
    let large: Vec<String> = include.iter().filter(|c| is_large(c)).cloned().collect();
    if large.is_empty() {
        return None;
    }
    include.retain(|c| !is_large(c));
    Some(LargeIncludes { columns: large, apart })
}
