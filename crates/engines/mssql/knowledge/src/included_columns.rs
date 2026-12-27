//! A large object copied into an INCLUDE list can duplicate most of a table.

use culprit_model::{
    catalog::ColumnInfo,
    i18n::{Message, MessageValue},
    message,
};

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
        let columns = MessageValue::list(&self.columns);
        match self.apart {
            Some(bytes) if bytes > 0.0 => message!(
                "check.missing_index.caveat.large_apart",
                columns = columns,
                n = n,
                table = format!("{schema}.{table}"),
                size = MessageValue::Bytes(bytes)
            ),
            apart => message!(
                "check.missing_index.caveat.large",
                columns = columns,
                n = n,
                counted = MessageValue::keyword(if apart.is_some() { "yes" } else { "no" }),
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

/// Keep the existing observation and its table's stored allocation together.
pub fn omit_large_message(
    catalog: &[ColumnInfo],
    lob_bytes: Option<f64>,
    overflow_bytes: Option<f64>,
    schema: &str,
    table: &str,
    include: &mut Vec<String>,
) -> Option<Message> {
    let apart = match (lob_bytes, overflow_bytes) {
        (None, None) => None,
        (lob, overflow) => Some(lob.unwrap_or(0.0) + overflow.unwrap_or(0.0)),
    };
    assess(catalog, schema, table, include, apart).map(|large| large.message(schema, table))
}

/// Keep the existing observation and its table's stored allocation together.
pub fn assess_for_engine(
    engine: &culprit_model::EngineId,
    catalog: &[ColumnInfo],
    lob_bytes: Option<f64>,
    overflow_bytes: Option<f64>,
    schema: &str,
    table: &str,
    include: &mut Vec<String>,
) -> Option<LargeIncludes> {
    if *engine != crate::ID {
        return None;
    }
    let apart = match (lob_bytes, overflow_bytes) {
        (None, None) => None,
        (lob, overflow) => Some(lob.unwrap_or(0.0) + overflow.unwrap_or(0.0)),
    };
    assess(catalog, schema, table, include, apart)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assess_for_engine_applies_only_to_mssql_and_sums_lob_and_overflow_bytes() {
        let columns = vec![
            ColumnInfo {
                schema: "dbo".into(),
                table: "orders".into(),
                name: "payload".into(),
                data_type: "nvarchar(max)".into(),
                nullable: true,
                generated: false,
                ordinal: 1,
                default: None,
            },
            ColumnInfo {
                schema: "dbo".into(),
                table: "orders".into(),
                name: "status".into(),
                data_type: "int".into(),
                nullable: false,
                generated: false,
                ordinal: 2,
                default: None,
            },
        ];
        let mut other_include = vec!["payload".into(), "status".into()];
        assert!(
            assess_for_engine(
                &culprit_model::EngineId::from_static("other-engine"),
                &columns,
                Some(1024.0),
                Some(2048.0),
                "dbo",
                "orders",
                &mut other_include
            )
            .is_none()
        );
        assert_eq!(other_include, vec!["payload", "status"]);

        let mut include = vec!["payload".into(), "status".into()];
        let large =
            assess_for_engine(&crate::ID, &columns, Some(1024.0), Some(2048.0), "dbo", "orders", &mut include).unwrap();
        assert_eq!(include, vec!["status"]);
        assert_eq!(large.apart, Some(3072.0));
        assert_eq!(large.columns, vec!["payload"]);
    }
}
