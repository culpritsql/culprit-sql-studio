//! The values that SQLite writes into a column when a statement names none.
use crate::{
    label,
    own_scans::FileAnalysis,
    reads::{FileRead, Recipe},
    session::FileSession,
};
use culprit_model::{
    EngineOwners, MeasurementScope, Result,
    catalog::{CatalogExpression, MAX_CATALOG_EXPRESSION_BYTES},
    derived_diagnosis::EvidenceUse,
    plan::digest,
};
use culprit_protocol::{
    DefinitionContentKind, RecipePurpose,
    declared_reads::{Approval, MaskedText, OnStandby, ReadId, ReadRow, Repeats, Shared, Texts},
    saved_scan::ScanUse,
};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use ts_rs::TS;

const DEFAULTS: &str = "/* culprit */ SELECT m.name,p.name,p.dflt_value FROM main.sqlite_schema m
 JOIN pragma_table_list t ON t.schema='main' AND t.name=m.name
 JOIN pragma_table_xinfo(CASE WHEN t.type='virtual' THEN NULL ELSE m.name END) p
 WHERE m.type='table' AND p.dflt_value IS NOT NULL ORDER BY m.name,p.cid";

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct ColumnDefault {
    pub table: String,
    pub column: String,
    pub definition: CatalogExpression,
}

impl ReadRow for ColumnDefault {
    const TEXTS: Texts<Self> = Texts::Masked(&[MaskedText {
        kind: DefinitionContentKind::Expression,
        at: "definition/payload",
        text: |default| Some(&default.definition.payload),
        mask: |default, grammar| default.definition.redact(grammar),
    }]);
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Database;

    fn key(&self) -> Result<String> {
        serde_json::to_vec(&(&self.table, &self.column)).map(|bytes| digest(&bytes)).map_err(|_| crate::invalid())
    }

    fn is_valid(&self) -> bool {
        label(&self.table) && label(&self.column) && self.definition.is_valid()
    }
}

pub struct ColumnDefaults;

impl FileRead for ColumnDefaults {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("sqlite.column-defaults"),
        version: 1,
        purpose: RecipePurpose::Baseline,
        repeats: Repeats::EverySeconds(3600),
        approval: Approval::NotYet("not measured yet"),
        on_standby: OnStandby::Answers,
        source: "column-defaults",
        max_rows: 10_000,
        sql: &[DEFAULTS],
    };
    type Row = ColumnDefault;
    // It explains a wrong value that no statement wrote.
    const READ_BY: ScanUse<FileAnalysis> = ScanUse::EvidenceOnly(EvidenceUse::Incidents);

    fn rows(file: &mut impl FileSession) -> Result<Option<Vec<ColumnDefault>>> {
        file.query(DEFAULTS, &[])?.iter().map(|row| decode(row)).collect::<Result<_>>().map(Some)
    }

    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str =
        "CREATE TABLE orders(id INTEGER PRIMARY KEY, state TEXT DEFAULT 'value of a customer',
        note TEXT, items INTEGER DEFAULT (1 + 1));";
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "table": "orders", "column": "items" })
    }
}

fn decode(row: &[Option<String>]) -> Result<ColumnDefault> {
    let [Some(table), Some(column), Some(definition)] = row else { return Err(crate::invalid()) };
    let grammar = culprit_sqlite_portable::PROFILE.grammar();
    Ok(ColumnDefault {
        table: table.clone(),
        column: column.clone(),
        definition: CatalogExpression::sql_for_grammar(&as_value(definition), grammar, MAX_CATALOG_EXPRESSION_BYTES),
    })
}

/// SQLite takes `DEFAULT word`, `DEFAULT "two words"` and `DEFAULT [two words]` for a text. The grammar takes each for a name,
/// which everybody may see.
fn as_value(default: &str) -> Cow<'_, str> {
    const NO_TEXT: [&str; 6] = ["NULL", "TRUE", "FALSE", "CURRENT_DATE", "CURRENT_TIME", "CURRENT_TIMESTAMP"];
    let is_word = !default.starts_with(|first: char| first.is_ascii_digit())
        && default.chars().all(|one| !one.is_ascii() || one.is_ascii_alphanumeric() || "_$".contains(one));
    let text = match default.as_bytes() {
        [b'"' | b'`' | b'[', .., _] => &default[1..default.len() - 1],
        _ if is_word && !NO_TEXT.iter().any(|word| word.eq_ignore_ascii_case(default)) => default,
        _ => return default.into(),
    };
    format!("'{}'", text.replace('\'', "''")).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_default_that_sqlite_takes_for_a_text_is_a_value_in_each_form() {
        let read =
            |default: &str| decode(&[Some("orders".into()), Some("state".into()), Some(default.into())]).unwrap();
        for text in ["Lovelace", "\"Lovelace\"", "[Lovelace]", "`Lovelace`"] {
            let text = read(text);
            assert_eq!(text, read("'Lovelace'"));
            assert!(!serde_json::to_string(&text).unwrap().contains("Lovelace"));
        }
        for no_text in ["NULL", "TRUE", "FALSE", "CURRENT_DATE", "CURRENT_TIME", "CURRENT_TIMESTAMP"] {
            assert_ne!(read(no_text), read(&format!("'{no_text}'")));
        }
    }

    #[test]
    fn a_long_default_leaves_its_column_without_it() {
        let read =
            |definition: &str| decode(&[Some("orders".into()), Some("state".into()), Some(definition.into())]).unwrap();
        let long = read(&"1".repeat(MAX_CATALOG_EXPRESSION_BYTES + 1));
        assert!(long.is_valid() && long.definition.native_sha256.is_none());
        assert_eq!(long.key().unwrap(), read("1").key().unwrap());
        assert!(decode(&[Some("orders".into()), None, Some("1".into())]).is_err());
    }
}
