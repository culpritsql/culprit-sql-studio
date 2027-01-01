//! The last row IDs that a file has given out to its tables with `AUTOINCREMENT`.
use super::{exists, field, value};
use crate::{
    label,
    own_scans::FileAnalysis,
    reads::{FileRead, Recipe, SEQUENCE_SOURCE, SharedRow},
    selected::{SelectedRow, counter, gauge},
    session::FileSession,
};
use culprit_model::{Counter, EngineOwners, NativeIdentity, Result, native_counters::CounterUnit};
use culprit_protocol::{
    RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    saved_scan::ScanUse,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

const SEQUENCES: &str = "/* culprit */ SELECT name,seq FROM main.sqlite_sequence";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, TS, EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct SequenceRow {
    pub table: String,
    /// The stored high-water rowid, not the next value.
    pub last_rowid: Counter,
}

impl SharedRow for SequenceRow {
    fn is_valid(&self) -> bool {
        label(&self.table)
    }

    fn publish(self) -> impl IntoIterator<Item = SelectedRow> {
        let last = gauge("last-rowid", self.last_rowid, CounterUnit::Count, SEQUENCE_SOURCE, "seq");
        [counter(SEQUENCE_SOURCE, NativeIdentity::new(self.table), vec![last])]
    }
}

pub struct Sequences;

impl FileRead for Sequences {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("sqlite.sequences"),
        version: 1,
        purpose: RecipePurpose::Investigation,
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet("not measured yet"),
        on_standby: OnStandby::Answers,
        source: SEQUENCE_SOURCE,
        max_rows: 10_000,
        sql: &[super::SCHEMA_CONTAINS, SEQUENCES],
    };
    type Row = SequenceRow;
    const READ_BY: ScanUse<FileAnalysis> = ScanUse::Shared;

    fn rows(file: &mut impl FileSession) -> Result<Option<Vec<SequenceRow>>> {
        if !exists(file, SEQUENCE_SOURCE)? {
            return Ok(None);
        }
        let rows = file.query(SEQUENCES, &[])?;
        let decoded = rows
            .iter()
            .map(|row| Ok(SequenceRow { table: value(row, 0)?.into(), last_rowid: Counter::new(field(row, 1)?) }));
        decoded.collect::<Result<_>>().map(Some)
    }

    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = "CREATE TABLE orders(id INTEGER PRIMARY KEY AUTOINCREMENT);
        CREATE TABLE items(id INTEGER PRIMARY KEY AUTOINCREMENT);
        INSERT INTO orders VALUES (41); INSERT INTO items VALUES (7);";
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "identity": { "id": "orders" }, "counters": [{ "value": { "value": "41" } }] })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Answers;

    #[test]
    fn a_file_without_such_a_table_has_no_source_and_an_empty_table_has_no_rows() {
        let there = || vec![vec![Some("1".into())]];
        assert_eq!(Sequences::rows(&mut Answers(vec![vec![]])).unwrap(), None);
        assert_eq!(Sequences::rows(&mut Answers(vec![there(), vec![]])).unwrap(), Some(vec![]));
        let row = vec![Some("orders".into()), Some("-1".into())];
        assert!(Sequences::rows(&mut Answers(vec![there(), vec![row]])).is_err());
    }
}
