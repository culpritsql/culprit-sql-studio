//! How a file is set up, as its pragmas say it.
use super::{FilePragma, PragmaRow, pragmas};
use crate::{
    own_scans::FileAnalysis,
    reads::{FILE_SOURCE, FileRead, Recipe, SharedRow},
    selected::SelectedRow,
    session::FileSession,
};
use culprit_model::Result;
use culprit_protocol::{
    RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    saved_scan::ScanUse,
};

impl SharedRow for PragmaRow {
    fn is_valid(&self) -> bool {
        self.value().is_ok()
    }

    fn publish(self) -> impl IntoIterator<Item = SelectedRow> {
        [SelectedRow::Setting(self)]
    }
}

pub struct Settings;

impl FileRead for Settings {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("sqlite.settings"),
        version: 1,
        purpose: RecipePurpose::Baseline,
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::NotYet("not measured yet"),
        on_standby: OnStandby::Answers,
        source: FILE_SOURCE,
        max_rows: 6,
        sql: &FilePragma::SQL,
    };
    type Row = PragmaRow;
    const READ_BY: ScanUse<FileAnalysis> = ScanUse::Shared;

    fn rows(file: &mut impl FileSession) -> Result<Option<Vec<PragmaRow>>> {
        pragmas(file).map(Some)
    }

    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str = "PRAGMA auto_vacuum = INCREMENTAL; CREATE TABLE orders(id INTEGER PRIMARY KEY);";
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "name": "auto_vacuum", "value": "2" })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_value_that_no_file_can_have_is_no_setting() {
        let row = |pragma, raw: &str| PragmaRow { pragma, raw: raw.into() };
        assert!(row(FilePragma::JournalMode, "wal").is_valid() && row(FilePragma::PageCount, "0").is_valid());
        assert!(!row(FilePragma::JournalMode, "sometimes").is_valid() && !row(FilePragma::PageCount, "-1").is_valid());
    }
}
