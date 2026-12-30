//! How large a file and its write-ahead log are.
use super::{FileHealth, FilePragma, JournalMode, PragmaValue, pragmas};
use crate::{
    invalid,
    own_scans::FileAnalysis,
    reads::{FILE_SOURCE, FileRead, Recipe, SharedRow},
    selected::{SelectedRow, counter, gauge},
    session::FileSession,
};
use culprit_model::{NativeIdentity, Result, native_counters::CounterUnit};
use culprit_protocol::{
    RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    saved_scan::ScanUse,
};

/// The name of the write-ahead log among the gauges, and what measured it.
pub(crate) const WAL_GAUGE: &str = "wal-file";

impl SharedRow for FileHealth {
    fn is_valid(&self) -> bool {
        self.is_valid()
    }

    /// Each size is a gauge of its own. A file without a log has none for it.
    fn publish(self) -> impl IntoIterator<Item = SelectedRow> {
        let sizes = [
            (FilePragma::PageSize, self.page_size, CounterUnit::Bytes),
            (FilePragma::PageCount, self.pages, CounterUnit::Count),
            (FilePragma::FreelistCount, self.free_pages, CounterUnit::Count),
        ];
        let sizes = sizes.map(|(pragma, count, unit)| {
            let name = pragma.name();
            counter(FILE_SOURCE, NativeIdentity::new(name), vec![gauge(name, count, unit, FILE_SOURCE, name)])
        });
        let log = self.wal_bytes.map(|bytes| {
            let size = gauge("wal-file-bytes", bytes, CounterUnit::Bytes, WAL_GAUGE, "bytes");
            counter(FILE_SOURCE, NativeIdentity::new(WAL_GAUGE), vec![size])
        });
        sizes.into_iter().chain(log)
    }
}

pub struct Operational;

impl FileRead for Operational {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("sqlite.operational"),
        version: 1,
        purpose: RecipePurpose::Baseline,
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::NotYet("not measured yet"),
        on_standby: OnStandby::Answers,
        source: FILE_SOURCE,
        max_rows: 1,
        sql: &FilePragma::SQL,
    };
    type Row = FileHealth;
    const READ_BY: ScanUse<FileAnalysis> = ScanUse::Read(FileAnalysis::LogSize);

    fn rows(file: &mut impl FileSession) -> Result<Option<Vec<FileHealth>>> {
        let pragmas = pragmas(file)?;
        let value = |pragma| pragmas.iter().find(|row| row.pragma == pragma).ok_or_else(invalid)?.value();
        let PragmaValue::JournalMode(journal_mode) = value(FilePragma::JournalMode)? else { return Err(invalid()) };
        let count = |pragma| match value(pragma)? {
            PragmaValue::Count(count) => Ok(count),
            _ => Err(invalid()),
        };
        Ok(Some(vec![FileHealth {
            journal_mode,
            page_size: count(FilePragma::PageSize)?,
            pages: count(FilePragma::PageCount)?,
            free_pages: count(FilePragma::FreelistCount)?,
            wal_bytes: (journal_mode == JournalMode::Wal).then(|| file.wal_bytes()).transpose()?,
        }]))
    }

    #[cfg(any(test, feature = "native-test-support"))]
    const EXAMPLE: &'static str =
        "PRAGMA page_size = 8192; PRAGMA journal_mode = WAL; CREATE TABLE orders(id INTEGER PRIMARY KEY);";
    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "identity": { "id": "page_size" }, "counters": [{ "value": { "value": "8192" } }] })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{Answers, NativeRow, Session};
    use culprit_model::Counter;

    /// A file with a write-ahead log. [`Answers`] is one without, and nobody may ask it for the size.
    struct WithLog(Answers);

    impl Session for WithLog {
        fn query(&mut self, sql: &str, parameters: &[&str]) -> Result<Vec<NativeRow>> {
            self.0.query(sql, parameters)
        }
    }

    impl FileSession for WithLog {
        fn wal_bytes(&self) -> Result<Counter> {
            Ok(Counter::new(0))
        }
    }

    fn sizes(file: &mut impl FileSession) -> Vec<String> {
        let [health] = Operational::rows(file).unwrap().unwrap().try_into().unwrap();
        assert!(SharedRow::is_valid(&health));
        let name = |row| match row {
            SelectedRow::Counters { counters, .. } => counters.identity.id,
            _ => panic!("a size is a gauge"),
        };
        health.publish().into_iter().map(name).collect()
    }

    #[test]
    fn an_empty_log_is_a_size_and_a_file_without_one_has_none() {
        let pragmas = |journal: &str| {
            let values = [journal, "0", "4096", "2", "0", "UTF-8"];
            Answers(values.map(|value| vec![vec![Some(value.to_owned())]]).into())
        };
        assert_eq!(sizes(&mut pragmas("delete")), ["page_size", "page_count", "freelist_count"]);
        let with_log = sizes(&mut WithLog(pragmas("wal")));
        assert_eq!(with_log, ["page_size", "page_count", "freelist_count", "wal-file"]);
    }
}
