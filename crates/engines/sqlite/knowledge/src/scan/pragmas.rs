//! A file observation supplies the scan budget, database size, settings and WAL decision together.
use super::{ScanSession, journal_mode_unknown, pragma, pragmas_partial};
use crate::{
    file::{DBSTAT_PROBE, FilePragma, JournalMode, PragmaValue, SqliteFileHealth, full_file_budget_ms, full_read_ms},
    reads::{SETTINGS_SOURCE, WAL_SOURCE},
    session::Session,
};
use culprit_model::{Counter, Coverage, Error, catalog::Setting, i18n::Message};

#[derive(Default)]
pub(super) struct FilePragmas {
    settings: Vec<Setting>,
    journal_mode: Option<JournalMode>,
    pages: Option<Counter>,
    page_size: Option<Counter>,
}

impl FilePragmas {
    pub(super) fn read(session: &mut impl Session, keys: impl IntoIterator<Item = FilePragma>) -> Self {
        let mut observed = Self::default();
        for key in keys {
            let Ok((setting, value)) = pragma(session, key).and_then(|raw| key.measure(raw)) else { continue };
            match (key, value) {
                (_, PragmaValue::JournalMode(mode)) => observed.journal_mode = Some(mode),
                (FilePragma::PageCount, PragmaValue::Count(count)) => observed.pages = Some(count),
                (FilePragma::PageSize, PragmaValue::Count(bytes)) => observed.page_size = Some(bytes),
                _ => {}
            }
            observed.settings.push(setting);
        }
        observed
    }

    pub(super) fn database_bytes(&self) -> Option<Counter> {
        self.pages?.get().checked_mul(self.page_size?.get()).map(Counter::new)
    }

    pub(super) fn whole_file_budget(&self, session: &mut impl Session) -> Result<u32, Message> {
        self.budget(session.query(DBSTAT_PROBE, &[]).is_ok())
    }

    /// The same time, for a read that needs no `dbstat`.
    pub(super) fn read_budget(&self) -> Result<u32, Message> {
        self.budget(true)
    }

    fn budget(&self, dbstat: bool) -> Result<u32, Message> {
        full_file_budget_ms(dbstat, self.database_bytes(), self.strictest_mode())
    }

    /// The same time, for reads that can need less of the file, so its size doesn't matter.
    pub(super) fn full_read_ms(&self) -> u32 {
        full_read_ms(self.strictest_mode())
    }

    /// An unknown journal mode gets the stricter rollback budget without claiming that mode was observed.
    fn strictest_mode(&self) -> JournalMode {
        self.journal_mode.unwrap_or(JournalMode::Delete)
    }

    pub(super) fn project(
        self,
        session: &impl ScanSession,
        coverage: &mut Coverage,
    ) -> (Vec<Setting>, Option<SqliteFileHealth>) {
        if self.settings.len() == FilePragma::ALL.len() {
            coverage.completed(&SETTINGS_SOURCE, self.settings.len());
        } else {
            coverage.partial(&SETTINGS_SOURCE, pragmas_partial());
        }
        let wal = match self.journal_mode {
            Some(JournalMode::Wal) => Some(SqliteFileHealth {
                wal_bytes: coverage.read(&WAL_SOURCE, session.wal_bytes()).map(|bytes| bytes.get() as f64),
                before: None,
            }),
            Some(_) => {
                coverage.not_applicable(&WAL_SOURCE, culprit_model::message!("provider.sqlite.wal.not_wal"));
                None
            }
            None => {
                coverage.source_failed(&WAL_SOURCE, &Error::internal(journal_mode_unknown()));
                None
            }
        };
        (self.settings, wal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        invalid,
        session::{FileSession, NativeRow},
    };
    use culprit_model::SourceState;

    struct Script {
        journal: Option<&'static str>,
        reads: usize,
    }

    impl Session for Script {
        fn query(&mut self, sql: &str, _: &[&str]) -> culprit_model::Result<Vec<NativeRow>> {
            let value = match sql.rsplit('.').next().unwrap() {
                "journal_mode" => {
                    self.reads += 1;
                    self.journal.take().ok_or_else(invalid)?
                }
                "page_count" => "2",
                "page_size" => "4096",
                "auto_vacuum" | "freelist_count" => "0",
                "encoding" => "UTF-8",
                _ if sql == DBSTAT_PROBE => return Ok(Vec::new()),
                _ => panic!("unexpected statement {sql}"),
            };
            Ok(vec![vec![Some(value.into())]])
        }
    }

    impl ScanSession for Script {
        fn allow_whole_file(&mut self, _: u32) {
            panic!("the budget decision allows nothing yet")
        }

        fn read_whole_file(&mut self, _: &str, _: &[&str]) -> culprit_model::Result<Vec<NativeRow>> {
            panic!("the budget decision does not need a full file read")
        }
    }

    impl FileSession for Script {
        fn wal_bytes(&self) -> culprit_model::Result<Counter> {
            Ok(Counter::new(0))
        }
    }

    #[test]
    fn wal_and_settings_share_one_validated_read_even_when_a_second_read_would_fail() {
        for (mode, expected_state, expected_bytes) in [
            (Some("wal"), SourceState::Collected, Some(0.0)),
            (Some("delete"), SourceState::NotApplicable, None),
            (Some("broken"), SourceState::Unavailable, None),
            (None, SourceState::Unavailable, None),
        ] {
            let mut session = Script { journal: mode, reads: 0 };
            let mut coverage = Coverage::default();
            let measurements = FilePragmas::read(&mut session, FilePragma::ALL);
            assert_eq!(measurements.database_bytes(), Some(Counter::new(8192)));
            assert_eq!(
                measurements.whole_file_budget(&mut session).unwrap(),
                if mode == Some("wal") { 3000 } else { 500 }
            );
            let (settings, health) = measurements.project(&session, &mut coverage);
            assert_eq!(session.reads, 1);
            assert_eq!(health.and_then(|sample| sample.wal_bytes), expected_bytes);
            let (_, _, _, outcomes) = coverage.into_parts();
            let state = |name| outcomes.iter().find(|fact| fact.source == name).unwrap().state;
            assert_eq!(state(WAL_SOURCE.name), expected_state);
            if expected_state == SourceState::Unavailable {
                assert!(Setting::named(&settings, "journal_mode").is_none());
                assert_eq!(state(SETTINGS_SOURCE.name), SourceState::Partial);
            } else {
                assert_eq!(Setting::named(&settings, "journal_mode").unwrap().value, mode.unwrap());
                assert_eq!(state(SETTINGS_SOURCE.name), SourceState::Collected);
            }
        }
    }
}
