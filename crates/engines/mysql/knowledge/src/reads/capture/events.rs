use crate::{
    capture_dataset::MysqlCaptureDataset,
    frozen_capture::FrozenCapture,
    grants::SHOW_GRANTS_SQL,
    instance::connection_context_sql,
    lock_capture::printed_time_sql,
    own_scans::ServerAnalysis,
    read_request::A_DATABASE,
    reads::{
        Approval, DeclaredRecipe, OnStandby, OwnRead, ReadId, ReadKind, Recipe, Repeats, SharedRead,
        acquire::{deadlocks, native_plan},
        capture::{
            database::DatabaseQuery,
            profile::{Approved, CaptureHost},
            recipes::rights::PROCESS,
        },
        native::{self, metadata, metadata::Metadata},
        session::{QueryRead, SESSION_SETUP_QUERIES},
    },
};
use culprit_model::{Profile, Result, parse_utc_instant, plan::digest};
use culprit_protocol::{
    CollectionBudget, CollectionStop, DatasetFields, DeadlockEvent, EventHistoryDescription, RecipePurpose,
    TelemetryCollection, history_bounds, recipes::RecipeSubject, saved_scan::ScanUse,
};

const MAX_DEADLOCK_ROWS: u32 = 16;
// The setup, which server it is before and after the read and once more at the end, SHOW ENGINE INNODB STATUS, and the
// conversion of its time.
const MAX_DEADLOCK_QUERIES: u32 =
    SESSION_SETUP_QUERIES + metadata::IDENTITY_QUERIES + 2 * metadata::CLOSING_IDENTITY_QUERIES + 3;
const MAX_PAGE_BYTES: u32 = 512 * 1024;
const MAX_TOTAL_BYTES: u32 = 4 * 1024 * 1024;

/// The server keeps only its last deadlock.
const DEADLOCKS: &str = "innodb-latest-deadlock";

pub fn bounded_budget(requested: &CollectionBudget) -> CollectionBudget {
    let mut budget = requested.clone();
    budget.max_snapshot_rows = budget.max_snapshot_rows.min(MAX_DEADLOCK_ROWS);
    budget.page_rows = budget.page_rows.min(MAX_DEADLOCK_ROWS).min(budget.max_snapshot_rows);
    budget.max_pages = budget.max_pages.min(MAX_DEADLOCK_ROWS);
    budget.page_bytes = budget.page_bytes.min(MAX_PAGE_BYTES);
    budget.total_bytes = budget.total_bytes.min(MAX_TOTAL_BYTES);
    budget.page_bytes = budget.page_bytes.min(budget.total_bytes);
    budget.max_sql_bytes = budget.max_sql_bytes.min(budget.total_bytes);
    budget.max_plan_bytes = budget.max_plan_bytes.min(budget.total_bytes);
    budget.max_queries = budget.max_queries.min(MAX_DEADLOCK_QUERIES);
    budget.statement_timeout_ms = budget.statement_timeout_ms.min(1_000);
    budget.total_timeout_ms = budget.total_timeout_ms.min(5_000);
    budget
}

pub struct DeadlockHistory {
    pub from: String,
    pub until: String,
}

impl DeclaredRecipe for DeadlockHistory {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.deadlock-history"),
        version: 3,
        purpose: RecipePurpose::Baseline,
        repeats: Repeats::AsForEveryEngine,
        approval: Approval::Measured(Approved::EVERY),
        on_standby: OnStandby::Answers,
        rights: PROCESS,
        limit: bounded_budget,
        statements: |_| {
            Ok(vec![connection_context_sql(), SHOW_GRANTS_SQL.into(), deadlocks::LATEST_SQL.into(), printed_time_sql()])
        },
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        vec![
            crate::reads::Recording::in_trouble("8.4.6", "Deadlock"),
            crate::reads::Recording::in_trouble("11.8.9-MariaDB", "Deadlock"),
        ]
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "host": "web-2", "session": "75", "victim": true })
    }
}

impl OwnRead for DeadlockHistory {
    const SUBJECTS: &'static [RecipeSubject] = A_DATABASE;
    const SOURCES: &'static [&'static str] = &[DEADLOCKS];
}

impl SharedRead for DeadlockHistory {
    const COLLECTS: TelemetryCollection<DatasetFields<MysqlCaptureDataset>> = TelemetryCollection::DeadlockHistory;
    const READ_BY: ScanUse<ServerAnalysis> = ScanUse::Shared;
}

impl DeadlockHistory {
    /// The window that somebody asked for, on the clock of a server where it is `now`.
    fn on_the_servers_clock(&self, now: &str) -> Result<Self> {
        let now = parse_utc_instant(now).map_err(|_| native::invalid())?;
        let asked = history_bounds(&self.from, &self.until)?;
        let (from, until) =
            EventHistoryDescription::window_on_the_servers_clock(asked, false, now).ok_or_else(native::invalid)?;
        Ok(Self { from: from.to_rfc3339(), until: until.to_rfc3339() })
    }

    fn retained_events(
        &self,
        status: &str,
        buffer: &str,
        at: &str,
        database: &str,
        profile: &Profile,
    ) -> Result<Vec<DeadlockEvent>> {
        if !native_plan::deadlocks::native_databases(buffer)?.contains(database) {
            return Ok(vec![]);
        }
        // The InnoDB clock has whole seconds, but the admitted half-open window can split a second.
        let (from, until) = history_bounds(&self.from, &self.until)?;
        let window = from..until;
        let mut records = vec![];
        for graph in native_plan::deadlocks::parse_at(buffer, Some(at.into())) {
            let at = graph.at.ok_or_else(native::invalid)?;
            let instant = parse_utc_instant(&at).map_err(|_| native::invalid())?;
            if !window.contains(&instant) {
                continue;
            }
            let mut event = DeadlockEvent {
                position: graph.id,
                file_id: digest(b"innodb-status-latest-deadlock-buffer"),
                // Actual byte offset in the native SHOW ENGINE response. The file ID names the retained buffer.
                file_offset: status.find(buffer).ok_or_else(native::invalid)?.to_string(),
                graph_ordinal: 0,
                at,
                processes: graph.processes,
                resources: graph.resources,
                pattern: graph.pattern,
            };
            event.redact_in(profile);
            if !event.is_valid() {
                return Err(native::invalid());
            }
            records.push(event);
        }
        DeadlockEvent::number_look_alikes(&mut records);
        Ok(records)
    }
}

impl DatabaseQuery for DeadlockHistory {
    type Context = Metadata;
    async fn observe(
        &self,
        reader: &mut impl QueryRead,
        host: &impl CaptureHost,
        _budget: &CollectionBudget,
    ) -> Result<(FrozenCapture, Self::Context)> {
        host.check_profile()?;
        let meta = metadata::read(reader, host.target(), None).await?;
        if host.profile().is_some() {
            super::settings_profile::verify_metadata(
                &meta,
                ReadKind::DeadlockHistory.declared().approved,
                host.profile(),
            )?;
        }
        let window = self.on_the_servers_clock(&meta.connection.at)?;
        let rows = reader.read(deadlocks::LATEST_SQL, vec![], 2).await?;
        if rows.len() != 1 {
            return Err(native::invalid());
        }
        let status = rows[0].text_around_statements("status")?;
        let records = if let Some(buffer) = native_plan::deadlocks::latest_section(&status) {
            let at = deadlocks::printed_at(reader, buffer).await?;
            // A deadlock without a certain time can't be put into the window, or be left out of it.
            let at = at.ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
            window.retained_events(&status, buffer, &at, &meta.connection.database_name, host.owner().spec())?
        } else {
            vec![]
        };
        let after = metadata::read(reader, host.target(), Some(&meta)).await?;
        if !meta.same_source(&after) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let database = meta.connection.database.clone();
        let history = EventHistoryDescription {
            from: window.from,
            until: window.until,
            observed_at: after.connection.at,
            retained_from: None,
            history_complete: false,
            read_until: None,
            next: None,
            unavailable_error: None,
        };

        Ok((FrozenCapture::Deadlocks { database, history, events: records }, meta))
    }
    async fn verify(
        &self,
        reader: &mut impl QueryRead,
        host: &impl CaptureHost,
        before: &Self::Context,
    ) -> Result<bool> {
        host.check_profile()?;
        let after = metadata::read(reader, host.target(), Some(before)).await?;
        if host.profile().is_some() {
            super::settings_profile::verify_metadata(
                &after,
                ReadKind::DeadlockHistory.declared().approved,
                host.profile(),
            )?;
        }
        Ok(before.same_source(&after))
    }
}

#[cfg(test)]
pub(in crate::reads) mod tests {
    use super::*;

    pub(in crate::reads) const STATUS: &str = "INNODB MONITOR OUTPUT
LATEST DETECTED DEADLOCK
2026-03-04 12:00:00 42
*** (1) TRANSACTION:
TRANSACTION 31, ACTIVE 1 sec
*** (1) HOLDS THE LOCK(S):
TABLE LOCK table `shop`.`orders` trx id 31 lock_mode X
*** (1) WAITING FOR THIS LOCK TO BE GRANTED:
TABLE LOCK table `shop`.`items` trx id 31 lock_mode X waiting
*** (2) TRANSACTION:
TRANSACTION 32, ACTIVE 1 sec
*** (2) HOLDS THE LOCK(S):
TABLE LOCK table `shop`.`items` trx id 32 lock_mode X
*** (2) WAITING FOR THIS LOCK TO BE GRANTED:
TABLE LOCK table `shop`.`orders` trx id 32 lock_mode X waiting
*** WE ROLL BACK TRANSACTION (2)
TRANSACTIONS
";

    /// The server's clock is two hours ahead of UTC.
    fn events(at: &str, from: &str, until: &str) -> Result<Vec<DeadlockEvent>> {
        let history = DeadlockHistory { from: from.into(), until: until.into() };
        let buffer = native_plan::deadlocks::latest_section(STATUS).unwrap();
        history.retained_events(STATUS, buffer, at, "shop", &culprit_mysql_portable::PROFILE)
    }

    #[test]
    fn retained_deadlocks_respect_offsets_and_nanosecond_window_edges() {
        let at = "2026-03-04T10:00:00Z";
        let after = "2026-03-04T10:00:00.000000001Z";
        let before = "2026-03-04T09:59:59Z";
        let later = "2026-03-04T10:00:01Z";
        let captured = events(at, "2026-03-04T12:00:00+02:00", after).unwrap();
        let [event] = captured.as_slice() else { panic!("the one-nanosecond window contains the event") };
        assert_eq!(event.at, at);
        assert_eq!(event.processes.len(), 2);
        assert_eq!(event.position, native_plan::deadlocks::parse_at(STATUS, None)[0].id, "as in the app");
        assert_eq!(events(at, before, after).unwrap(), captured);
        assert!(events(at, before, at).unwrap().is_empty());
        assert!(events(at, after, later).unwrap().is_empty());
        assert!(
            events(at, "2026-03-04T11:59:00Z", "2026-03-04T12:01:00Z").unwrap().is_empty(),
            "printed, not converted"
        );
    }

    /// Whoever asks can have a clock that is hours ahead of the server's.
    #[test]
    fn a_server_that_is_behind_gives_its_deadlock_for_a_window_that_it_doesnt_have_yet() {
        let at = "2026-03-04T10:00:00Z";
        let asked = |now| {
            let asked = DeadlockHistory { from: "2026-03-04T11:50:00Z".into(), until: "2026-03-04T12:00:00Z".into() };
            asked.on_the_servers_clock(now)
        };
        let DeadlockHistory { from, until } = asked("2026-03-04T10:01:00Z").unwrap();
        assert_eq!(events(at, &from, &until).unwrap().len(), 1);
        let DeadlockHistory { from, until } = asked("2026-03-04T12:00:30Z").unwrap();
        assert!(events(at, &from, &until).unwrap().is_empty(), "it was two hours ago there, too");
        assert!(asked("no time").is_err());
    }

    #[test]
    fn whoever_asks_up_to_the_present_gets_the_deadlock_of_a_moment_ago() {
        let (at, now) = ("2026-03-04T10:00:00Z", "2026-03-04T10:00:00.250000Z");
        let asked = DeadlockHistory { from: "2026-03-04T09:00:00Z".into(), until: now.into() };
        let DeadlockHistory { from, until } = asked.on_the_servers_clock(now).unwrap();
        assert_eq!(events(at, &from, &until).unwrap().len(), 1);
    }

    #[test]
    fn invalid_native_clock_or_bounds_do_not_become_an_empty_history() {
        let at = "2026-03-04T12:00:00Z";
        assert!(events("2026-03-04T12:99:00Z", at, "2026-03-04T12:00:01Z").is_err());
        assert!(events(at, at, at).is_err());
    }
}
