//! SQL Server's rows from Extended Events. A shared copy keeps the client and loses the values of the statement.

use crate::{
    dataset::IncidentFamily,
    recorded_troubles::{RecordedAt, RecordedCase, RecordedKind, RecordedWords},
};
use culprit_check_kit::{
    incident_limit::{Extent, FailureWeight, IncidentLimit, LoggedFailure, RepeatedFailure},
    sections::failures::{LockFailure, RecordedFailure},
};
#[cfg(test)]
use culprit_model::SharedResourceIdentity;
use culprit_model::{
    DatabaseIdentity, Result, UtcInstant,
    coverage::{SourcePart, StateSourceCoverage, UnreadLog, WhyPartial},
    i18n::MessageValue,
    ids::valid_evidence_key,
    message,
};
pub use culprit_mssql_portable::plan::{MssqlExtendedEventKind, MssqlExtendedEventObservation};
use culprit_protocol::{
    CollectionTarget, DiagnosticInputIneligibility, SourcePartition,
    diagnostic_revision::{IncidentRecovery, Moment, OldMoment, TroubleOf},
    recipes::Asks,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE: &str = "mssql-system-health-events";
pub const MSSQL_DATABASE_EVENTS_SOURCE: &str = "mssql-database-events";

pub fn owns_database_events(database: &DatabaseIdentity, source: &str) -> bool {
    database.engine == crate::ID && source == MSSQL_DATABASE_EVENTS_SOURCE
}

/// Database-scoped Extended Events attest the database incarnation and native
/// process epoch but cannot name a member of the shared server.
pub fn qualify_database_events(
    target: &CollectionTarget,
    partition: &SourcePartition,
    source: &str,
) -> std::result::Result<(), DiagnosticInputIneligibility> {
    use DiagnosticInputIneligibility as Issue;
    let Some(database) = target.database().filter(|database| owns_database_events(database, source)) else {
        return Err(Issue::SharedOwnershipUnavailable);
    };
    let SourcePartition::InstanceLocal { member: None, epoch } = partition else {
        return Err(Issue::DatabaseReadOwnerUnavailable);
    };
    if database.incarnation.is_none() {
        return Err(Issue::DatabaseReadOwnerUnavailable);
    }
    epoch.as_ref().map(|_| ()).ok_or(Issue::NativeEpochUnavailable)
}

pub fn permits_unidentified_member(target: &CollectionTarget, partition: &SourcePartition, source: &str) -> bool {
    qualify_database_events(target, partition, source).is_ok()
}

/// An application chooses the number and the severity of its own errors, so neither says how bad they are.
const FIRST_NUMBER_OF_AN_APPLICATION: u32 = 50_000;

/// Whether this event is a trouble, and whether one of its kind is enough for an incident. `None` for an error that the
/// application handled, for one that says something about a statement and nothing about the server, and for a deadlock that
/// another record tells about.
pub fn incident_weight(row: &MssqlExtendedEventObservation) -> Option<FailureWeight> {
    if row.is_told_elsewhere {
        return None;
    }
    let (number, severity) = match row.kind {
        MssqlExtendedEventKind::DeadlockReport { .. } => return Some(deadlock(row)),
        // The client gave up: it was cancelled, or its own limit was over.
        MssqlExtendedEventKind::Attention { .. } => return Some(repeated("attention".into(), row)),
        MssqlExtendedEventKind::ErrorReported { intercepted: Some(true), severity: ..=16, .. } => return None,
        MssqlExtendedEventKind::ErrorReported { number, severity, .. } => (number, severity),
    };
    // https://learn.microsoft.com/en-us/sql/relational-databases/errors-events/database-engine-error-severities
    Some(match (number, severity) {
        (1205, _) => deadlock(row),
        (701 | 802 | 1204 | 8628 | 8645 | 8651, _) => once("the server ran out of memory", number),
        (1101 | 1105 | 9002, _) => once("a file or the log has no space left", number),
        // A lock timeout that the client chose, and write conflicts under snapshot isolation, which it tries again.
        (1222 | 3960 | 3961, _) => repeated(number.to_string(), row),
        (FIRST_NUMBER_OF_AN_APPLICATION.., 17..) => repeated(number.to_string(), row),
        // It ends one connection, such as one that broke or sent something wrong.
        (_, 20) => repeated(number.to_string(), row),
        (_, 17..=19) => once("the server lacks something that a user can't fix", number),
        (_, 21..) => once("the database or its data may be damaged", number),
        _ => return None,
    })
}

/// An event that is a trouble even once. One that has to repeat is grouped by its error and its statement.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct LoggedEvent {
    /// The number of the error.
    pub error: String,
    /// The mark of its moment, only if each one is a trouble of its own, as a deadlock is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub only_at: Option<String>,
}

impl RecordedCase for LoggedEvent {
    type Seen = LoggedFailure;
    const KIND: RecordedKind<Self> = RecordedKind {
        of: TroubleOf::Database,
        opened_by: crate::questions::FAILURES,
        asks: Asks::OwnReport,
        limit: IncidentLimit::Once("only events that count once become this condition"),
        responsible: crate::who::RECORDED_EVENT,
        names: &[],
        over: IncidentRecovery::Moment(OldMoment::ShownElsewhere(RecordedAt::Logged)),
        shown_by: |_| Some(Extent::times(1)),
        words: RecordedWords::ItsReport {
            title: |event| message!("native_logs.mssql.incident", error = MessageValue::name(event.error.as_str())),
        },
    };
    const FAMILY: Option<IncidentFamily> = None;

    fn is_valid(&self) -> bool {
        valid_evidence_key(&self.error) && self.only_at.as_deref().is_none_or(valid_evidence_key)
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        Some([self.error.as_str()].into_iter().chain(self.only_at.as_deref()).collect())
    }
}

fn once(why: &'static str, number: u32) -> FailureWeight {
    FailureWeight::Once(LoggedFailure { why, error: number.to_string(), only_at: None })
}

fn deadlock(row: &MssqlExtendedEventObservation) -> FailureWeight {
    FailureWeight::Once(LoggedFailure {
        why: "the server ended the work of one of them",
        error: "1205".into(),
        only_at: Some(moment(row).mark),
    })
}

/// Each deadlock opens one incident. The deadlock history has the graph and names both sides, so it comes first. Then comes
/// the graph in this log, and at last the error of the session that lost its work.
pub fn mark_deadlocks(events: &mut [MssqlExtendedEventObservation], history_has_them: bool, log_has_graphs: bool) {
    for event in events {
        event.is_told_elsewhere = history_has_them && event.is_deadlock_graph()
            || (history_has_them || log_has_graphs) && event.is_deadlock_error();
    }
}

/// When the server recorded the event. Its place in a read is another one each time.
pub fn moment(row: &MssqlExtendedEventObservation) -> Moment {
    let utc = row.timestamp_utc.as_deref().and_then(|at| UtcInstant::parse(at).ok());
    utc.as_ref().map_or_else(|| Moment::on_the_servers_clock(row.timestamp.as_deref()), Moment::at)
}

fn repeated(error: String, row: &MssqlExtendedEventObservation) -> FailureWeight {
    FailureWeight::Repeated(RepeatedFailure { error, statement: row.statement.digest().cloned() })
}

pub fn recorded_failure(row: &MssqlExtendedEventObservation) -> RecordedFailure<'_> {
    // https://learn.microsoft.com/en-us/sql/relational-databases/errors-events/database-engine-events-and-errors
    let lock = match row.kind {
        MssqlExtendedEventKind::ErrorReported { number: 1222, .. } => Some(LockFailure::NotInTime),
        MssqlExtendedEventKind::ErrorReported { number: 1205, .. } => Some(LockFailure::Deadlock),
        MssqlExtendedEventKind::ErrorReported { .. }
        | MssqlExtendedEventKind::Attention { .. }
        | MssqlExtendedEventKind::DeadlockReport { .. } => None,
    };
    RecordedFailure {
        position: row.position,
        at: row.timestamp_utc.as_deref(),
        // The server's own monitor writes a deadlock report, and only its graph says which databases took part.
        database: row.database.as_deref().filter(|_| !row.is_deadlock_graph()),
        session: row.session_id.as_deref(),
        lock,
        statement: Some(&row.statement),
        client: row.client.as_ref(),
        deadlock: None,
    }
}

/// Original Extended Events source, read clocks and coverage for a selected archive.
pub struct ExtendedEventsFrame {
    pub target: CollectionTarget,
    pub partition: SourcePartition,
    pub observed_from: String,
    pub observed_until: String,
    /// Why events can be missing between the oldest and the newest one.
    pub why_partial: Option<WhyPartial>,
    pub unread: Option<UnreadLog>,
    pub observations: Vec<MssqlExtendedEventObservation>,
}

impl ExtendedEventsFrame {
    /// SQL Server Extended Events belong either to a database archive or the shared `system_health` session.
    pub fn source_id(&self) -> Result<&'static str> {
        match &self.target {
            CollectionTarget::Database(_) => Ok(MSSQL_DATABASE_EVENTS_SOURCE),
            CollectionTarget::Shared(_) => Ok(MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE),
            _ => Err(crate::row::invalid_data()),
        }
    }

    /// Failures that weren't read back to the oldest never count as all of them.
    pub fn coverage(&self) -> StateSourceCoverage {
        let source = crate::read_sources::native_failures::NATIVE_FAILURES.id.into();
        StateSourceCoverage::collected(source, self.observations.len() as u32)
            .with_part(self.why_partial.map(SourcePart::Because))
            .with_unread_log(self.unread.clone())
    }

    pub fn redact_statements(&mut self, grammar: &culprit_model::GrammarProfile) {
        for observation in &mut self.observations {
            observation.statement.redact_for_grammar(grammar);
        }
    }
}

pub type MssqlExtendedEventsSnapshot =
    culprit_model::native_failures::NativeFailureBatch<MssqlExtendedEventObservation>;

/// Read a supplied file of Extended Events. The file claims no feed and no server.
pub fn decode_supplied<Job>(
    log: &culprit_protocol::own_logs::SuppliedLog<'_>,
    format: culprit_mssql_portable::plan::ExtendedEventsFormat,
) -> culprit_protocol::own_logs::LogRecords<Vec<MssqlExtendedEventObservation>, Job> {
    use culprit_model::{
        events::{ChangeEvent, EventKind, EventSource},
        plan::ImportedEventDeadlock,
    };
    use culprit_mssql_portable::plan::{
        ExtendedEventsFormat,
        events::{parse_xel, parse_xml},
    };
    use culprit_protocol::own_logs::{LogEvents, LogRecords};

    let artifact = log.artifact;
    let parsed = match format {
        ExtendedEventsFormat::Xel => parse_xel(log.bytes, log.limits),
        ExtendedEventsFormat::Xml => parse_xml(log.bytes, log.limits),
    };
    let batch = match parsed {
        Ok(batch) => batch,
        Err(problem) => return LogRecords::unread(problem),
    };

    let mut timeline = Vec::new();
    let mut unplaced_positions = Vec::new();
    for row in &batch.records {
        if let Some(at) = &row.timestamp_utc {
            let subject = format!("{artifact}:{}", row.position);
            timeline.push(
                ChangeEvent::new(
                    EventKind::NativeEvent,
                    EventSource::ImportedArtifact,
                    &subject,
                    at,
                    match row.kind {
                        MssqlExtendedEventKind::Attention { .. } => message!("native_logs.mssql.attention.title"),
                        MssqlExtendedEventKind::ErrorReported { number, severity, .. } => message!(
                            "native_logs.mssql.error.title",
                            number = MessageValue::Digits(number.to_string()),
                            severity = MessageValue::Count(severity as f64)
                        ),
                        MssqlExtendedEventKind::DeadlockReport { graphs } => super::deadlock_title(graphs),
                    },
                )
                .detail(match format {
                    ExtendedEventsFormat::Xel => message!("native_logs.mssql.xel_timeline.detail"),
                    ExtendedEventsFormat::Xml => message!("native_logs.mssql.timeline.detail"),
                }),
            );
        } else {
            unplaced_positions.push(row.position);
        }
    }
    let deadlocks =
        batch.deadlocks.into_iter().map(|(position, graph)| ImportedEventDeadlock { position, graph }).collect();
    LogRecords {
        rows: batch.records,
        issues: batch.issues,
        stopped: batch.stopped,
        records_examined: batch.records_examined,
        non_failure_records: 0,
        events: Some(LogEvents { timeline, unplaced_positions, deadlocks, locations: batch.locations }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn database_event_epoch_does_not_authorize_another_source_or_a_missing_incarnation() {
        let mut database = DatabaseIdentity::server(crate::ID, "app", "fixture.invalid", 1433, None);
        let scope = SourcePartition::InstanceLocal { member: None, epoch: Some("native-epoch".into()) };
        assert!(!permits_unidentified_member(
            &CollectionTarget::Database(database.clone()),
            &scope,
            MSSQL_DATABASE_EVENTS_SOURCE,
        ));
        database.incarnation = Some("native-db".into());
        let target = CollectionTarget::Database(database);
        assert!(permits_unidentified_member(&target, &scope, MSSQL_DATABASE_EVENTS_SOURCE));
        assert!(!permits_unidentified_member(&target, &scope, MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE));
        assert!(!permits_unidentified_member(&target, &SourcePartition::Target, MSSQL_DATABASE_EVENTS_SOURCE));
    }

    #[test]
    fn failures_that_were_not_read_to_the_oldest_never_count_as_all_of_them() {
        for unread in [
            None,
            Some(UnreadLog::Before { time: "2026-10-11T12:00:00Z".into() }),
            Some(UnreadLog::Newest { after: Some("2026-10-11T12:00:00Z".into()), before: None, not_by_time: false }),
        ] {
            let database = DatabaseIdentity::server(crate::ID, "app", "fixture.invalid", 1433, None);
            let coverage = ExtendedEventsFrame {
                target: CollectionTarget::Database(database),
                partition: SourcePartition::Target,
                observed_from: "2026-10-11T12:01:00Z".into(),
                observed_until: "2026-10-11T12:01:01Z".into(),
                why_partial: None,
                unread: unread.clone(),
                observations: Vec::new(),
            }
            .coverage();
            assert!(coverage.is_valid());
            assert_eq!(coverage.fully_observed(), unread.is_none());
            assert_eq!(coverage.unread_log.as_deref(), unread.as_ref());
        }
    }

    #[test]
    fn extended_events_frame_source_id_maps_database_and_shared_targets_and_rejects_server() {
        let frame = |target| ExtendedEventsFrame {
            target,
            partition: SourcePartition::Target,
            observed_from: "2026-01-01T00:00:00Z".into(),
            observed_until: "2026-01-01T00:01:00Z".into(),
            why_partial: None,
            unread: None,
            observations: vec![],
        };
        let database = DatabaseIdentity::server(crate::ID, "app", "fixture.invalid", 1433, None);
        assert_eq!(
            frame(CollectionTarget::Database(database.clone())).source_id().unwrap(),
            MSSQL_DATABASE_EVENTS_SOURCE
        );
        let shared = SharedResourceIdentity {
            engine: crate::ID,
            kind: culprit_model::SharedResourceKind::Instance,
            namespace: culprit_model::NativeIdentity::new("fixture.invalid:1433"),
            native: culprit_model::NativeIdentity::new("fixture"),
        };
        assert_eq!(frame(CollectionTarget::Shared(shared)).source_id().unwrap(), MSSQL_SYSTEM_HEALTH_EVENTS_SOURCE);
        let configured = culprit_model::ConfiguredConnectionIdentity {
            id: culprit_model::Digest::parse(&"0".repeat(64)).unwrap(),
            route_revision: culprit_model::Digest::parse(&"1".repeat(64)).unwrap(),
            name: "fixture".into(),
            engine: crate::ID,
        };
        let err = frame(CollectionTarget::ConfiguredConnection(configured)).source_id().unwrap_err();
        assert_eq!(culprit_protocol::CollectionStop::from_error(&err), culprit_protocol::CollectionStop::InvalidPage);
    }

    fn event_row() -> MssqlExtendedEventObservation {
        MssqlExtendedEventObservation {
            position: 0,
            kind: MssqlExtendedEventKind::Attention { native_duration: Some(u64::MAX.to_string()) },
            timestamp: Some("2026-10-25T03:30:00".into()),
            timestamp_utc: None,
            event_sequence: None,
            is_told_elsewhere: false,
            session_id: Some("59".into()),
            request_id: Some("0".into()),
            transaction_id: None,
            database_id: Some("8".into()),
            database: Some("context-only".into()),
            client: Some(culprit_model::plan::ActivityClient {
                application: Some("driver-label".into()),
                user: Some("db-user".into()),
                host: Some("db-host".into()),
            }),
            statement: culprit_model::plan::DefinitionPayload::sql_with_grammar(
                "SELECT 'private-literal' WHERE id=42",
                culprit_mssql_portable::PROFILE.grammar(),
            ),
        }
    }

    #[test]
    fn an_error_says_whether_the_statement_did_not_get_a_lock() {
        let error = |number| MssqlExtendedEventKind::ErrorReported {
            number,
            severity: 16,
            state: 1,
            intercepted: None,
            user_defined: None,
        };
        let lock = |kind| recorded_failure(&MssqlExtendedEventObservation { kind, ..event_row() }).lock;
        assert_eq!(
            [1222, 1205].map(|number| lock(error(number))),
            [Some(LockFailure::NotInTime), Some(LockFailure::Deadlock)]
        );
        assert_eq!([2627, 3960, 701].map(|number| lock(error(number))), [None; 3]);
        assert_eq!(lock(MssqlExtendedEventKind::Attention { native_duration: None }), None, "the client gave up");
    }

    /// The report comes from the server's own monitor. Its database isn't one of those in the deadlock.
    #[test]
    fn a_deadlock_report_names_no_database_and_an_error_names_its_own() {
        let error = MssqlExtendedEventKind::ErrorReported {
            number: 1105,
            severity: 17,
            state: 2,
            intercepted: None,
            user_defined: None,
        };
        for (kind, database) in
            [(error, Some("context-only")), (MssqlExtendedEventKind::DeadlockReport { graphs: 1 }, None)]
        {
            let row = MssqlExtendedEventObservation { kind, ..event_row() };
            assert_eq!(recorded_failure(&row).database, database, "{:?}", row.kind);
        }
    }

    #[test]
    fn a_failure_says_when_and_where_it_happened_and_in_which_session() {
        let row = MssqlExtendedEventObservation { timestamp_utc: Some("2026-10-25T01:30:00Z".into()), ..event_row() };
        let failed = recorded_failure(&row);
        let expected = (Some("2026-10-25T01:30:00Z"), Some("context-only"), Some("59"));
        assert_eq!((failed.at, failed.database, failed.session), expected);
        assert_eq!(recorded_failure(&event_row()).at, None, "the local time doesn't say which hour it was");
    }

    /// `None`: it opens nothing. `Some(true)`: one is enough. `Some(false)`: only again and again.
    #[test]
    fn a_handled_error_is_no_trouble_and_a_deadlock_is_one_even_once() {
        let weight = |kind| match incident_weight(&MssqlExtendedEventObservation { kind, ..event_row() }) {
            None => None,
            Some(FailureWeight::Once(_)) => Some(true),
            Some(FailureWeight::Repeated(same)) => {
                assert!(same.statement.is_some(), "the same error of another statement is another trouble");
                Some(false)
            }
        };
        let error = |number, severity, intercepted| MssqlExtendedEventKind::ErrorReported {
            number,
            severity,
            state: 1,
            intercepted,
            user_defined: None,
        };
        for (number, severity, intercepted, expected) in [
            (2627, 14, Some(true), None),
            (2627, 14, Some(false), None),
            (2627, 14, None, None),
            (50_001, 16, None, None),
            (50_001, 17, None, Some(false)),
            (1222, 16, None, Some(false)),
            (3960, 16, None, Some(false)),
            (1205, 13, None, Some(true)),
            (1205, 13, Some(true), None),
            (701, 17, None, Some(true)),
            (701, 17, Some(true), Some(true)),
            (8645, 17, None, Some(true)),
            (1105, 17, None, Some(true)),
            (9002, 17, None, Some(true)),
            (17_300, 16, None, None),
            (17_300, 17, None, Some(true)),
            (4014, 20, None, Some(false)),
            (824, 24, None, Some(true)),
        ] {
            assert_eq!(weight(error(number, severity, intercepted)), expected, "{number}, {severity}, {intercepted:?}");
        }
        assert_eq!(weight(MssqlExtendedEventKind::DeadlockReport { graphs: 1 }), Some(true));
        assert_eq!(weight(MssqlExtendedEventKind::Attention { native_duration: None }), Some(false));
    }

    #[test]
    fn a_deadlock_with_several_records_opens_one_incident() {
        let error = MssqlExtendedEventKind::ErrorReported {
            number: 1205,
            severity: 13,
            state: 51,
            intercepted: None,
            user_defined: None,
        };
        let kinds = [MssqlExtendedEventKind::DeadlockReport { graphs: 1 }, error];
        let opens = |history_has_them, log_has_graphs| {
            let mut events = kinds.clone().map(|kind| MssqlExtendedEventObservation { kind, ..event_row() });
            mark_deadlocks(&mut events, history_has_them, log_has_graphs);
            events.map(|event| incident_weight(&event).is_some())
        };
        assert_eq!(opens(true, true), [false, false], "the deadlock history opens it");
        assert_eq!(opens(true, false), [false, false]);
        assert_eq!(opens(false, true), [true, false], "the graph opens it");
        assert_eq!(opens(false, false), [true, true], "nothing else tells about the error");
        let mut others = [event_row()];
        mark_deadlocks(&mut others, true, true);
        assert!(incident_weight(&others[0]).is_some(), "only deadlocks have other records");
    }

    #[test]
    fn the_same_error_again_is_the_same_trouble_and_each_deadlock_is_one_of_its_own() {
        let failed = |number, second: u32| {
            let kind = MssqlExtendedEventKind::ErrorReported {
                number,
                severity: 17,
                state: 1,
                intercepted: None,
                user_defined: None,
            };
            let at = Some(format!("2026-10-01T03:12:{second:02}Z"));
            match incident_weight(&MssqlExtendedEventObservation { kind, timestamp_utc: at, ..event_row() }) {
                Some(FailureWeight::Once(failed)) => failed,
                other => panic!("one is enough: {other:?}"),
            }
        };
        assert_eq!(failed(701, 1), failed(701, 2));
        assert_ne!(failed(701, 1), failed(1105, 1), "no memory and no space aren't the same");
        assert_eq!(failed(1205, 1), failed(1205, 1), "the same one read once more");
        assert_ne!(failed(1205, 1), failed(1205, 2), "others take part in the next one");
    }

    #[test]
    fn missing_local_dst_and_explicit_offset_clocks_are_distinct_and_not_repaired_with_intake_time() {
        let mut row = event_row();
        for (native, expected) in [
            (None, None),
            (Some("2026-10-25T03:30:00"), None),
            (Some("2026-10-25T03:30:00+02:00"), Some("2026-10-25T01:30:00.000000000Z")),
        ] {
            row.timestamp = native.map(str::to_owned);
            row.timestamp_utc = native.and_then(MssqlExtendedEventObservation::qualified_timestamp);
            assert_eq!(row.timestamp_utc.as_deref(), expected);
            assert!(row.is_valid());
            row.timestamp_utc = Some("2026-11-22T12:00:00Z".into());
            assert!(!row.is_valid());
        }
        for native in ["not-a-clock", "2026-10-25T03:30:00.1234567890", "2016-12-31T23:59:60Z"] {
            row.timestamp = Some(native.into());
            row.timestamp_utc = None;
            assert!(!row.is_valid(), "{native}");
        }
    }

    #[test]
    fn native_numbers_nulls_and_unclassified_outcomes_are_retained_without_generations_or_timeout_claims() {
        let mut row = event_row();
        assert!(row.is_valid());
        for bad in ["-1", "+59", "059", "2147483648"] {
            row.session_id = Some(bad.into());
            assert!(!row.is_valid());
        }
        row.session_id = None;
        row.request_id = None;
        for severity in [0, 10, 16, 25] {
            row.kind = MssqlExtendedEventKind::ErrorReported {
                number: 50001,
                severity,
                state: 255,
                intercepted: Some(true),
                user_defined: Some(true),
            };
            assert!(row.is_valid());
        }
        row.kind = MssqlExtendedEventKind::ErrorReported {
            number: 701,
            severity: 26,
            state: 1,
            intercepted: None,
            user_defined: None,
        };
        assert!(!row.is_valid());
        row.kind = MssqlExtendedEventKind::DeadlockReport { graphs: 0 };
        assert!(!row.is_valid());
    }

    #[test]
    fn an_event_keeps_its_client_and_loses_the_values_of_its_statement_in_every_copy() {
        let row = event_row();
        let mut snapshot = MssqlExtendedEventsSnapshot {
            source: "supplied-mssql-event-xml".into(),
            observed_from: "2026-11-22T12:00:00Z".into(),
            observed_until: "2026-11-22T12:00:01Z".into(),
            resource: None,
            observations: vec![row],
        };
        assert!(snapshot.is_valid());
        for share in [MssqlExtendedEventsSnapshot::redact, MssqlExtendedEventsSnapshot::redact_for_sharing] {
            share(&mut snapshot);
            assert!(snapshot.is_valid());
            let client = snapshot.observations[0].client.as_ref().unwrap();
            assert_eq!((client.user.as_deref(), client.host.as_deref()), (Some("db-user"), Some("db-host")));
            assert!(!serde_json::to_string(&snapshot).unwrap().contains("private-literal"));
        }
    }

    #[test]
    fn imported_context_cannot_borrow_a_foreign_engine_or_a_pool_resource_owner() {
        let mut snapshot = MssqlExtendedEventsSnapshot {
            source: "supplied-mssql-event-xml".into(),
            observed_from: "2026-11-22T12:00:00Z".into(),
            observed_until: "2026-11-22T12:00:01Z".into(),
            resource: Some(SharedResourceIdentity {
                engine: culprit_model::EngineId::from_static("other-engine"),
                kind: culprit_model::SharedResourceKind::Instance,
                namespace: culprit_model::NativeIdentity::new("native-namespace"),
                native: culprit_model::NativeIdentity::new("native-instance"),
            }),
            observations: vec![event_row()],
        };
        assert!(snapshot.resource.as_ref().unwrap().is_valid());
        assert!(!snapshot.is_valid());
        let resource = snapshot.resource.as_mut().unwrap();
        resource.engine = crate::ID;
        resource.kind = culprit_model::SharedResourceKind::Pool;
        assert!(!snapshot.is_valid());
        snapshot.resource = None;
        assert!(snapshot.is_valid(), "unowned supplied artifact remains useful without current authority");
    }
}
