//! Supplied PostgreSQL structured records retain native conditions and local context, not query ownership.
use std::collections::BTreeSet;

use culprit_model::redact::public;
use culprit_model::{
    Digest, EngineOwners, Result,
    plan::{
        ActivityClient, DefinitionPayload, MAX_NATIVE_FAILURE_OBSERVATIONS,
        deadlock::{Deadlock, DeadlockPattern, DeadlockProcess, DeadlockResource, LockHolder},
        failure_position_key,
    },
    sql::{redact_identifier_chain_for_grammar, redact_sql_for_grammar},
    time::canonical_time,
};
use culprit_postgres_portable::{
    ID, PROFILE,
    plan::{MAX_POSTGRES_DEADLOCK_EDGES, postgres_deadlock_cycle_is_valid, postgres_log_lock_mode_is_valid},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use culprit_postgres_portable::capture::PostgresLogFormat;

const MAX_TIMESTAMP_BYTES: usize = 64;
const MAX_LABEL_BYTES: usize = 1024;
const MAX_STATEMENT_BYTES: usize = 64 * 1024;
const MAX_GRAPH_BYTES: usize = 256 * 1024;

pub use culprit_postgres_portable::failure_kind::PostgresFailureKind;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = ID)]
pub struct PostgresLogFailureObservation {
    /// Position in supplied capture, not a native occurrence identity across feeds or captures.
    pub position: u32,
    pub timestamp: String,
    /// Only a native explicit UTC/GMT or numeric offset qualifies the raw event time.
    pub timestamp_utc: Option<String>,
    pub sql_state: String,
    pub severity: Option<String>,
    /// Affected database context; this never establishes the hosting resource's database owner.
    pub database: Option<String>,
    pub process_id: Option<String>,
    /// PostgreSQL's documented quasi-unique session context. Neither field proves an ActivityKey generation.
    pub session_id: Option<String>,
    pub session_start: Option<String>,
    /// CSV and JSON have independent counters; require qualified feed stream/format/incarnation before matching.
    pub session_line_number: Option<String>,
    pub virtual_transaction_id: Option<String>,
    pub transaction_id: Option<String>,
    /// Native writers use signed int64 representation; preserve it without a floating-point conversion.
    pub query_id: Option<String>,
    pub leader_process_id: Option<String>,
    pub backend_type: Option<String>,
    pub client: ActivityClient,
    pub statement: DefinitionPayload,
    pub deadlock: Option<PostgresLogDeadlock>,
}
impl culprit_model::native_failures::NativeFailureEvent for PostgresLogFailureObservation {
    fn position(&self) -> u32 {
        self.position
    }
    fn valid_event(&self) -> bool {
        self.is_valid()
    }
    fn redact_event(&mut self) {
        self.redact();
    }
    fn redact_event_for_sharing(&mut self) {
        self.redact_for_sharing();
    }
}

impl PostgresLogFailureObservation {
    /// Unknown/named time zones remain unqualified. Do not reinterpret a local clock as UTC.
    pub fn qualified_timestamp(value: &str) -> Option<String> {
        if value.len() > MAX_TIMESTAMP_BYTES {
            return None;
        }
        let candidate = if let Some(utc) = value.strip_suffix(" UTC").or_else(|| value.strip_suffix(" GMT")) {
            format!("{}Z", utc.replacen(' ', "T", 1))
        } else {
            value.replacen(' ', "T", 1)
        };
        // PostgreSQL has no leap seconds, so a logged second 60 stays native text instead of becoming a moment.
        // https://www.postgresql.org/docs/current/datatype-datetime.html#DATATYPE-TIMEZONES
        canonical_time(&candidate).ok()
    }

    pub fn kind(&self) -> PostgresFailureKind {
        PostgresFailureKind::from_sql_state(&self.sql_state)
    }

    pub fn key(&self) -> Result<String> {
        failure_position_key("postgres-structured-log-position-v1", self.position)
    }

    pub fn is_valid(&self) -> bool {
        (self.position as usize) < MAX_NATIVE_FAILURE_OBSERVATIONS
            && native_text(&self.timestamp, MAX_TIMESTAMP_BYTES)
            && self.timestamp_utc == Self::qualified_timestamp(&self.timestamp)
            && valid_failure_code(&self.sql_state)
            && self.severity.as_deref().is_none_or(|value| native_text(value, 128))
            && self.database.as_deref().is_none_or(|value| native_identifier(value, MAX_LABEL_BYTES))
            && self.process_id.as_deref().is_none_or(process_id)
            && self.session_id.as_deref().is_none_or(session_id)
            && self.session_start.as_deref().is_none_or(|value| native_text(value, MAX_TIMESTAMP_BYTES))
            && self.session_line_number.as_deref().is_none_or(positive_line_number)
            && self.virtual_transaction_id.as_deref().is_none_or(virtual_transaction_id)
            && self.transaction_id.as_deref().is_none_or(transaction_id)
            && self.query_id.as_deref().is_none_or(query_id)
            && self.leader_process_id.as_deref().is_none_or(process_id)
            && self.backend_type.as_deref().is_none_or(|value| native_text(value, 128))
            && self.client.is_valid()
            && valid_statement(&self.statement)
            && self.deadlock.as_ref().is_none_or(|graph| self.valid_deadlock(graph))
    }

    /// The deadlock that this error ended, in the form that every engine has. The log knows the client and the statement
    /// of the session that failed, and only the process IDs of the others.
    pub fn deadlock_graph(&self) -> Option<Deadlock> {
        let graph = self.deadlock.as_ref()?;
        let process = |known: &PostgresLogDeadlockProcess| {
            let own = known.victim.then_some(&self.client);
            DeadlockProcess {
                id: known.process_id.clone(),
                session: Some(known.process_id.clone()),
                victim: known.victim,
                statement: known.statement.clone(),
                login: own.and_then(|client| client.user.clone()),
                host: own.and_then(|client| client.host.clone()),
                application: own.and_then(|client| client.application.clone()),
                database: self.database.clone().filter(|_| known.victim),
                wait_mode: known.wait_mode.clone(),
                ..DeadlockProcess::default()
            }
        };
        let resource = |lock: &PostgresLogDeadlockResource| DeadlockResource {
            id: lock.native_id.clone(),
            kind: lock.kind.clone(),
            object: lock.relation.clone(),
            index: None,
            holders: vec![LockHolder { process: lock.holder.clone(), mode: None }],
            waiters: vec![LockHolder { process: lock.waiter.clone(), mode: Some(lock.wait_mode.clone()) }],
        };
        let processes = graph.processes.iter().map(process).collect();
        let resources = graph.resources.iter().map(resource).collect();
        let at = self.timestamp_utc.clone();
        Some(Deadlock::with_id(graph.id.clone(), "postgres-structured-log", at, processes, resources))
    }

    fn valid_deadlock(&self, graph: &PostgresLogDeadlock) -> bool {
        self.kind() == PostgresFailureKind::Deadlock
            && graph.is_valid()
            && graph.processes.iter().all(|process| {
                process.victim == (self.process_id.as_deref() == Some(process.process_id.as_str()))
                    && process.statement.as_ref().is_none_or(|statement| {
                        process.victim
                            && matches!(&self.statement, DefinitionPayload::Available { text, .. } if text == statement)
                    })
            })
    }

    /// The parser also accepts localized or extension-defined labels. Share only known severity values
    /// and qualified clocks. The original observation retains native context for a granted display.
    fn redact_for_sharing(&mut self) {
        self.redact();
        self.severity = self.severity.take().filter(|label| {
            matches!(label.as_str(), "ERROR" | "FATAL" | "PANIC" | "WARNING" | "NOTICE" | "INFO" | "LOG" | "DEBUG")
        });
        self.timestamp = self.timestamp_utc.clone().unwrap_or_else(|| culprit_model::REDACTED_PLACEHOLDER.into());
        self.session_start = self.session_start.as_deref().and_then(Self::qualified_timestamp);
        if let Some(graph) = &mut self.deadlock {
            graph.redact_resources();
        }
    }

    /// A new field has to say here whether it can hold a value.
    pub fn redact(&mut self) {
        let Self {
            position,
            timestamp,
            timestamp_utc,
            sql_state,
            severity,
            database,
            process_id,
            session_id,
            session_start,
            session_line_number,
            virtual_transaction_id,
            transaction_id,
            query_id,
            leader_process_id,
            backend_type,
            client,
            statement,
            deadlock,
        } = self;
        public((position, timestamp, timestamp_utc, sql_state, severity, database, process_id, session_id));
        public((session_start, session_line_number, virtual_transaction_id, transaction_id, query_id));
        public((leader_process_id, backend_type));
        redact_statement(statement);
        client.hide_secrets();
        if let Some(PostgresLogDeadlock { id, processes, resources, pattern }) = deadlock {
            public((id, resources, pattern));
            for PostgresLogDeadlockProcess { process_id, victim, wait_mode, statement } in processes {
                public((process_id, victim, wait_mode));
                *statement = statement.as_deref().map(|sql| redact_sql_for_grammar(sql, PROFILE.grammar()));
            }
        }
    }
}

/// Only native graph inputs are retained. Translated explanations and fixes are derived on read.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct PostgresLogDeadlock {
    /// Made when the log was read, because a shared copy lacks the numbers that it comes from.
    pub id: Digest,
    pub processes: Vec<PostgresLogDeadlockProcess>,
    pub resources: Vec<PostgresLogDeadlockResource>,
    pub pattern: DeadlockPattern,
}
impl PostgresLogDeadlock {
    /// PostgreSQL puts arbitrary DETAIL text between the lock mode and the blocking PID. The participant
    /// edges carry the cycle; this native description is not a trusted resource identifier.
    fn redact_resources(&mut self) {
        for (index, resource) in self.resources.iter_mut().enumerate() {
            resource.native_id = format!("r{}", index + 1);
            resource.kind = culprit_model::plan::deadlock::disclosure::resource_kind(&resource.kind).into();
            resource.relation = resource
                .relation
                .as_deref()
                .and_then(|name| redact_identifier_chain_for_grammar(name, PROFILE.grammar()));
        }
    }

    pub fn is_valid(&self) -> bool {
        let participants: BTreeSet<_> = self.processes.iter().map(|process| process.process_id.as_str()).collect();
        !self.processes.is_empty()
            && self.processes.len() <= MAX_POSTGRES_DEADLOCK_EDGES
            && participants.len() == self.processes.len()
            && self.processes.iter().filter(|process| process.victim).count() <= 1
            && self.processes.iter().all(|process| {
                positive_process_id(&process.process_id)
                    && process.wait_mode.as_deref().is_none_or(postgres_log_lock_mode_is_valid)
                    && process.statement.as_ref().is_none_or(|sql| process.victim && sql.len() <= MAX_STATEMENT_BYTES)
            })
            && self.resources.len() == self.processes.len()
            && self.resources.iter().all(|resource| {
                native_text(&resource.native_id, MAX_LABEL_BYTES)
                    && native_text(&resource.kind, 128)
                    && resource.relation.as_deref().is_none_or(|value| native_identifier(value, MAX_LABEL_BYTES))
                    && participants.contains(resource.holder.as_str())
                    && participants.contains(resource.waiter.as_str())
                    && postgres_log_lock_mode_is_valid(&resource.wait_mode)
            })
            && self.processes.iter().all(|process| {
                let mut waits = self.resources.iter().filter(|resource| resource.waiter == process.process_id);
                matches!((waits.next(), waits.next()), (Some(wait), None)
                    if process.wait_mode.as_deref() == Some(wait.wait_mode.as_str()))
            })
            && postgres_deadlock_cycle_is_valid(
                self.resources.iter().map(|resource| (resource.waiter.as_str(), resource.holder.as_str())),
            )
            && self.context_bytes() <= MAX_GRAPH_BYTES
    }

    fn context_bytes(&self) -> usize {
        self.processes
            .iter()
            .map(|process| {
                process.process_id.len()
                    + process.wait_mode.as_ref().map_or(0, String::len)
                    + process.statement.as_ref().map_or(0, String::len)
            })
            .sum::<usize>()
            + self
                .resources
                .iter()
                .map(|resource| {
                    resource.native_id.len()
                        + resource.kind.len()
                        + resource.relation.as_ref().map_or(0, String::len)
                        + resource.holder.len()
                        + resource.waiter.len()
                        + resource.wait_mode.len()
                })
                .sum::<usize>()
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct PostgresLogDeadlockProcess {
    pub process_id: String,
    pub victim: bool,
    pub wait_mode: Option<String>,
    /// Only the reporting backend's separate native statement is attributed; other participants remain unresolved.
    pub statement: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct PostgresLogDeadlockResource {
    pub native_id: String,
    pub kind: String,
    pub relation: Option<String>,
    pub holder: String,
    pub waiter: String,
    pub wait_mode: String,
}

fn valid_failure_code(code: &str) -> bool {
    code.len() == 5
        && code.bytes().all(|value| value.is_ascii_digit() || value.is_ascii_uppercase())
        && !matches!(&code[..2], "00" | "01" | "02")
}
fn native_text(value: &str, max_bytes: usize) -> bool {
    !value.is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control)
}
fn native_identifier(value: &str, max_bytes: usize) -> bool {
    // PostgreSQL permits quoted identifiers containing line breaks; text-only rendering and SQL redaction are
    // separate boundaries. Do not discard a real affected database/relation merely for such a name.
    !value.is_empty() && value.len() <= max_bytes && !value.contains('\0')
}
fn process_id(value: &str) -> bool {
    value.len() <= 10 && value.parse::<i32>().is_ok_and(|number| number >= 0 && number.to_string() == value)
}
fn positive_process_id(value: &str) -> bool {
    process_id(value) && value != "0"
}
fn positive_line_number(value: &str) -> bool {
    value.len() <= 19 && value.parse::<i64>().is_ok_and(|number| number > 0 && number.to_string() == value)
}
fn transaction_id(value: &str) -> bool {
    value.len() <= 10 && value.parse::<u32>().is_ok_and(|number| number.to_string() == value)
}
fn query_id(value: &str) -> bool {
    value.len() <= 20 && value.parse::<i64>().is_ok_and(|number| number.to_string() == value)
}
fn virtual_transaction_id(value: &str) -> bool {
    value.split_once('/').is_some_and(|(backend, transaction)| transaction_id(backend) && transaction_id(transaction))
}
fn session_id(value: &str) -> bool {
    value.split_once('.').is_some_and(|(start, process)| {
        [start, process].into_iter().all(|part| {
            !part.is_empty()
                && part.len() <= 8
                && part.bytes().all(|value| value.is_ascii_digit() || (b'a'..=b'f').contains(&value))
        })
    })
}
fn valid_statement(payload: &DefinitionPayload) -> bool {
    payload.is_valid()
        && match payload {
            DefinitionPayload::Available { text, .. } => text.len() <= MAX_STATEMENT_BYTES,
            DefinitionPayload::Unavailable { .. } => true,
        }
}
fn redact_statement(payload: &mut DefinitionPayload) {
    payload.redact_for_grammar(PROFILE.grammar());
}

pub type PostgresLogFailuresSnapshot =
    culprit_model::native_failures::NativeFailureBatch<PostgresLogFailureObservation>;

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::plan::{PayloadUnavailable, REDACTION_VERSION};

    fn observation() -> PostgresLogFailureObservation {
        PostgresLogFailureObservation {
            position: 0,
            timestamp: "2026-11-13 12:00:01.123 UTC".into(),
            timestamp_utc: Some("2026-11-13T12:00:01.123000000Z".into()),
            sql_state: "53200".into(),
            severity: Some("ERROR".into()),
            database: Some("app".into()),
            process_id: Some("539".into()),
            session_id: Some("6915c000.21b".into()),
            session_start: Some("2026-11-13 11:30:00 UTC".into()),
            session_line_number: Some("7".into()),
            virtual_transaction_id: Some("4/42".into()),
            transaction_id: Some("838".into()),
            query_id: Some("-9007199254740993".into()),
            leader_process_id: Some("0".into()),
            backend_type: Some("client backend".into()),
            client: ActivityClient { application: Some("billing".into()), user: Some("reader".into()), host: None },
            statement: DefinitionPayload::sql_with_grammar(
                "SELECT 'private-token' FROM items WHERE id = 42",
                PROFILE.grammar(),
            ),
            deadlock: None,
        }
    }

    /// `None`: it opens nothing. `Some(true)`: one is enough. `Some(false)`: only again and again.
    #[test]
    fn an_error_of_the_application_opens_nothing_and_damage_a_crash_or_a_deadlock_counts_once() {
        use culprit_check_kit::incident_limit::FailureWeight;
        for (sql_state, expected) in [
            ("23505", None),
            ("42601", None),
            ("57014", None),
            ("55P03", None),
            ("40001", None),
            ("57P01", None),
            ("53300", Some(false)),
            ("53200", Some(true)),
            ("53100", Some(true)),
            ("40P01", Some(true)),
            ("2200H", Some(true)),
            ("57P02", Some(true)),
            ("XX001", Some(true)),
            ("XX002", Some(true)),
        ] {
            let row = PostgresLogFailureObservation { sql_state: sql_state.into(), ..observation() };
            let weight = crate::native_failures::incident_weight(&row);
            let once = weight.map(|weight| matches!(weight, FailureWeight::Once(_)));
            assert_eq!(once, expected, "{sql_state}");
        }
        let again = |sql_state: &str| {
            [1, 2].map(|second| {
                let timestamp_utc = Some(format!("2026-11-13T12:00:0{second}.000000000Z"));
                let row = PostgresLogFailureObservation { sql_state: sql_state.into(), timestamp_utc, ..observation() };
                crate::native_failures::incident_weight(&row)
            })
        };
        let ([full, full_again], [deadlock, next_deadlock]) = (again("53100"), again("40P01"));
        assert_eq!(full, full_again, "the disk is full again");
        assert_ne!(deadlock, next_deadlock, "others take part in the next one");
    }

    #[test]
    fn a_failure_says_whether_the_statement_did_not_get_a_lock_and_where_it_ran() {
        use culprit_check_kit::sections::failures::LockFailure;
        let lock = |sql_state: &str| {
            let row = PostgresLogFailureObservation { sql_state: sql_state.into(), ..observation() };
            crate::native_failures::recorded_failure(&row).lock
        };
        assert_eq!(["55P03", "40P01"].map(lock), [Some(LockFailure::NotInTime), Some(LockFailure::Deadlock)]);
        assert_eq!(["40001", "57014", "53200"].map(lock), [None; 3]);
        let row = observation();
        let failed = crate::native_failures::recorded_failure(&row);
        let expected = (Some("2026-11-13T12:00:01.123000000Z"), Some("app"), Some("539"));
        assert_eq!((failed.at, failed.database, failed.session), expected);
    }

    fn deadlock() -> PostgresLogFailureObservation {
        let mut observation = observation();
        observation.sql_state = "40P01".into();
        let statement = match &observation.statement {
            DefinitionPayload::Available { text, .. } => text.clone(),
            _ => unreachable!("test statement"),
        };
        observation.deadlock = Some(PostgresLogDeadlock {
            id: Digest::sha256(b"deadlock"),
            processes: vec![
                PostgresLogDeadlockProcess {
                    process_id: "539".into(),
                    victim: true,
                    wait_mode: Some("ShareLock".into()),
                    statement: Some(statement),
                },
                PostgresLogDeadlockProcess {
                    process_id: "545".into(),
                    victim: false,
                    wait_mode: Some("ShareLock".into()),
                    statement: None,
                },
            ],
            resources: vec![
                PostgresLogDeadlockResource {
                    native_id: "transaction 838".into(),
                    kind: "transaction".into(),
                    relation: None,
                    holder: "545".into(),
                    waiter: "539".into(),
                    wait_mode: "ShareLock".into(),
                },
                PostgresLogDeadlockResource {
                    native_id: "transaction 837".into(),
                    kind: "transaction".into(),
                    relation: None,
                    holder: "539".into(),
                    waiter: "545".into(),
                    wait_mode: "ShareLock".into(),
                },
            ],
            pattern: DeadlockPattern::OppositeOrder,
        });
        observation
    }

    #[test]
    fn retained_slice_keeps_the_native_position_and_refuses_duplicate_positions() {
        let row = observation();
        assert_eq!(row.key().unwrap(), "7704c39c644739c6748c527a9b8f201047c644a186c2cffb2b9d00e1a5ed9634");
        let slice = PostgresLogFailuresSnapshot {
            source: "native-failures".into(),
            observed_from: "2026-11-13T12:00:00Z".into(),
            observed_until: "2026-11-13T12:00:02Z".into(),
            resource: None,
            observations: vec![row.clone()],
        };
        let persisted = serde_json::to_vec(&slice).unwrap();
        let mut replayed: PostgresLogFailuresSnapshot = serde_json::from_slice(&persisted).unwrap();
        assert_eq!(replayed, slice);
        assert!(replayed.is_valid());
        replayed.observations.push(row);
        assert!(!replayed.is_valid());
    }

    #[test]
    fn only_explicit_native_clock_offsets_qualify_and_the_qualification_must_match_raw_time() {
        for (native, expected) in [
            ("2026-11-13 12:00:01.123 UTC", Some("2026-11-13T12:00:01.123000000Z")),
            ("2026-11-13 12:00:01.123 GMT", Some("2026-11-13T12:00:01.123000000Z")),
            ("2026-11-13T14:00:01.123456+02:00", Some("2026-11-13T12:00:01.123456000Z")),
            ("2026-11-13 12:00:01 EET", None),
            ("2026-11-13 12:00:01", None),
            ("2026-11-13T12:00:01.0000000001Z", None),
            ("2016-12-31 23:59:60 UTC", None),
        ] {
            let mut row = observation();
            row.timestamp = native.into();
            row.timestamp_utc = PostgresLogFailureObservation::qualified_timestamp(native);
            assert_eq!(row.timestamp_utc.as_deref(), expected);
            assert!(row.is_valid(), "{native}");
            row.timestamp_utc = Some("2026-11-13T12:00:02.000000000Z".into());
            assert!(!row.is_valid(), "no invented or substituted native clock");
        }
        assert!(PostgresLogFailureObservation::qualified_timestamp(&"1".repeat(65)).is_none());
    }

    #[test]
    fn malformed_native_id_widths_codes_and_missing_generations_do_not_turn_into_healthy_zeros() {
        for (field, value) in [
            ("sql_state", "40p01"),
            ("sql_state", "00000"),
            ("sql_state", "532000"),
            ("process_id", "2147483648"),
            ("process_id", "+539"),
            ("process_id", "00539"),
            ("session_id", "unknown"),
            ("session_line_number", "0"),
            ("session_line_number", "9223372036854775808"),
            ("virtual_transaction_id", "4/not-native"),
            ("transaction_id", "4294967296"),
            ("query_id", "9223372036854775808"),
        ] {
            let mut value_object = serde_json::to_value(observation()).unwrap();
            value_object[field] = serde_json::Value::String(value.into());
            let row: PostgresLogFailureObservation = serde_json::from_value(value_object).unwrap();
            assert!(!row.is_valid(), "{field} = {value}");
        }
        let mut missing = observation();
        missing.session_id = None;
        missing.session_start = None;
        missing.session_line_number = None;
        missing.database = None;
        missing.statement = DefinitionPayload::Unavailable { reason: PayloadUnavailable::Missing };
        assert!(missing.is_valid(), "missing native context is allowed; there is no fallback identity");
        assert_eq!(missing.kind(), PostgresFailureKind::AllocationFailure);
    }

    #[test]
    fn input_positions_preserve_duplicates_without_a_pid_timestamp_or_content_identity() {
        let one = observation();
        let mut two = one.clone();
        two.position = 1;
        assert_ne!(one.key().unwrap(), two.key().unwrap());
        two.position = one.position;
        two.process_id = None;
        assert_eq!(one.key().unwrap(), two.key().unwrap(), "key is capture-local position only");
        two.position = MAX_NATIVE_FAILURE_OBSERVATIONS as u32;
        assert!(two.key().is_err());
        assert!(!two.is_valid());
    }

    #[test]
    fn only_one_closed_cycle_can_qualify_native_participants() {
        assert!(postgres_deadlock_cycle_is_valid([("1", "2"), ("2", "3"), ("3", "1")]));
        for edges in [
            vec![("1", "2"), ("2", "2")],
            vec![("1", "2"), ("2", "3")],
            vec![("1", "2"), ("2", "1"), ("3", "4"), ("4", "3")],
            vec![("1", "2"), ("2", "1"), ("1", "3")],
            vec![("1", "1")],
        ] {
            assert!(!postgres_deadlock_cycle_is_valid(edges));
        }
        let mut row = deadlock();
        row.deadlock.as_mut().unwrap().resources[1].holder = "545".into();
        assert!(!row.is_valid(), "a tail entering a self-loop is not a qualified cycle");
        let mut row = deadlock();
        row.deadlock.as_mut().unwrap().resources[0].wait_mode = "FutureLock".into();
        row.deadlock.as_mut().unwrap().processes[0].wait_mode = Some("FutureLock".into());
        assert!(!row.is_valid(), "unknown native lock semantics remain unsupported graph context");
    }

    #[test]
    fn a_deadlock_names_the_client_of_the_failed_session_and_the_process_of_the_other() {
        let graph = deadlock().deadlock_graph().unwrap();
        let [failed, other] = graph.processes.as_slice() else { panic!("two processes") };
        assert_eq!((failed.session.as_deref(), failed.login.as_deref()), (Some("539"), Some("reader")));
        assert!(failed.victim && failed.statement.is_some() && failed.database.is_some());
        assert_eq!((other.session.as_deref(), other.victim), (Some("545"), false));
        assert!(other.login.is_none() && other.statement.is_none() && other.database.is_none());
        let waits = graph.resources.iter().map(|lock| (&*lock.waiters[0].process, &*lock.holders[0].process));
        assert_eq!(waits.collect::<Vec<_>>(), [("539", "545"), ("545", "539")]);
        assert!(observation().deadlock_graph().is_none());
    }

    #[test]
    fn deadlock_graphs_keep_only_reported_participants_and_separately_attributed_statement() {
        assert!(deadlock().is_valid());
        let mut row = deadlock();
        row.deadlock.as_mut().unwrap().processes[1].statement = Some("SELECT 1".into());
        assert!(!row.is_valid(), "another PID has no established statement or generation");
        let mut row = deadlock();
        row.deadlock.as_mut().unwrap().resources[0].holder = "999".into();
        assert!(!row.is_valid(), "an unresolved/cut graph cannot claim a complete native cycle");
        let mut row = deadlock();
        row.deadlock.as_mut().unwrap().processes[0].wait_mode = Some("AccessExclusiveLock".into());
        assert!(!row.is_valid(), "participant and unique native wait edge must describe the same requested mode");
        let mut row = deadlock();
        row.process_id = Some("545".into());
        assert!(!row.is_valid(), "reporter attribution cannot be reassigned");
        let mut row = deadlock();
        row.sql_state = "53200".into();
        assert!(!row.is_valid(), "error text cannot give an allocation failure a deadlock graph");
        row.deadlock = None;
        assert!(row.is_valid());
    }

    #[test]
    fn native_graph_context_has_independent_count_and_cumulative_byte_limits() {
        let mut row = deadlock();
        let graph = row.deadlock.as_mut().unwrap();
        graph.processes.clear();
        graph.resources.clear();
        for i in 1..=MAX_POSTGRES_DEADLOCK_EDGES {
            let process = (1000 + i).to_string();
            graph.processes.push(PostgresLogDeadlockProcess {
                process_id: process.clone(),
                victim: false,
                wait_mode: Some("ShareLock".into()),
                statement: None,
            });
            graph.resources.push(PostgresLogDeadlockResource {
                native_id: "i".repeat(MAX_LABEL_BYTES),
                kind: "transaction".into(),
                relation: Some("r".repeat(MAX_LABEL_BYTES)),
                holder: (1000 + i % MAX_POSTGRES_DEADLOCK_EDGES + 1).to_string(),
                waiter: process,
                wait_mode: "ShareLock".into(),
            });
        }
        assert!(!row.is_valid(), "individually bounded fields still exceed cumulative graph bytes");
        for resource in &mut row.deadlock.as_mut().unwrap().resources {
            resource.relation = None;
        }
        assert!(row.is_valid(), "native count at the explicit limit remains representable");
        row.deadlock.as_mut().unwrap().processes.push(PostgresLogDeadlockProcess {
            process_id: "9999".into(),
            victim: false,
            wait_mode: None,
            statement: None,
        });
        assert!(!row.is_valid());
    }

    #[test]
    fn a_shared_log_failure_names_its_client_and_leaves_out_the_values_and_the_free_text() {
        let mut row = deadlock();
        let raw = "SELECT 'private-token' FROM items WHERE id = 42";
        row.statement = DefinitionPayload::Available {
            text: raw.into(),
            sha256: culprit_model::Digest::sha256(raw.as_bytes()),
            redaction_version: REDACTION_VERSION,
            recompile_on_execution: None,
            is_cut: false,
        };
        row.deadlock.as_mut().unwrap().processes[0].statement = Some(raw.into());
        assert!(row.is_valid());
        row.redact();
        assert!(row.is_valid());
        let once = row.clone();
        row.redact();
        assert_eq!(row, once, "privacy boundary is idempotent");
        let json = serde_json::to_string(&row).unwrap();
        assert!(!json.contains("private-token"));
        let object = serde_json::to_value(&row).unwrap();
        assert_eq!(
            (&object["client"]["application"], &object["client"]["user"]),
            (&"billing".into(), &"reader".into())
        );
        for absent in ["message", "detail", "context", "connection_from", "remote_port"] {
            assert!(object.get(absent).is_none(), "{absent} is not an export field");
        }
        row.database = Some("tenant\napp".into());
        row.deadlock.as_mut().unwrap().resources[0].relation = Some("table\nname".into());
        assert!(row.is_valid(), "quoted native identifiers can contain line breaks without becoming code owners");
    }
}
