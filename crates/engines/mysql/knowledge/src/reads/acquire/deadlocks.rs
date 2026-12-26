//! What blocked sessions wait for, and the latest deadlock InnoDB remembers (`SHOW ENGINE INNODB STATUS`, which needs
//! PROCESS). InnoDB prints the locked rows' contents too; Culprit keeps only tables, indexes and lock modes.

use std::collections::{BTreeSet, HashMap, HashSet};

pub use crate::lock_capture::LATEST_INNODB_STATUS_SQL as LATEST_SQL;
use crate::lock_capture::{
    CUTOFF_SQL, LAST_STATEMENTS_SQLS, LatestDeadlock, TABLE_LOCK_LIST_SQL, VERSION_SQL, cutoff_seconds,
    direct_blockers, metadata_locks_not_listed, metadata_locks_not_recorded, needs_process_privilege, only_the_latest,
    printed_time_sql, unclear_lock,
};
use crate::reads::session::Value;
use culprit_model::{
    Coverage, Error, ErrorCode, GrammarProfile, MeasurementScope, Result, UtcInstant,
    i18n::ReportText,
    message,
    plan::{PayloadUnavailable, deadlock::DeadlockReport},
    wait_resources::ObservedWaitResource,
    workload::StatementOrigin,
};

use culprit_protocol::{ActivityWaitOwner, TransactionWaitOwner};

use crate::reads::acquire::native_plan::deadlocks::{local_time, parse_at};
use crate::reads::session::{query, query_one};
use crate::{
    innodb_transactions::lists::was_read,
    reads::Flavor,
    reads::native::locks::{self, Blocker, prepared::Prepared},
};

#[derive(Default)]
pub struct BlockingEvidence {
    pub blockers: HashMap<String, String>,
    /// Those of the blockers in which no session works.
    pub transactions: Vec<ActivityWaitOwner>,
    /// Those of them whose blocker is only the [likely one](crate::lock_capture::Proof::OnlyCandidate).
    pub likely: HashSet<String>,
    pub locks: Vec<locks::LiveLockWait>,
    pub resources: HashMap<String, Vec<ObservedWaitResource>>,
    pub notes: Vec<ReportText>,
    /// If not, a note says so. Then nobody can name who has a whole table.
    pub lists_table_locks: bool,
    /// Why one of the two lists of locks is missing here. A note says it too.
    pub unread: Option<Error>,
}

pub async fn blocking_evidence(conn: &mut impl crate::reads::session::QueryRead) -> BlockingEvidence {
    let version = query_one(conn, VERSION_SQL).await;
    blocking_for_version(conn, version).await
}
async fn blocking_for_version(
    conn: &mut impl crate::reads::session::QueryRead,
    version: Result<Option<crate::reads::session::Rec>>,
) -> BlockingEvidence {
    let mut coverage = Coverage::default();
    let version =
        version.and_then(|row| crate::reads::native::text(&row.ok_or_else(crate::reads::native::invalid)?, "version"));
    let flavor = version.as_deref().map(Flavor::of_version).ok();
    let rows = wait_pairs(conn, &version).await;
    let metadata = metadata_waits(conn, &version).await;
    let unread = rows.as_ref().err().or(metadata.as_ref().err()).cloned();
    let mut rows = coverage.read(&crate::reads::sources::LIVE_LOCKS, rows).unwrap_or_default();
    let metadata = coverage.read(&crate::reads::sources::METADATA_LOCKS, metadata);
    let locks::MetadataWaits { pairs, likely, unclear } = metadata.unwrap_or_default();
    rows.extend(pairs);
    if unclear {
        coverage.note("metadata_locks", unclear_lock());
    }
    let lists_table_locks = lists_table_locks(conn, &mut coverage).await;
    let named = blockers(conn, &version, &rows, &mut coverage).await;
    let has_named = named.iter().map(|(session, ..)| *session).collect::<HashSet<_>>();
    if rows.iter().any(|row| !has_named.contains(&row.session)) {
        coverage.note(crate::reads::sources::LIVE_LOCKS.name, message!("provider.mysql.locks.unnamed"));
    }
    let pairs = named.iter().map(|(session, name, _)| (session.to_string(), name.clone())).collect::<Vec<_>>();
    let transactions = named
        .into_iter()
        .filter_map(|(_, native_id, owner)| owner.map(|owner| ActivityWaitOwner::Transaction { native_id, owner }));
    let transactions = transactions.collect::<BTreeSet<_>>().into_iter().collect();
    // Whoever waits for several sessions still waits for one lock.
    let mut seen = HashSet::new();
    let locks = rows.iter().map(locks::LockPair::lock_wait).filter(|lock| seen.insert(lock.clone())).collect();
    let mut resources: HashMap<String, Vec<ObservedWaitResource>> = HashMap::new();
    for row in rows {
        if let Some(resource) = row.identified_resource {
            let identified = resources.entry(row.session.to_string()).or_default();
            if !identified.contains(&resource) {
                identified.push(resource);
            }
        }
    }
    BlockingEvidence {
        blockers: direct_blockers(&pairs),
        transactions,
        likely: likely.iter().map(u64::to_string).collect(),
        locks,
        resources,
        notes: notes(coverage, flavor),
        lists_table_locks,
        unread,
    }
}

/// Each session that waits, with the name of who is in front of it, and with what that is if it isn't a session. Whoever
/// ends a prepared transaction needs its XID, so that stands beside the number.
async fn blockers(
    conn: &mut impl crate::reads::session::QueryRead,
    version: &Result<String>,
    rows: &[locks::LockPair],
    coverage: &mut Coverage,
) -> Vec<(u64, String, Option<TransactionWaitOwner>)> {
    let prepared = TransactionWaitOwner::Prepared;
    let is_prepared = |blocker| matches!(blocker, Blocker::Transaction { owner, .. } if owner == prepared);
    let told = match version {
        Ok(version) if rows.iter().filter_map(|row| row.blocking).any(is_prepared) => {
            let told = locks::prepared::read(conn, Flavor::of_version(version)).await;
            coverage.read(&crate::reads::sources::LIVE_LOCKS, told)
        }
        _ => None,
    };
    let named = rows.iter().filter_map(|row| Some((row.session, row.blocking?)));
    let named = named.map(|(session, blocker)| {
        let (name, owner) = match blocker {
            Blocker::Session(_) => (blocker.name(), None),
            Blocker::Transaction { owner, .. } => match &told {
                Some(Prepared::Only(xid)) if owner == prepared => (format!("{} ({xid})", blocker.name()), Some(owner)),
                // It was open at a crash, and the server hasn't begun to undo it yet.
                Some(Prepared::None) if owner == prepared => (blocker.name(), Some(TransactionWaitOwner::Recovery)),
                _ => (blocker.name(), Some(owner)),
            },
        };
        (session, name, owner)
    });
    named.collect()
}

/// What the live view says about the reads that didn't answer. The server decides which right would open them.
pub fn notes(coverage: Coverage, flavor: Option<Flavor>) -> Vec<ReportText> {
    let platforms = flavor.map(Flavor::platforms).unwrap_or_default();
    let notes = coverage.on_platforms(platforms).problems().into_iter().map(|note| {
        let (source, said) = (note.collector, note.message.message());
        message!("provider.mysql.live.source_note", source = source, message = said).into()
    });
    notes.collect()
}

/// Whether the server lists the locks on its tables at all. If it doesn't, the reader learns what stays unknown and how
/// somebody can switch the list on.
pub async fn lists_table_locks(conn: &mut impl crate::reads::session::QueryRead, coverage: &mut Coverage) -> bool {
    let source = &crate::reads::sources::METADATA_LOCKS;
    let missing = match query_one(conn, TABLE_LOCK_LIST_SQL).await {
        Ok(Some(row)) if row.number("performance_schema") == Some(0.0) => metadata_locks_not_recorded(),
        Ok(Some(row)) if row.text("enabled").is_some_and(|enabled| enabled != "YES") => metadata_locks_not_listed(),
        Ok(_) => return true,
        Err(error) => {
            coverage.source_failed(source, &error);
            return true;
        }
    };
    coverage.note(source.name, missing.message());
    false
}

/// Every (waiting, blocking) pair with what the waiter asked for, from whichever lock views this server has.
async fn wait_pairs(
    conn: &mut impl crate::reads::session::QueryRead,
    version: &Result<String>,
) -> Result<Vec<locks::LockPair>> {
    let version = version.as_ref().map_err(Clone::clone)?;
    let flavor = Flavor::of_version(version);
    let rows = query(conn, &locks::RowLockList::of(flavor, version).sql(flavor)).await?;
    rows.iter().try_for_each(|row| was_read(row, "session"))?;
    locks::decode(rows)
}

async fn metadata_waits(
    conn: &mut impl crate::reads::session::QueryRead,
    version: &Result<String>,
) -> Result<locks::MetadataWaits> {
    let version = version.as_ref().map_err(Clone::clone)?;
    let flavor = Flavor::of_version(version);
    locks::decode_metadata_waits(&query(conn, &locks::contested_locks_sql(flavor, version)).await?, flavor, version)
}

pub async fn lock_waits(conn: &mut impl crate::reads::session::QueryRead) -> Result<Vec<locks::LiveLockWait>> {
    let version = query_one(conn, VERSION_SQL).await?;
    let seen = blocking_for_version(conn, Ok(version)).await;
    match seen.unread {
        // Only an answer of the server can say that nobody waits.
        Some(error) if seen.locks.is_empty() => Err(error),
        _ => Ok(seen.locks),
    }
}

/// What each connection ran last, by its ID.
pub struct LastStatements {
    texts: HashMap<String, String>,
    /// Why a connection isn't among them.
    otherwise: PayloadUnavailable,
}

impl LastStatements {
    pub fn of(&self, id: &str) -> std::result::Result<String, PayloadUnavailable> {
        self.texts.get(id).cloned().ok_or(self.otherwise)
    }

    #[cfg(test)]
    pub fn found(texts: HashMap<String, String>) -> Self {
        Self { texts, otherwise: PayloadUnavailable::Missing }
    }
}

/// The most recent statement of each sleeping connection (performance_schema keeps it after it finished). MariaDB
/// turns the current-statement consumer off by default; the per-thread history, when on, has it too. A failed read is
/// one of `notes`.
pub async fn last_statements(
    conn: &mut impl crate::reads::session::QueryRead,
    grammar: &GrammarProfile,
    notes: &mut Vec<ReportText>,
) -> LastStatements {
    let mut out: HashMap<String, String> = HashMap::new();
    let mut otherwise = PayloadUnavailable::Missing;
    for sql in LAST_STATEMENTS_SQLS {
        let rows = match query(conn, sql).await {
            Ok(rows) => rows,
            Err(error) => {
                let note = message!("provider.mysql.live.last_statements_unread", error = error.message_source());
                if !notes.contains(&note.clone().into()) {
                    notes.push(note.into());
                }
                otherwise = if error.code == ErrorCode::PermissionDenied {
                    PayloadUnavailable::Restricted
                } else {
                    PayloadUnavailable::SourceUnavailable
                };
                continue;
            }
        };
        for r in rows {
            if let (Some(id), Some(text)) = (
                r.text("id"),
                r.text("sql_text").filter(|t| !StatementOrigin::from_sql_for_grammar(t, grammar).0.is_culprit()),
            ) {
                out.entry(id).or_insert(text);
            }
        }
    }
    LastStatements { texts: out, otherwise }
}

/// When the latest deadlock happened, in UTC. InnoDB prints the time in the server's own zone, and the server converts it,
/// daylight saving included. `None` if that doesn't tell one moment.
pub async fn printed_at(reader: &mut impl crate::reads::session::QueryRead, status: &str) -> Result<Option<String>> {
    let Some(local) = local_time(status) else { return Ok(None) };
    let rows = reader.read(&printed_time_sql(), vec![Value::from(local)], 1).await?;
    Ok(rows.first().map(|row| row.native_text("at")).transpose()?.flatten())
}

pub async fn recent(conn: &mut impl crate::reads::session::QueryRead, since_hours: f64) -> Result<DeadlockReport> {
    let seconds = cutoff_seconds(since_hours)?;
    let mut report = DeadlockReport { source: "InnoDB status".into(), since_hours, ..Default::default() };
    let status = match query_one(conn, LATEST_SQL).await {
        Err(error) if error.code != ErrorCode::PermissionDenied => return Err(error),
        read => read.ok().flatten(),
    };
    let status = status
        .and_then(|row| row.text("Status").or_else(|| row.text("status")))
        .filter(|status| !status.trim().is_empty());
    let Some(status) = status else {
        report.note = Some(needs_process_privilege().into());
        return Ok(report);
    };
    report.scope = Some(MeasurementScope::Server);
    // Without a time the deadlock stays undated: never guessed, and never counted in a window.
    let at = printed_at(conn, &status).await.unwrap_or_default();
    let cutoff = match conn.read(CUTOFF_SQL, vec![Value::Int(seconds)], 1).await {
        Ok(rows) => rows.first().and_then(|r| UtcInstant::parse(&r.text("cutoff")?).ok()),
        Err(_) => None,
    };
    let mut found = parse_at(&status, at);
    found.retain(|d| match (d.at.as_deref().and_then(|at| UtcInstant::parse(at).ok()), &cutoff) {
        (Some(at), Some(cutoff)) => at >= *cutoff,
        _ => true,
    });
    let when = if found.iter().any(|d| d.at.is_none()) {
        LatestDeadlock::Undated
    } else if cutoff.is_none() && !found.is_empty() {
        LatestDeadlock::MaybeTooOld
    } else {
        LatestDeadlock::InTheWindow
    };
    report.deadlocks = found;
    report.note = Some(only_the_latest(when).into());
    report.recent_only = true;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::session::Rec;

    #[test]
    fn one_version_observation_selects_the_correct_native_lock_layout() {
        use crate::reads::testing::{Read, complete};
        use locks::RowLockList;
        complete(async {
            for (version, list) in [
                ("8.4.0", RowLockList::PerformanceSchema),
                ("5.7.44", RowLockList::InnoDb),
                ("11.8.2-MariaDB", RowLockList::InnoDb),
            ] {
                let mut reader = Read::with(vec![
                    Ok(vec![Rec::from_values(vec![("version", version.into())])]),
                    Ok(vec![]),
                    Ok(vec![]),
                    Ok(vec![]),
                ]);
                assert!(lock_waits(&mut reader).await.unwrap().is_empty());
                let issued = reader.queries.iter().map(|(sql, _, _)| sql.as_str()).collect::<Vec<_>>();
                let tables = locks::contested_locks_sql(Flavor::of_version(version), version);
                assert_eq!(issued, [VERSION_SQL, &list.sql(Flavor::of_version(version)), &tables, TABLE_LOCK_LIST_SQL]);
            }
        });
    }

    /// What Live and the scan say about a row lock comes from the same list as the answer of an incident.
    #[test]
    fn a_blocker_without_a_session_is_a_transaction_and_a_lock_of_nobody_is_said_to_be_one() {
        use crate::reads::testing::{Read, complete};
        let wait = |session: u64, blocking: Option<u64>| {
            Rec::from_values(vec![
                ("session", session.into()),
                ("blocking", blocking.map_or(Value::Null, Value::UInt)),
                ("blocking_transaction_id", blocking.map_or(Value::Null, |_| Value::UInt(1943))),
                ("blocking_transaction_state", "RUNNING".into()),
                ("mode", "X,REC_NOT_GAP".into()),
                ("resource", "RECORD".into()),
                ("object", "shop.items".into()),
                ("index_name", "PRIMARY".into()),
                ("native_lock_id", Value::Null),
                ("native_engine", Value::Null),
            ])
        };
        let version = || Ok(vec![Rec::from_values(vec![("version", "8.4.6".into())])]);
        let xid = || {
            Rec::from_values(vec![
                ("formatID", 1u64.into()),
                ("gtrid_length", 4u64.into()),
                ("bqual_length", 0u64.into()),
                ("data", "0x6C656674".into()),
            ])
        };
        let behind = || vec![wait(7, Some(0)), wait(8, Some(7))];
        let (prepared, recovery) = (TransactionWaitOwner::Prepared, TransactionWaitOwner::Recovery);
        for (rows, told, blockers, transaction, notes) in [
            (behind(), Some(vec![xid()]), vec![("7", "trx 1943 ('left')"), ("8", "7")], Some(prepared), 0),
            (behind(), Some(vec![xid(), xid()]), vec![("7", "trx 1943"), ("8", "7")], Some(prepared), 0),
            (behind(), Some(vec![]), vec![("7", "trx 1943"), ("8", "7")], Some(recovery), 0),
            (vec![wait(7, None), wait(8, Some(7))], None, vec![("8", "7")], None, 1),
            (vec![wait(7, Some(7)), wait(7, Some(6))], None, vec![("7", "6")], None, 0),
        ] {
            let replies = [version(), Ok(rows), Ok(vec![]), Ok(vec![])].into_iter().chain(told.map(Ok));
            let mut reader = Read::with(replies.collect());
            let seen = complete(blocking_evidence(&mut reader));
            assert!(reader.replies.is_empty(), "only a prepared transaction is asked for its name");
            let name = blockers[0].1.to_owned();
            let expected = blockers.into_iter().map(|(session, by)| (session.to_owned(), by.to_owned()));
            assert_eq!(seen.blockers, expected.collect::<HashMap<_, _>>());
            let transaction = transaction.map(|owner| ActivityWaitOwner::Transaction { native_id: name, owner });
            assert_eq!(seen.transactions, Vec::from_iter(transaction));
            assert_eq!(seen.notes.len(), notes);
        }
    }

    #[test]
    fn a_server_that_lists_no_table_locks_is_said_to_and_how_to_change_that() {
        use crate::reads::testing::{Read, complete};
        for (performance_schema, enabled, missing) in [
            (0, Value::Null, Some(metadata_locks_not_recorded())),
            (1, "NO".into(), Some(metadata_locks_not_listed())),
            (1, "YES".into(), None),
        ] {
            let row = vec![("performance_schema", Value::UInt(performance_schema)), ("enabled", enabled)];
            let mut reader = Read::with(vec![Ok(vec![Rec::from_values(row)])]);
            let mut coverage = Coverage::default();
            assert_eq!(complete(lists_table_locks(&mut reader, &mut coverage)), missing.is_none());
            let notes = coverage.finish().2.into_iter().map(|note| note.message.message());
            assert!(notes.eq(missing.map(|missing| missing.message())));
        }
    }

    /// Without the right nobody can be named, and whoever looks has to learn why.
    #[test]
    fn whoever_looks_at_the_locks_learns_which_right_the_login_lacks() {
        use crate::reads::sources::{LIVE_LOCKS, METADATA_LOCKS};
        use crate::reads::testing::{Read, complete};
        for version in ["8.4.0", "11.8.2-MariaDB"] {
            let denied = || Err(culprit_model::Error::new(ErrorCode::PermissionDenied, "access denied"));
            let version_row = Rec::from_values(vec![("version", version.into())]);
            let mut reader = Read::with(vec![Ok(vec![version_row]), denied(), denied(), denied()]);
            let seen = complete(blocking_evidence(&mut reader));
            assert!(reader.replies.is_empty() && seen.locks.is_empty());
            let notes: Vec<_> = seen.notes.iter().map(ReportText::as_str).collect();
            let platforms = Flavor::of_version(version).platforms();
            let expected = [LIVE_LOCKS, METADATA_LOCKS]
                .map(|source| format!("{}: {}", source.name, source.closed_message(platforms).render()));
            assert_eq!(notes, expected);
            assert!(notes.iter().all(|note| note.ends_with(", which this login lacks.")), "{notes:?}");
        }
    }

    /// Live asks for the locks only if somebody is blocked. An empty list would leave out their details and not say why.
    #[test]
    fn a_list_of_locks_that_was_not_read_is_no_empty_list() {
        use crate::reads::testing::{Read, complete};
        use culprit_protocol::CollectionStop;
        let version = || Ok(vec![Rec::from_values(vec![("version", "8.4.6".into())])]);
        let late = || Err(CollectionStop::TimedOut.error());
        let read = |rows, metadata| {
            complete(lock_waits(&mut Read::with(vec![version(), rows, metadata, Ok(vec![])])))
                .map(|locks| locks.len())
                .map_err(|error| CollectionStop::from_error(&error))
        };
        let waits = || {
            let text = |name, value: &str| (name, Value::from(value));
            let null = |name| (name, Value::Null);
            let blocker = [("session", 8u64.into()), ("blocking", 7u64.into()), null("blocking_transaction_id")];
            let lock = [null("blocking_transaction_state"), text("mode", "X"), text("resource", "RECORD")];
            let place = [text("object", "shop.items"), text("index_name", "PRIMARY"), null("native_lock_id")];
            let values = blocker.into_iter().chain(lock).chain(place).chain([null("native_engine")]);
            Ok(vec![Rec::from_values(values.collect())])
        };
        assert_eq!(read(Ok(vec![]), Ok(vec![])), Ok(0), "nobody waits");
        assert_eq!(read(late(), Ok(vec![])), Err(CollectionStop::TimedOut));
        assert_eq!(read(Ok(vec![]), late()), Err(CollectionStop::TimedOut));
        assert_eq!(read(waits(), late()), Ok(1), "what one list says stays");
    }

    #[test]
    fn failed_version_read_stops_direct_lock_inspection() {
        use crate::reads::testing::{Read, complete};
        use culprit_protocol::CollectionStop;
        complete(async {
            let mut reader = Read::with(vec![Err(CollectionStop::TimedOut.error())]);
            let error = lock_waits(&mut reader).await.err().unwrap();
            assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
            assert_eq!(reader.queries.len(), 1);
        });
    }

    #[test]
    fn failed_or_missing_native_status_has_no_measurement_scope_or_followup_read() {
        crate::reads::testing::complete(async {
            use crate::reads::testing::Read;
            for reply in [
                Err(culprit_model::Error::new(ErrorCode::PermissionDenied, "access denied")),
                Ok(vec![]),
                Ok(vec![Rec::from_values(vec![("Status", Value::Null)])]),
                Ok(vec![Rec::from_values(vec![("Status", Value::from(" "))])]),
            ] {
                let mut io = Read::with(vec![reply]);
                let report = recent(&mut io, 24.0).await.unwrap();
                assert_eq!(report.scope, None);
                assert!(report.deadlocks.is_empty());
                assert!(report.note.is_some());
                assert_eq!(io.queries.len(), 1);
                assert_eq!(io.closed, 0, "the caller retains lifecycle ownership");
            }
        });
    }

    #[test]
    fn a_failure_that_no_privilege_would_repair_is_reported_as_it_is() {
        use crate::reads::testing::{Read, complete};
        use culprit_protocol::CollectionStop;
        let mut reader = Read::with(vec![Err(CollectionStop::TimedOut.error())]);
        let error = complete(recent(&mut reader, 24.0)).err().unwrap();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::TimedOut);
    }

    #[test]
    fn a_deadlock_without_the_servers_clock_may_be_older_than_the_period() {
        use crate::reads::{capture::events::tests::STATUS, testing::Read};
        use culprit_protocol::CollectionStop;
        let refused = || Err(CollectionStop::TimedOut.error());
        let one = |name: &'static str, value: &'static str| Ok(vec![Rec::from_values(vec![(name, value.into())])]);
        let at = || one("at", "2026-03-04T12:00:00Z");
        for (converted, cutoff, kept, when) in [
            (at(), one("cutoff", "2026-03-04T11:00:00Z"), 1, LatestDeadlock::InTheWindow),
            (at(), one("cutoff", "2026-03-04T12:00:00Z"), 1, LatestDeadlock::InTheWindow),
            (at(), one("cutoff", "2026-03-04T12:00:01Z"), 0, LatestDeadlock::InTheWindow),
            (at(), refused(), 1, LatestDeadlock::MaybeTooOld),
            (refused(), one("cutoff", "2026-03-04T12:00:01Z"), 1, LatestDeadlock::Undated),
            (refused(), refused(), 1, LatestDeadlock::Undated),
        ] {
            let mut io = Read::with(vec![one("Status", STATUS), converted, cutoff]);
            let report = crate::reads::testing::complete(recent(&mut io, 1.0)).unwrap();
            assert_eq!(report.deadlocks.len(), kept);
            assert_eq!(report.note, Some(only_the_latest(when).into()));
        }
        let mut quiet = Read::with(vec![one("Status", "INNODB MONITOR OUTPUT"), refused()]);
        let report = crate::reads::testing::complete(recent(&mut quiet, 1.0)).unwrap();
        assert_eq!(report.note, Some(only_the_latest(LatestDeadlock::InTheWindow).into()));
    }

    #[test]
    fn last_statements_that_could_not_be_read_are_named_once() {
        use crate::reads::testing::{Read, complete};
        use culprit_protocol::CollectionStop;
        let refused = || Err(CollectionStop::TimedOut.error());
        let statement = || {
            let row = vec![("id", Value::UInt(7)), ("sql_text", Value::from("SELECT 1"))];
            Ok(vec![Rec::from_values(row)])
        };
        for (replies, found, said) in [
            (vec![statement(), statement()], 1, 0),
            (vec![refused(), statement()], 1, 1),
            (vec![statement(), refused()], 1, 1),
            (vec![refused(), refused()], 0, 1),
        ] {
            let mut notes = Vec::new();
            let grammar = culprit_mysql_portable::PROFILE.grammar();
            let latest = complete(last_statements(&mut Read::with(replies), grammar, &mut notes));
            assert_eq!((latest.texts.len(), notes.len()), (found, said));
            let missing = if said == 0 { PayloadUnavailable::Missing } else { PayloadUnavailable::SourceUnavailable };
            assert_eq!(latest.of("8"), Err(missing), "connection 8 isn't in any answer");
        }
    }

    #[test]
    fn successful_native_status_keeps_server_scope_even_without_a_retained_graph() {
        crate::reads::testing::complete(async {
            use crate::reads::testing::Read;
            let mut io = Read::with(vec![
                Ok(vec![Rec::from_values(vec![("Status", Value::from("INNODB MONITOR OUTPUT"))])]),
                Ok(vec![]),
            ]);
            let report = recent(&mut io, 24.0).await.unwrap();
            assert_eq!(report.scope, Some(MeasurementScope::Server));
            assert!(!report.has_database_scope());
            assert!(report.deadlocks.is_empty());
            assert!(report.recent_only);
            assert_eq!(io.queries.len(), 2);
            assert_eq!(io.closed, 0);
        });
    }

    #[test]
    fn non_finite_or_negative_deadlock_window_is_rejected() {
        crate::reads::testing::complete(async {
            use crate::reads::testing::Read;
            for invalid in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0] {
                let mut io = Read::with(vec![]);
                assert!(recent(&mut io, invalid).await.is_err());
                assert!(io.queries.is_empty());
            }
        });
    }
}
