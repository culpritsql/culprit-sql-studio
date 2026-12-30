//! Pressure signals and the "right now" wait sample: global status counters, InnoDB metrics and the oldest open
//! transaction, plus two readings of performance_schema's wait totals a few seconds apart.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use culprit_model::{
    Coverage, Result,
    error::Held,
    message,
    resources::{OpenTransaction, Pressure},
    waits::WaitSample,
};

use crate::grants::Grants;
use crate::innodb_transactions::lists::{InnodbLists, was_read};
use crate::operations::METADATA_LOCKS;
use crate::reads::Flavor;
use crate::reads::capture::recipes::rights::SEE_SESSIONS;
use crate::reads::session::{OWN_SESSION, QueryRead, Rec, TAG, VERSION_SQL, Value, query, query_one, query_with};
use crate::reads::sources;

use crate::scan::pressure::readings::{ConnectionLimit, PressureReadings};
use crate::scan::pressure::{
    MAX_CONNECTIONS_SQL, MAX_USED_CONNECTIONS_TIME_SQL, NOW_SQL, OWN_SESSIONS_MARKED_SQL, OWN_SESSIONS_TAGGED_SQL,
    PERFORMANCE_SCHEMA_SQL, RUNNING_STATEMENTS_SQL, STATUS_NAMES, Sampled, TRX_HISTORY_LEN_SQL, WAIT_TOTALS_SQL,
    WaitReading, decode_oldest_transaction, decode_wait_totals, fold, left_out, observation, oldest_sql, peak_age_sql,
    sessions_sample_sql,
};

async fn wait_totals(conn: &mut impl QueryRead) -> Result<HashMap<String, (f64, f64)>> {
    Ok(decode_wait_totals(&query(conn, WAIT_TOTALS_SQL).await?))
}

/// Server-wide wait totals since startup.
pub struct Waits {
    /// Folded into categories, each with its biggest event.
    pub categories: Vec<WaitReading>,
    /// How long sessions waited for the definitions of tables, if the server measures that.
    pub metadata_lock_ms: Option<f64>,
}

pub async fn waits(conn: &mut impl QueryRead) -> Result<Waits> {
    let totals = wait_totals(conn).await?;
    let metadata_lock_ms = totals.get(METADATA_LOCKS).map(|(ms, _)| *ms);
    Ok(Waits { categories: fold(totals.into_iter().map(|(e, (ms, n))| (e, ms, n))), metadata_lock_ms })
}

async fn status(conn: &mut impl QueryRead) -> Result<HashMap<String, f64>> {
    crate::reads::variables::status(conn, STATUS_NAMES).await
}

/// Seconds since connections peaked at Max_used_connections, on the releases that keep the time.
async fn peak_connections_ago(conn: &mut impl QueryRead, flavor: Flavor) -> Result<Option<f64>> {
    let rows = query(conn, MAX_USED_CONNECTIONS_TIME_SQL).await?;
    let Some(at) = rows.first().and_then(|r| r.text("Value").or_else(|| r.text("value"))) else { return Ok(None) };
    let rows = query_with(conn, &peak_age_sql(flavor), vec![Value::from(at)]).await?;
    Ok(rows.first().and_then(|r| r.number("ago")).filter(|s| *s >= 0.0))
}

/// Culprit's own connections. Each of its sessions marks itself, and the server shows that also of one that does nothing.
/// Where it can't, only this session and those with a tagged statement are known, and the answer says so.
async fn own_sessions(conn: &mut impl QueryRead, coverage: &mut Coverage) -> Option<f64> {
    let count = |rows: Vec<Rec>| rows.first().and_then(|row| row.number("n"));
    let marked = query_with(conn, OWN_SESSIONS_MARKED_SQL, vec![OWN_SESSION.into()]).await.map(count);
    // The session that asks has the mark itself. Without it, the server shows nobody's.
    if let Ok(Some(marked @ 1.0..)) = marked {
        coverage.completed(&sources::OWN_SESSIONS, 1);
        return Some(marked);
    }
    let tagged = query_with(conn, OWN_SESSIONS_TAGGED_SQL, vec![Value::from(format!("%{TAG}%"))]).await.map(count);
    let tagged = coverage.read(&sources::OWN_SESSIONS, tagged).flatten();
    if tagged.is_some() {
        coverage.partial(&sources::OWN_SESSIONS, message!("provider.mysql.source.own_sessions_idle"));
    }
    tagged
}

/// Statements running right now, counted the way Live counts them: other sessions' work, never Culprit's own. The
/// process list shows a login without PROCESS only its own sessions, so that count says nothing about the server.
async fn running_statements(conn: &mut impl QueryRead, grants: &Grants) -> Result<Option<f64>> {
    if grants.held(SEE_SESSIONS) != Held::Yes {
        return Ok(None);
    }
    let rows = query_with(conn, RUNNING_STATEMENTS_SQL, vec![Value::from(format!("%{TAG}%"))]).await?;
    Ok(rows.first().and_then(|row| row.number("n")))
}

async fn history_length(conn: &mut impl QueryRead) -> Result<Option<f64>> {
    Ok(query_one(conn, TRX_HISTORY_LEN_SQL).await?.and_then(|row| row.number("n")))
}

/// The pressure counters, each source read through `Coverage::read` (`crate::reads::sources`).
pub async fn collect(
    conn: &mut impl QueryRead,
    flavor: Flavor,
    grants: &Grants,
    metadata_lock_ms: Option<f64>,
    lists: InnodbLists,
) -> (Pressure, Coverage) {
    let mut coverage = Coverage::default();
    let running_statements =
        coverage.read(&sources::RUNNING_STATEMENTS, running_statements(conn, grants).await).flatten();
    let status = coverage.read(&sources::GLOBAL_STATUS, status(conn).await);
    let connections = match &status {
        Some(counters) => connection_limit(conn, flavor, counters, &mut coverage).await,
        None => None,
    };
    let history_length = coverage.read(&sources::UNDO_HISTORY, history_length(conn).await).flatten();
    let oldest_transaction =
        coverage.read(&sources::OPEN_TRANSACTIONS, oldest_transaction(conn, lists).await).flatten();
    let readings = PressureReadings {
        status,
        running_statements,
        connections,
        history_length,
        oldest_transaction,
        metadata_lock_ms,
    };
    (readings.into_pressure(), coverage)
}

async fn connection_limit(
    conn: &mut impl QueryRead,
    flavor: Flavor,
    counters: &HashMap<String, f64>,
    coverage: &mut Coverage,
) -> Option<ConnectionLimit> {
    let limit = coverage.read(&sources::CONNECTION_LIMIT, query_one(conn, MAX_CONNECTIONS_SQL).await).flatten();
    let max = limit?.number("max").filter(|max| *max > 0.0)?;
    let culprit_sessions = own_sessions(conn, coverage).await;
    let peak_age_seconds = if counters.contains_key("Max_used_connections") {
        coverage.read(&sources::CONNECTION_PEAK, peak_connections_ago(conn, flavor).await).flatten()
    } else {
        None
    };
    Some(ConnectionLimit { max, culprit_sessions, peak_age_seconds })
}

async fn oldest_transaction(conn: &mut impl QueryRead, lists: InnodbLists) -> Result<Option<OpenTransaction>> {
    // Program names require performance_schema connection attributes.
    let row = match query_one(conn, &oldest_sql(lists, true)).await {
        Ok(found) => found,
        Err(_) => query_one(conn, &oldest_sql(lists, false)).await?,
    };
    row.iter().try_for_each(|row| was_read(row, "session"))?;
    row.as_ref().map(decode_oldest_transaction).transpose()
}

pub async fn observed_at(conn: &mut impl QueryRead) -> Result<String> {
    Ok(query_one(conn, NOW_SQL).await?.and_then(|row| row.text("now")).unwrap_or_default())
}

async fn instrumented(conn: &mut impl QueryRead, on: Option<bool>) -> Option<HashMap<String, (f64, f64)>> {
    if on != Some(true) {
        return None;
    }
    wait_totals(conn).await.ok()
}

async fn sampled_status(conn: &mut impl QueryRead) -> Option<HashMap<String, f64>> {
    status(conn).await.ok()
}

async fn innodb_lists(conn: &mut impl QueryRead) -> Result<InnodbLists> {
    let version = query_one(conn, VERSION_SQL).await?.and_then(|row| row.text("version")).unwrap_or_default();
    Ok(InnodbLists::of(Flavor::of_version(&version), &version))
}

/// Readings of performance_schema's wait totals `seconds` apart, with the process list sampled once a second in
/// between.
pub async fn sample<F: std::future::Future<Output = ()>>(
    conn: &mut impl QueryRead,
    seconds: u32,
    sleep: impl Fn(Duration) -> F,
) -> Result<WaitSample<WaitReading>> {
    let started = Instant::now();
    let taken_at = observed_at(conn).await?;
    let lists = innodb_lists(conn).await?;
    // The summary says what is missing where one of these is `None`.
    let instruments_on = match query_one(conn, PERFORMANCE_SCHEMA_SQL).await {
        Ok(row) => row.map(|r| r.flag("ps")),
        Err(_) => None,
    };
    let first = instrumented(conn, instruments_on).await;
    let status_before = sampled_status(conn).await;
    let mut observed: BTreeMap<(&'static str, String), f64> = BTreeMap::new();
    let mut without_list = false;
    let ticks = seconds.max(1) + 1;
    for tick in 0..ticks {
        let rows = query(conn, &sessions_sample_sql(lists)).await?;
        without_list |= left_out(&rows)?;
        for r in rows {
            *observed.entry(observation(r.text("state"), r.text("trx_state"))).or_default() += 1.0;
        }
        if tick + 1 < ticks {
            sleep(Duration::from_secs(1)).await;
        }
    }
    let second = instrumented(conn, instruments_on).await;
    let status_after = sampled_status(conn).await;
    Ok(Sampled {
        taken_at,
        seconds,
        elapsed: started.elapsed().as_secs_f64().max(1.0),
        ticks,
        observed,
        left_out: without_list,
        instruments_on,
        first,
        second,
        status_before,
        status_after,
    }
    .summary())
}

#[cfg(test)]
mod tests {
    use super::{InnodbLists, collect, oldest_transaction, sources};
    use crate::{
        grants::{Grants, test_support::login},
        reads::{
            Flavor,
            session::{Rec, Value},
            testing::{Read, complete},
        },
    };
    use culprit_model::{
        Coverage, Error, ErrorCode, Result,
        coverage::{SourceState, source_outcome},
        resources::signal_id,
    };

    fn process_list(running: u64) -> Rec {
        Rec::from_values(vec![("n", Value::UInt(running))])
    }

    #[test]
    fn a_login_without_process_takes_the_running_statements_from_the_server() {
        for (grants, expected) in [(login("PROCESS"), 0.0), (login("USAGE"), 7.0), (Grants::default(), 7.0)] {
            let sees_all = grants == login("PROCESS");
            let threads = Rec::from_values(vec![("Variable_name", "Threads_running".into()), ("Value", "8".into())]);
            let mut replies = Vec::from_iter(sees_all.then(|| Ok(vec![process_list(0)])));
            replies.extend([Ok(vec![threads]), Ok(vec![]), Ok(vec![]), Ok(vec![])]);
            let mut reader = Read::with(replies);
            let (pressure, _) = complete(collect(&mut reader, Flavor::Mysql, &grants, None, InnodbLists::Cheap));
            assert!(reader.replies.is_empty());
            assert_eq!(reader.queries[0].0.contains("PROCESSLIST"), sees_all, "it would count only its own sessions");
            let [signal] = pressure.signals.as_slice() else { panic!("expected only the running statements") };
            assert_eq!((signal.key.as_str(), signal.value), (signal_id::THREADS_RUNNING, expected));
        }
    }

    /// Without a limit there is no share of it to state, and nothing more to ask about it.
    #[test]
    fn connections_are_compared_only_with_a_limit() {
        for (max, sessions_asked) in [(100, 1), (0, 0)] {
            let connected =
                Rec::from_values(vec![("Variable_name", "Threads_connected".into()), ("Value", "80".into())]);
            let limit = Rec::from_values(vec![("max", Value::UInt(max))]);
            let mut replies = vec![Ok(vec![process_list(0)]), Ok(vec![connected]), Ok(vec![limit])];
            replies.extend((0..sessions_asked).map(|_| Ok(vec![Rec::from_values(vec![("n", Value::UInt(1))])])));
            replies.extend([Ok(vec![]), Ok(vec![])]);
            let mut reader = Read::with(replies);
            let (pressure, _) =
                complete(collect(&mut reader, Flavor::Mysql, &login("PROCESS"), None, InnodbLists::Cheap));
            assert!(reader.replies.is_empty());
            let compared = pressure.signals.iter().any(|signal| signal.key == signal_id::CONNECTIONS);
            assert_eq!(compared, max > 0, "a limit of {max}");
        }
    }

    #[test]
    fn a_failed_status_read_keeps_the_process_list_and_its_own_coverage_gap() {
        let mut reader = Read::with(vec![
            Ok(vec![process_list(0)]),
            Err(Error::invalid("global status unavailable")),
            Ok(vec![]),
            Ok(vec![]),
        ]);
        let (pressure, coverage) =
            complete(collect(&mut reader, Flavor::Mysql, &login("PROCESS"), None, InnodbLists::Cheap));
        assert!(reader.replies.is_empty());
        let [signal] = pressure.signals.as_slice() else { panic!("expected the observed process list count") };
        assert_eq!(signal.key, signal_id::THREADS_RUNNING);
        assert_eq!(signal.value, 0.0);
        let (_, _, _, outcomes) = coverage.into_parts();
        let status = source_outcome(&outcomes, sources::GLOBAL_STATUS.name).unwrap();
        assert_eq!(status.state, SourceState::Unavailable);
        let oldest = source_outcome(&outcomes, sources::OPEN_TRANSACTIONS.name).unwrap();
        assert_eq!(oldest.state, SourceState::Collected);
    }

    #[test]
    fn what_could_not_be_read_about_connections_is_a_gap_and_never_a_count() {
        let refused = || Err(Error::invalid("the read ran out of time"));
        let one = |name: &'static str, value: Value| Ok(vec![Rec::from_values(vec![(name, value)])]);
        let status = || {
            let counter = |name: &'static str, value: &'static str| {
                Rec::from_values(vec![("Variable_name", name.into()), ("Value", value.into())])
            };
            Ok(vec![counter("Threads_connected", "80"), counter("Max_used_connections", "90")])
        };
        for (sessions, peak_read, connections, gaps) in [
            (vec![one("n", Value::UInt(2))], true, Some(78.0), &[][..]),
            (vec![refused(), refused()], true, None, &[sources::OWN_SESSIONS.name]),
            (vec![one("n", Value::UInt(1))], false, Some(79.0), &[sources::CONNECTION_PEAK.name]),
        ] {
            let mut replies = vec![Ok(vec![process_list(0)]), status(), one("max", Value::UInt(100))];
            replies.extend(sessions);
            if peak_read {
                replies.extend([one("Value", "2026-03-04 12:00:00".into()), one("ago", Value::UInt(60))]);
            } else {
                replies.push(refused());
            }
            replies.extend([Ok(vec![]), Ok(vec![])]);
            let mut reader = Read::with(replies);
            let (pressure, coverage) =
                complete(collect(&mut reader, Flavor::Mysql, &login("PROCESS"), None, InnodbLists::Cheap));
            assert!(reader.replies.is_empty());
            let used = pressure.signals.iter().find(|signal| signal.key == signal_id::CONNECTIONS);
            assert_eq!(used.map(|signal| signal.value), connections);
            let shown = |key| pressure.signals.iter().any(|signal| signal.key == key);
            assert!(shown(signal_id::MAX_USED_CONNECTIONS));
            assert_eq!(shown(signal_id::MAX_USED_CONNECTIONS_AGO), peak_read);
            let outcomes = coverage.outcomes();
            let unread = outcomes.iter().filter(|outcome| outcome.state == SourceState::Unavailable);
            assert_eq!(unread.map(|outcome| outcome.source.as_str()).collect::<Vec<_>>(), gaps);
        }
    }

    /// `performance_schema` is switched off, or the login may not read it.
    #[test]
    fn a_count_without_the_idle_sessions_of_culprit_says_so() {
        let number = |n: u64| Ok(vec![Rec::from_values(vec![("n", n.into())])]);
        let refused = || Err(Error::invalid("the login may not read it"));
        const GAP: &str = "its idle ones may count as those of the applications";
        for (replies, counted, says_so) in [
            (vec![number(2)], 2.0, false),
            (vec![number(0), number(3)], 3.0, true),
            (vec![refused(), number(3)], 3.0, true),
        ] {
            let mut reader = Read::with(replies);
            let mut coverage = Coverage::default();
            assert_eq!(complete(super::own_sessions(&mut reader, &mut coverage)), Some(counted));
            assert!(reader.replies.is_empty());
            let outcomes = coverage.outcomes();
            let [outcome] = outcomes.as_slice() else { panic!("{outcomes:?}") };
            assert_eq!(outcome.state == SourceState::Partial, says_so);
            assert_eq!(outcome.reason_text().is_some_and(|reason| reason.contains(GAP)), says_so, "{outcome:?}");
        }
    }

    #[test]
    fn the_oldest_transaction_of_a_server_with_a_long_queue_is_unknown_and_not_missing() {
        let lists = InnodbLists::Dear(Flavor::Mariadb);
        let answer = |session: Value, waiting: u64| {
            let row = vec![("session", session), ("seconds", 90u64.into()), ("row_waits_now", waiting.into())];
            let mut reader = Read::with(vec![Ok(vec![Rec::from_values(row)])]);
            complete(oldest_transaction(&mut reader, lists))
        };
        assert!(answer("7".into(), 12).unwrap().is_some());
        assert_eq!(answer(Value::Null, 1_000).unwrap_err().code, ErrorCode::Unsupported);
    }

    #[test]
    fn a_sample_says_which_of_its_readings_failed() {
        let refused = || Err(Error::invalid("the read ran out of time"));
        let instruments = |on| Ok(vec![Rec::from_values(vec![("ps", Value::UInt(on))])]);
        let counter = |value: &'static str| {
            Ok(vec![Rec::from_values(vec![("Variable_name", "Questions".into()), ("Value", value.into())])])
        };
        // The clock, the release, what `before` scripts, the two looks at the process list, and what `after` scripts.
        let sampled = |before: Vec<Result<Vec<Rec>>>, after: Vec<Result<Vec<Rec>>>| {
            let mut replies = vec![Ok(vec![]), Ok(vec![Rec::from_values(vec![("version", "8.4.6".into())])])];
            replies.extend(before);
            replies.extend([Ok(vec![]), Ok(vec![])]);
            replies.extend(after);
            let mut reader = Read::with(replies);
            let sample = complete(super::sample(&mut reader, 1, |_| std::future::ready(()))).unwrap();
            assert!(reader.replies.is_empty(), "every scripted read was asked for");
            let said = sample.notes.iter().map(ToString::to_string).collect::<Vec<_>>().join(" ");
            (said.contains("wait totals couldn't be read"), said.contains("status counters couldn't be read"))
        };
        let totals = || Ok(vec![]);
        for (before, after, unread) in [
            (vec![instruments(1), totals(), counter("5")], vec![totals(), counter("9")], (false, false)),
            (vec![instruments(1), refused(), counter("5")], vec![totals(), counter("9")], (true, false)),
            (vec![instruments(1), totals(), counter("5")], vec![refused(), counter("9")], (true, false)),
            (vec![instruments(0), counter("5")], vec![counter("9")], (false, false)),
            (vec![refused(), counter("5")], vec![counter("9")], (true, false)),
            (vec![instruments(0), refused()], vec![counter("9")], (false, true)),
            (vec![instruments(0), counter("5")], vec![refused()], (false, true)),
        ] {
            assert_eq!(sampled(before, after), unread);
        }
    }

    /// A login without PROCESS reads every setting, so what it can't read must not leave the settings checks unsure.
    #[test]
    fn a_value_that_could_not_be_read_is_a_gap_of_its_own() {
        let refused = || Err(Error::invalid("PROCESS privilege needed"));
        let counters = Rec::from_values(vec![("Variable_name", "Questions".into()), ("Value", "7".into())]);
        let mut reader = Read::with(vec![refused(), Ok(vec![counters]), refused(), refused(), Ok(vec![])]);
        let (pressure, coverage) =
            complete(collect(&mut reader, Flavor::Mysql, &login("PROCESS"), None, InnodbLists::Cheap));
        assert!(reader.replies.is_empty());
        assert!(pressure.signals.iter().all(|signal| signal.key != signal_id::HISTORY_LENGTH));
        let (_, _, _, outcomes) = coverage.into_parts();
        for source in [&sources::RUNNING_STATEMENTS, &sources::CONNECTION_LIMIT, &sources::UNDO_HISTORY] {
            let unread = source_outcome(&outcomes, source.name).unwrap();
            assert_eq!(unread.state, SourceState::Unavailable, "{}", source.name);
            assert_eq!(unread.reason_text(), Some("PROCESS privilege needed"));
        }
        for (needed, _) in crate::analysis_policy::EVIDENCE_POLICY.settings_sources {
            let read = source_outcome(&outcomes, needed);
            assert!(read.is_none_or(|read| read.state == SourceState::Collected), "{needed}: {read:?}");
        }
        assert_eq!(source_outcome(&outcomes, sources::GLOBAL_STATUS.name).unwrap().state, SourceState::Collected);
    }
}
