//! Pasted log and structured DETAIL parsing, with native cycle qualification.

use super::{
    MAX_POSTGRES_DEADLOCK_EDGES, native_pid, postgres_deadlock_cycle_is_valid, postgres_log_lock_mode_is_valid,
};
use culprit_model::deadlock::{
    Deadlock, DeadlockIdentity, DeadlockParticipant, DeadlockPolicy, DeadlockProcess, DeadlockResource, LockHolder,
    classify_for,
};

fn classify(deadlock: &mut Deadlock) {
    let policy = crate::PLAN_POLICY.plan;
    let syntax = &crate::advice_fragments::ADVICE_SYNTAX;
    classify_for(
        DeadlockPolicy {
            owner: Some(crate::ID),
            key_lookup_avoided_by_row_versions: policy.deadlock_key_lookup_avoided_by_row_versions,
            write_lock_hint_sql: syntax.deadlock_write_lock_hint,
            rcsi_sql: syntax.deadlock_rcsi,
            retry_detail: policy.deadlock_retry_detail.as_ref().map(culprit_model::TextSpec::to_message),
        },
        deadlock,
    );
}

/// Deadlocks in pasted Postgres server log text (`ERROR: deadlock detected` with its DETAIL and CONTEXT lines).
pub fn parse_deadlock_log(text: &str) -> Vec<Deadlock> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    for (start, line) in lines.iter().enumerate() {
        if !line.contains("deadlock detected") {
            continue;
        }
        let block: Vec<&str> = lines[start + 1..]
            .iter()
            .take_while(|line| !line.contains("deadlock detected"))
            .take(40)
            .copied()
            .collect();
        let detail = block
            .iter()
            .take_while(|line| !pasted_section_start(line))
            .map(|line| line.split_once("DETAIL:").map_or(*line, |(_, detail)| detail))
            .collect::<Vec<_>>()
            .join("\n");
        let Some(graph) = detail_graph(&detail) else { continue };
        let reporter = bracketed_pid(line);
        let mut deadlock = graph.deadlock("pasted log", printed_clock(line), reporter.as_deref(), log_time(line));
        // Pasted text keeps its existing per-process statement presentation. Structured input instead supplies only
        // the reporting backend's separate native statement field: application SQL must not forge another process.
        for line in &block {
            attach_pasted_statement(&mut deadlock, line);
        }
        let context = block.iter().find_map(|line| line.split_once("CONTEXT:").map(|(_, context)| context));
        attach_relation(&mut deadlock, reporter.as_deref(), context);
        classify(&mut deadlock);
        out.push(deadlock);
    }
    out
}

pub struct DeadlockLogContext<'a> {
    pub reporter: Option<&'a str>,
    pub statement: Option<&'a str>,
    pub context: Option<&'a str>,
    /// The time as the log has it, in the zone of the server.
    pub logged_at: &'a str,
    pub at: Option<String>,
}

/// SQLSTATE establishes a structured deadlock. The English DETAIL grammar can provide a graph, but a localized or
/// unsupported graph stays unavailable. No synthetic log header or application SQL is fed to this graph decoder.
pub fn parse_deadlock_details(detail: &str, context: DeadlockLogContext<'_>) -> Option<Deadlock> {
    let clock = printed_clock(context.logged_at);
    let graph = detail_graph(detail)?;
    let mut deadlock = graph.deadlock("postgres-structured-log", clock, context.reporter, context.at);
    attach_relation(&mut deadlock, context.reporter, context.context);
    if let (Some(statement), Some(victim)) =
        (context.statement, deadlock.processes.iter_mut().find(|process| process.victim))
    {
        victim.statement = Some(statement.to_owned());
    }
    classify(&mut deadlock);
    Some(deadlock)
}

/// The cycle that a DETAIL tells.
struct Graph {
    processes: Vec<DeadlockProcess>,
    resources: Vec<DeadlockResource>,
}

impl Graph {
    /// The process that logged the error is the one that PostgreSQL ended.
    fn deadlock(mut self, source: &str, clock: Option<String>, reporter: Option<&str>, at: Option<String>) -> Deadlock {
        for process in &mut self.processes {
            process.victim = reporter == Some(process.id.as_str());
        }
        let id = self.identity(clock).id();
        Deadlock::with_id(id, source, at, self.processes, self.resources)
    }

    /// Every form of the log has these, and nothing in it comes from a statement.
    fn identity(&self, clock: Option<String>) -> DeadlockIdentity {
        let participant = |process: &DeadlockProcess| DeadlockParticipant {
            victim: process.victim,
            numbers: vec![("process", process.id.clone())],
        };
        DeadlockIdentity {
            at: clock,
            participants: self.processes.iter().map(participant).collect(),
            locks: self
                .resources
                .iter()
                .map(|lock| lock.id.clone())
                .filter(|lock| is_the_servers_number(lock))
                .collect(),
        }
    }
}

/// Whether a lock is named by numbers that PostgreSQL itself gave out, as in `transaction 838` or `tuple (0,1) of relation
/// 16385 of database 5`. The keys of an advisory lock come from the application, and any other text can be anything.
fn is_the_servers_number(lock: &str) -> bool {
    const WORDS: [&str; 14] = [
        "class",
        "database",
        "extension",
        "object",
        "of",
        "page",
        "relation",
        "remote",
        "speculative",
        "subscription",
        "token",
        "transaction",
        "tuple",
        "virtual",
    ];
    lock.split(|c: char| c.is_ascii_digit() || " (),/-".contains(c))
        .all(|word| word.is_empty() || WORDS.contains(&word))
}

/// PostgreSQL emits all wait edges before the explicit per-process query section. Arbitrary unsupported lines in
/// the graph cannot qualify a valid prefix; after the query boundary, multiline SQL is never parsed as another edge.
fn detail_graph(detail: &str) -> Option<Graph> {
    let mut processes: Vec<DeadlockProcess> = Vec::new();
    let mut resources = Vec::new();
    for line in detail.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if let Some(pid) = detail_query_pid(line) {
            if !processes.iter().any(|process| process.id == pid) {
                return None;
            }
            break;
        }
        let (pid, mode, what, blocker) = detail_edge(line)?;
        if resources.len() == MAX_POSTGRES_DEADLOCK_EDGES {
            return None;
        }
        resources.push(DeadlockResource {
            id: what.into(),
            kind: what.split_whitespace().next()?.into(),
            object: None,
            index: None,
            holders: vec![LockHolder { process: blocker.into(), mode: None }],
            waiters: vec![LockHolder { process: pid.into(), mode: Some(mode.into()) }],
        });
        if !processes.iter().any(|process| process.id == pid) {
            processes.push(DeadlockProcess {
                id: pid.into(),
                session: Some(pid.into()),
                wait_mode: Some(mode.into()),
                ..Default::default()
            });
        }
    }
    postgres_deadlock_cycle_is_valid(resources.iter().flat_map(|resource| {
        resource
            .waiters
            .iter()
            .zip(&resource.holders)
            .map(|(waiter, holder)| (waiter.process.as_str(), holder.process.as_str()))
    }))
    .then_some(Graph { processes, resources })
}

fn detail_query_pid(line: &str) -> Option<&str> {
    let (pid, _) = line.strip_prefix("Process ")?.split_once(':')?;
    native_pid(pid).then_some(pid)
}

/// Pasted stderr records carry their other native sections outside DETAIL. Keep those headers out of the shared
/// native DETAIL decoder; an unknown line inside structured DETAIL must not be guessed into a section boundary.
fn pasted_section_start(line: &str) -> bool {
    let content = line.split_once("] ").map_or(line, |(_, content)| content).trim_start();
    ["HINT:", "CONTEXT:", "STATEMENT:", "ERROR:", "FATAL:", "PANIC:", "LOG:", "NOTICE:", "WARNING:", "INFO:"]
        .iter()
        .any(|prefix| content.starts_with(prefix))
}

fn detail_edge(line: &str) -> Option<(&str, &str, &str, &str)> {
    let (pid, rest) = line.strip_prefix("Process ")?.split_once(" waits for ")?;
    let (mode, rest) = rest.split_once(" on ")?;
    let (what, blocker) = rest.split_once("; blocked by process ")?;
    let blocker = blocker.strip_suffix('.')?;
    (native_pid(pid) && native_pid(blocker) && postgres_log_lock_mode_is_valid(mode) && !what.is_empty())
        .then_some((pid, mode, what, blocker))
}

fn attach_pasted_statement(deadlock: &mut Deadlock, line: &str) {
    let line = line.split_once("DETAIL:").map_or(line, |(_, detail)| detail).trim();
    if let Some((pid, statement)) = line.strip_prefix("Process ").and_then(|line| line.split_once(": "))
        && native_pid(pid)
        && let Some(process) = deadlock.processes.iter_mut().find(|process| process.id == pid)
    {
        process.statement = Some(statement.trim().into());
    }
}

fn attach_relation(deadlock: &mut Deadlock, reporter: Option<&str>, context: Option<&str>) {
    if let (Some(relation), Some(victim)) = (context.and_then(context_relation), reporter) {
        for resource in deadlock
            .resources
            .iter_mut()
            .filter(|resource| resource.waiters.iter().any(|waiter| waiter.process == victim))
        {
            resource.object = Some(relation.clone());
        }
    }
}

fn context_relation(context: &str) -> Option<String> {
    let context = context.trim();
    if !["while updating tuple ", "while deleting tuple ", "while locking tuple "]
        .iter()
        .any(|prefix| context.starts_with(prefix))
    {
        return None;
    }
    context.split_once(" in relation \"")?.1.strip_suffix('"').map(str::to_owned)
}

fn bracketed_pid(line: &str) -> Option<String> {
    let inside = line.split_once('[')?.1.split_once(']')?.0;
    inside.chars().all(|c| c.is_ascii_digit()).then(|| inside.to_string())
}

/// `2026-10-11 13:48:28.887 UTC [539] ERROR: …` → `2026-10-11T13:48:28Z` (only when the log says UTC).
fn log_time(line: &str) -> Option<String> {
    let zone = line.split_whitespace().nth(2)?;
    let clock = printed_clock(line).filter(|_| matches!(zone, "UTC" | "GMT"))?;
    Some(format!("{clock}Z"))
}

/// The date and the time at the beginning of `line`, in whole seconds because not every form of the log has more.
fn printed_clock(line: &str) -> Option<String> {
    let mut parts = line.split_whitespace();
    let clock = format!("{}T{}", parts.next()?, parts.next()?.split('.').next()?);
    culprit_model::time::parse_local_time(&clock)?;
    Some(clock)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::deadlock::DeadlockPattern;

    pub(crate) const LOG: &str = "2026-10-11 13:48:28.887 UTC [539] ERROR:  deadlock detected
2026-10-11 13:48:28.887 UTC [539] DETAIL:  Process 539 waits for ShareLock on transaction 838; blocked by process 545.
\tProcess 545 waits for ShareLock on transaction 837; blocked by process 539.
\tProcess 539: UPDATE customers SET id = id WHERE id = 1
\tProcess 545: UPDATE orders SET id = id WHERE id = 1
2026-10-11 13:48:28.887 UTC [539] HINT:  See server log for query details.
2026-10-11 13:48:28.887 UTC [539] CONTEXT:  while updating tuple (0,1) in relation \"customers\"
2026-10-11 13:48:28.887 UTC [539] STATEMENT:  UPDATE customers SET id = id WHERE id = 1";

    #[test]
    fn a_pasted_log_deadlock_is_explained() {
        let found = parse_deadlock_log(LOG);
        assert_eq!(found.len(), 1);
        let d = &found[0];
        assert_eq!(d.at.as_deref(), Some("2026-10-11T13:48:28Z"));
        assert_eq!(d.processes.len(), 2);
        assert_eq!(d.victim().unwrap().id, "539");
        assert_eq!(d.processes[1].statement.as_deref(), Some("UPDATE orders SET id = id WHERE id = 1"));
        assert_eq!(d.pattern, DeadlockPattern::OppositeOrder);
        assert_eq!(d.objects, vec!["customers".to_string()]);
        assert!(d.fixes.iter().any(|f| f.detail.contains("40P01")));
        assert!(parse_deadlock_log("nothing here").is_empty());
    }

    #[test]
    fn structured_fields_do_not_turn_the_reporting_statement_into_another_process_edge() {
        let detail = "Process 539 waits for ShareLock on transaction 838; blocked by process 545.\nProcess 545 waits for ShareLock on transaction 837; blocked by process 539.";
        let statement = "Process 999 waits for ShareLock on transaction 1; blocked by process 539.";
        let graph = parse_deadlock_details(
            detail,
            DeadlockLogContext {
                reporter: Some("539"),
                statement: Some(statement),
                context: None,
                logged_at: "",
                at: None,
            },
        )
        .unwrap();
        assert_eq!(graph.processes.len(), 2);
        assert_eq!(graph.victim().unwrap().id, "539");
        assert_eq!(graph.victim().unwrap().statement.as_deref(), Some(statement));
        assert!(graph.processes.iter().all(|process| process.id != "999"));
        assert!(graph.at.is_none());
    }

    /// Everybody may see the ID, so nobody can try values on it. An application makes up the keys of its advisory locks.
    #[test]
    fn only_the_servers_own_numbers_make_the_id_of_a_deadlock() {
        let id = |log: &str| parse_deadlock_log(log).remove(0).id;
        assert_eq!(id(&LOG.replace("WHERE id = 1", "WHERE id = 2")), id(LOG));
        let advisory = |key: u32| {
            LOG.replace("ShareLock on transaction 838", &format!("ExclusiveLock on advisory lock [5,0,{key},1]"))
        };
        assert_ne!(advisory(4711), LOG);
        assert_eq!(id(&advisory(4711)), id(&advisory(4712)));
        for (was, is) in [("transaction 838", "transaction 839"), ("13:48:28", "13:48:29"), ("545", "546")] {
            assert_ne!(id(&LOG.replace(was, is)), id(LOG), "{was}");
        }
    }

    #[test]
    fn a_lock_is_taken_by_its_name_only_if_postgresql_made_the_numbers() {
        for lock in ["transaction 838", "virtual transaction 4/42", "tuple (0,1) of relation 16385 of database 5"] {
            assert!(is_the_servers_number(lock), "{lock}");
        }
        for lock in ["advisory lock [5,0,4711,1]", "user lock [5,0,4711]", "relation customers"] {
            assert!(!is_the_servers_number(lock), "{lock}");
        }
    }

    #[test]
    fn a_partial_cycle_or_unknown_detail_line_cannot_qualify_a_valid_prefix() {
        let context =
            || DeadlockLogContext { reporter: Some("539"), statement: None, context: None, logged_at: "", at: None };
        let edge = "Process 539 waits for ShareLock on transaction 838; blocked by process 545.";
        assert!(parse_deadlock_details(edge, context()).is_none());
        let cycle = format!("{edge}\nProcess 545 waits for ShareLock on transaction 837; blocked by process 539.");
        assert!(parse_deadlock_details(&cycle, context()).is_some());
        assert!(parse_deadlock_details(&format!("{cycle}\nunsupported native detail"), context()).is_none());
    }
}
