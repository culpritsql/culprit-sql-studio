//! Portable deadlock evidence and display DTOs.

use crate::{MeasurementScope, format, key, t};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Default, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct DeadlockProcess {
    /// The engine's id for the participant (`process1a2b`, `(1)`, a Postgres pid).
    pub id: String,
    /// The session (SPID, thread id, pid) when known.
    pub session: Option<String>,
    pub victim: bool,
    pub statement: Option<String>,
    /// Stored procedure or function the statement ran in.
    pub procedure: Option<String>,
    pub login: Option<String>,
    pub host: Option<String>,
    pub application: Option<String>,
    pub database: Option<String>,
    pub isolation: Option<String>,
    /// The lock mode it was waiting for.
    pub wait_mode: Option<String>,
    /// Transaction log the victim had written (SQL Server): bigger means more work rolled back.
    pub log_used: Option<f64>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Default, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct LockHolder {
    pub process: String,
    pub mode: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Default, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct DeadlockResource {
    pub id: String,
    /// `keylock`, `pagelock`, `objectlock`, `ridlock`, `exchangeEvent`, `RECORD`, `TABLE`, `transaction`.
    pub kind: String,
    /// `schema.table`, when known.
    pub object: Option<String>,
    pub index: Option<String>,
    pub holders: Vec<LockHolder>,
    pub waiters: Vec<LockHolder>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DeadlockPattern {
    /// A read through a nonclustered (secondary) index plus a lookup, against an update of the same rows.
    KeyLookup,
    /// Both read the same rows, then both tried to change them.
    LockConversion,
    /// Each locked one thing, then wanted what the other had: opposite order.
    OppositeOrder,
    /// Row locks escalated to a table lock that collided with another transaction.
    LockEscalation,
    /// The threads of one parallel query waited on each other.
    Parallelism,
    /// A cycle that matches none of the above.
    Cycle,
}

impl DeadlockPattern {
    pub fn label(self) -> String {
        self.label_at(crate::i18n::LabelPosition::Inline)
    }

    pub fn leading_label(self) -> String {
        self.label_at(crate::i18n::LabelPosition::Initial)
    }

    fn label_at(self, position: crate::i18n::LabelPosition) -> String {
        match self {
            DeadlockPattern::KeyLookup => t!("core.deadlock.pattern.key_lookup", position = position),
            DeadlockPattern::LockConversion => t!("core.deadlock.pattern.lock_conversion", position = position),
            DeadlockPattern::OppositeOrder => t!("core.deadlock.pattern.opposite_order", position = position),
            DeadlockPattern::LockEscalation => t!("core.deadlock.pattern.lock_escalation", position = position),
            DeadlockPattern::Parallelism => t!("core.deadlock.pattern.parallelism", position = position),
            DeadlockPattern::Cycle => t!("core.deadlock.pattern.cycle", position = position),
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Default, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct DeadlockFix {
    pub title: String,
    pub detail: String,
    /// Copy-only SQL; Culprit never runs it.
    #[ts(as = "Option<String>")]
    pub sql: Option<crate::AdviceSql>,
    /// A finding id that is the same fix, when the scan found it (e.g. `config:read-committed-snapshot`).
    pub finding: Option<String>,
    /// Which advice it is, so a sentence can name it in its own words.
    #[serde(default)]
    pub kind: Option<DeadlockFixKind>,
}

/// The advice a [`DeadlockFix`] gives.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum DeadlockFixKind {
    /// Cover the read's columns so it skips the key lookup.
    SkipLookup,
    /// Change rows through the primary key.
    PrimaryKey,
    /// Take the write lock when reading.
    WriteLock,
    /// Touch tables and rows in one order.
    SameOrder,
    ShortTransactions,
    /// Change fewer rows per statement, below lock escalation.
    FewerRows,
    /// Fix the plan that goes parallel.
    ParallelPlan,
    /// Retry the victim.
    Retry,
    /// Turn on READ_COMMITTED_SNAPSHOT.
    ReadCommittedSnapshot,
}

impl DeadlockFixKind {
    /// The message key of the fix offered as another way after "Or" ("let reads stop taking shared locks"): its title
    /// as a sentence continues with it. Only fixes with a statement to run are offered so.
    pub fn alternative_key(self) -> Option<&'static str> {
        match self {
            DeadlockFixKind::ReadCommittedSnapshot => Some(key!("core.deadlock.fix.rcsi.alternative")),
            DeadlockFixKind::WriteLock => Some(key!("core.deadlock.fix.write_lock.alternative")),
            _ => None,
        }
    }
}

#[derive(Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct Deadlock {
    /// Stable for the same event: time plus participants.
    pub id: String,
    /// When the engine detected it (RFC 3339 UTC), when known.
    pub at: Option<String>,
    /// Where it came from: `system_health`, `InnoDB status`, `pasted`.
    pub source: String,
    pub processes: Vec<DeadlockProcess>,
    pub resources: Vec<DeadlockResource>,
    pub pattern: DeadlockPattern,
    /// Tables involved, `schema.table`.
    pub objects: Vec<String>,
    pub headline: String,
    pub explanation: String,
    pub fixes: Vec<DeadlockFix>,
    /// Owner that classified this deadlock's advice SQL, used to scope front-door presentation
    /// inside multi-owner containers (e.g. `WindowTelemetry`). Not serialized on the wire.
    #[serde(skip)]
    #[ts(skip)]
    advice_engine: Option<crate::EngineId>,
}

impl PartialEq for Deadlock {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
            && self.at == other.at
            && self.source == other.source
            && self.processes == other.processes
            && self.resources == other.resources
            && self.pattern == other.pattern
            && self.objects == other.objects
            && self.headline == other.headline
            && self.explanation == other.explanation
            && self.fixes == other.fixes
    }
}

impl Serialize for Deadlock {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            id: &'a str,
            at: &'a Option<String>,
            source: &'a str,
            processes: &'a [DeadlockProcess],
            resources: &'a [DeadlockResource],
            pattern: DeadlockPattern,
            objects: &'a [String],
            headline: &'a str,
            explanation: &'a str,
            fixes: &'a [DeadlockFix],
        }
        let wire = Wire {
            id: &self.id,
            at: &self.at,
            source: &self.source,
            processes: &self.processes,
            resources: &self.resources,
            pattern: self.pattern,
            objects: &self.objects,
            headline: &self.headline,
            explanation: &self.explanation,
            fixes: &self.fixes,
        };
        if let Some(engine) = &self.advice_engine {
            crate::advice_sql::with_engine_presentation(engine, || wire.serialize(serializer))
        } else {
            wire.serialize(serializer)
        }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Default, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct DeadlockReport {
    /// The actual native source's measurement scope. Display names and graph database labels do not establish it.
    /// Shared or unknown history cannot establish deadlock counts for the snapshot's current database.
    #[serde(deserialize_with = "Option::deserialize")]
    pub scope: Option<MeasurementScope>,
    /// Most recent first.
    pub deadlocks: Vec<Deadlock>,
    /// Where they were read from, in words.
    pub source: String,
    pub since_hours: f64,
    /// Deadlocks the server counted, when it keeps a counter but not the graphs (Postgres).
    pub counted: Option<f64>,
    /// Since when `counted` counts (statistics reset), RFC 3339.
    pub counted_since: Option<String>,
    /// Why there are no graphs, or what unlocks more.
    pub note: Option<String>,
    /// The source keeps only its most recent deadlocks (InnoDB its latest one, system_health's in-memory buffer its
    /// latest events), as the note says: a pattern it shows happened at least once, never how many times.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recent_only: bool,
    /// Whether PostgreSQL also logs lock waits longer than deadlock_timeout (`log_lock_waits`), where the source says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub lock_waits_logged: Option<bool>,
}

impl DeadlockReport {
    /// Only a database-scoped source can establish counts and findings for the snapshot's current database.
    pub fn has_database_scope(&self) -> bool {
        self.scope == Some(MeasurementScope::Database)
    }
}

impl Deadlock {
    /// A deadlock as an engine parsed it, before `classify` names it.
    pub fn new(
        source: &str,
        at: Option<String>,
        processes: Vec<DeadlockProcess>,
        resources: Vec<DeadlockResource>,
    ) -> Deadlock {
        let mut participants: Vec<String> =
            processes.iter().map(|p| p.session.clone().unwrap_or_else(|| p.id.clone())).collect();
        participants.sort();
        let id = format!("{:016x}", fnv(&format!("{}|{}", at.as_deref().unwrap_or(""), participants.join(","))));
        Deadlock {
            id,
            at,
            source: source.to_string(),
            processes,
            resources,
            pattern: DeadlockPattern::Cycle,
            objects: Vec::new(),
            headline: String::new(),
            explanation: String::new(),
            fixes: Vec::new(),
            advice_engine: None,
        }
    }

    pub fn advice_engine(&self) -> Option<&crate::EngineId> {
        self.advice_engine.as_ref()
    }

    pub fn victim(&self) -> Option<&DeadlockProcess> {
        self.processes.iter().find(|p| p.victim)
    }

    /// "session 61", or "process p1" without a session; `opening` at the start of a sentence ("Session 61").
    pub fn participant_label(&self, process: &str, opening: bool) -> String {
        match (self.processes.iter().find(|p| p.id == process).and_then(|p| p.session.clone()), opening) {
            (Some(session), false) => t!("core.deadlock.participant.session", id = session),
            (Some(session), true) => t!("core.deadlock.participant.session_opening", id = session),
            (None, false) => t!("core.deadlock.participant.process", id = process),
            (None, true) => t!("core.deadlock.participant.process_opening", id = process),
        }
    }
}

fn fnv(text: &str) -> u64 {
    text.bytes().fold(0xcbf29ce484222325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3))
}

/// Presentation facts selected by the owner at the deadlock boundary.
pub struct DeadlockPolicy {
    pub owner: Option<crate::EngineId>,
    pub key_lookup_uses_rcsi: bool,
    pub write_lock_hint_sql: Option<crate::AdviceFragment>,
    pub rcsi_sql: Option<(crate::AdviceFragment, crate::AdviceFragment)>,
    pub retry_detail: Option<String>,
}

fn is_intent(mode: &str) -> bool {
    matches!(mode, "IS" | "IX" | "IU" | "SIX" | "SIU" | "UIX")
}

fn table_level(kind: &str) -> bool {
    let k = kind.to_ascii_lowercase();
    k == "objectlock" || k == "table" || k == "hobtlock"
}

fn row_level(kind: &str) -> bool {
    let k = kind.to_ascii_lowercase();
    k == "keylock" || k == "ridlock" || k == "pagelock" || k == "record" || k == "transaction" || k == "tuple"
}

pub fn classify_for(policy: DeadlockPolicy, deadlock: &mut Deadlock) {
    let d = &*deadlock;
    let objects: Vec<String> =
        d.resources.iter().filter_map(|r| r.object.clone()).collect::<BTreeSet<_>>().into_iter().collect();
    let sessions: BTreeSet<&str> = d.processes.iter().filter_map(|p| p.session.as_deref()).collect();

    let parallel = d.resources.iter().any(|r| {
        let k = r.kind.to_ascii_lowercase();
        k == "exchangeevent" || k == "threadpool" || k == "resourcewait"
    }) || (sessions.len() == 1 && d.processes.len() > 1);
    let conversion = d.resources.iter().any(|r| {
        let holders: BTreeSet<&str> = r.holders.iter().map(|h| h.process.as_str()).collect();
        let waiters: BTreeSet<&str> = r.waiters.iter().map(|h| h.process.as_str()).collect();
        holders.len() >= 2 && holders.is_subset(&waiters)
    });
    let escalation = d.resources.iter().any(|r| {
        table_level(&r.kind)
            && r.holders.iter().chain(&r.waiters).any(|h| h.mode.as_deref().is_some_and(|m| !is_intent(m)))
    });
    let rows: Vec<&DeadlockResource> = d.resources.iter().filter(|r| row_level(&r.kind)).collect();
    let indexes_per_object: BTreeMap<&str, BTreeSet<&str>> = rows.iter().fold(BTreeMap::new(), |mut acc, r| {
        if let (Some(o), Some(i)) = (r.object.as_deref(), r.index.as_deref()) {
            acc.entry(o).or_insert_with(BTreeSet::new).insert(i);
        }
        acc
    });
    let key_lookup = indexes_per_object.values().any(|ixs| ixs.len() >= 2);

    let pattern = if parallel {
        DeadlockPattern::Parallelism
    } else if conversion {
        DeadlockPattern::LockConversion
    } else if key_lookup {
        DeadlockPattern::KeyLookup
    } else if escalation {
        DeadlockPattern::LockEscalation
    } else if d.resources.len() >= 2 && d.processes.len() >= 2 {
        DeadlockPattern::OppositeOrder
    } else {
        DeadlockPattern::Cycle
    };

    let victim = d.victim().map(|v| d.participant_label(&v.id, false));
    let tables = if objects.is_empty() { t!("core.deadlock.tables.unknown") } else { format::list(&objects) };
    let (lookup_object, lookup_indexes) = indexes_per_object
        .iter()
        .find(|(_, ixs)| ixs.len() >= 2)
        .map(|(o, ixs)| (o.to_string(), ixs.iter().map(|s| s.to_string()).collect::<Vec<_>>()))
        .unwrap_or_default();
    let secondary = lookup_indexes
        .iter()
        .find(|i| {
            let l = i.to_ascii_lowercase();
            !(l.starts_with("pk") || l == "primary" || l.contains("clust"))
        })
        .cloned();

    let n = d.processes.len().max(2);
    let headline = match (pattern, victim) {
        (DeadlockPattern::KeyLookup, None) => match &secondary {
            Some(index) => t!("core.deadlock.headline.key_lookup", table = &lookup_object, index = index),
            None => t!("core.deadlock.headline.key_lookup_unnamed", table = &lookup_object),
        },
        (DeadlockPattern::KeyLookup, Some(victim)) => match &secondary {
            Some(index) => {
                t!("core.deadlock.headline.key_lookup_victim", table = &lookup_object, index = index, victim = victim)
            }
            None => t!("core.deadlock.headline.key_lookup_unnamed_victim", table = &lookup_object, victim = victim),
        },
        (DeadlockPattern::LockConversion, None) => t!("core.deadlock.headline.lock_conversion", tables = &tables),
        (DeadlockPattern::LockConversion, Some(victim)) => {
            t!("core.deadlock.headline.lock_conversion_victim", tables = &tables, victim = victim)
        }
        (DeadlockPattern::OppositeOrder, None) => t!("core.deadlock.headline.opposite_order", tables = &tables),
        (DeadlockPattern::OppositeOrder, Some(victim)) => {
            t!("core.deadlock.headline.opposite_order_victim", tables = &tables, victim = victim)
        }
        (DeadlockPattern::LockEscalation, None) => t!("core.deadlock.headline.lock_escalation", tables = &tables),
        (DeadlockPattern::LockEscalation, Some(victim)) => {
            t!("core.deadlock.headline.lock_escalation_victim", tables = &tables, victim = victim)
        }
        (DeadlockPattern::Parallelism, _) => t!("core.deadlock.headline.parallelism"),
        (DeadlockPattern::Cycle, None) => {
            t!("core.deadlock.headline.cycle", n = n, count = n.to_string(), tables = &tables)
        }
        (DeadlockPattern::Cycle, Some(victim)) => {
            t!("core.deadlock.headline.cycle_victim", n = n, count = n.to_string(), tables = &tables, victim = victim)
        }
    };

    let explanation = match pattern {
        DeadlockPattern::KeyLookup => match &secondary {
            Some(index) => t!("core.deadlock.explanation.key_lookup", index = index),
            None => t!("core.deadlock.explanation.key_lookup_unnamed"),
        },
        DeadlockPattern::LockConversion => t!("core.deadlock.explanation.lock_conversion"),
        DeadlockPattern::OppositeOrder => match who_held_what(d).or_else(|| who_ran_what(d)) {
            Some(story) => t!("core.deadlock.explanation.opposite_order_story", story = story),
            None => t!("core.deadlock.explanation.opposite_order"),
        },
        DeadlockPattern::LockEscalation => t!("core.deadlock.explanation.lock_escalation"),
        DeadlockPattern::Parallelism => t!("core.deadlock.explanation.parallelism"),
        DeadlockPattern::Cycle => t!("core.deadlock.explanation.cycle"),
    };

    let mut fixes = match pattern {
        DeadlockPattern::KeyLookup if policy.key_lookup_uses_rcsi => vec![
            DeadlockFix {
                title: t!("core.deadlock.fix.skip_lookup.title"),
                detail: match &secondary {
                    Some(index) => t!("core.deadlock.fix.skip_lookup.detail", index = index),
                    None => t!("core.deadlock.fix.skip_lookup.detail_unnamed"),
                },
                sql: None,
                finding: None,
                kind: Some(DeadlockFixKind::SkipLookup),
            },
            rcsi(d, policy.rcsi_sql),
        ],
        DeadlockPattern::KeyLookup => vec![DeadlockFix {
            title: t!("core.deadlock.fix.primary_key.title"),
            detail: t!("core.deadlock.fix.primary_key.detail"),
            sql: None,
            finding: None,
            kind: Some(DeadlockFixKind::PrimaryKey),
        }],
        DeadlockPattern::LockConversion => vec![DeadlockFix {
            title: t!("core.deadlock.fix.write_lock.title"),
            detail: t!("core.deadlock.fix.write_lock.detail"),
            sql: policy.write_lock_hint_sql.map(crate::AdviceSql::from_fragment),
            finding: None,
            kind: Some(DeadlockFixKind::WriteLock),
        }],
        DeadlockPattern::OppositeOrder | DeadlockPattern::Cycle => vec![
            DeadlockFix {
                title: t!("core.deadlock.fix.same_order.title"),
                detail: t!("core.deadlock.fix.same_order.detail", tables = &tables),
                sql: None,
                finding: None,
                kind: Some(DeadlockFixKind::SameOrder),
            },
            DeadlockFix {
                title: t!("core.deadlock.fix.short_transactions.title"),
                detail: t!("core.deadlock.fix.short_transactions.detail"),
                sql: None,
                finding: None,
                kind: Some(DeadlockFixKind::ShortTransactions),
            },
        ],
        DeadlockPattern::LockEscalation => vec![DeadlockFix {
            title: t!("core.deadlock.fix.fewer_rows.title"),
            detail: t!("core.deadlock.fix.fewer_rows.detail"),
            sql: None,
            finding: None,
            kind: Some(DeadlockFixKind::FewerRows),
        }],
        DeadlockPattern::Parallelism => vec![DeadlockFix {
            title: t!("core.deadlock.fix.parallel_plan.title"),
            detail: t!("core.deadlock.fix.parallel_plan.detail"),
            sql: None,
            finding: Some("config:cost-threshold-for-parallelism".into()),
            kind: Some(DeadlockFixKind::ParallelPlan),
        }],
    };
    if pattern != DeadlockPattern::Parallelism
        && let Some(detail) = policy.retry_detail
    {
        fixes.push(DeadlockFix {
            title: t!("core.deadlock.fix.retry.title"),
            detail,
            sql: None,
            finding: None,
            kind: Some(DeadlockFixKind::Retry),
        });
    }

    deadlock.pattern = pattern;
    deadlock.objects = objects;
    deadlock.headline = headline;
    deadlock.explanation = explanation;
    deadlock.fixes = fixes;
    if let Some(owner) = policy.owner {
        deadlock.advice_engine = Some(owner);
    }
}

/// "Session 73 held shop.orders and wanted shop.customers; session 75 held shop.customers and wanted shop.orders".
fn who_held_what(d: &Deadlock) -> Option<String> {
    // Without table names (Postgres names row locks by transaction id) the statements tell it better.
    if d.resources.iter().any(|r| r.object.is_none()) {
        return None;
    }
    // What a lock is on: the table, and the index when the table has more than one locked resource.
    let thing = |r: &DeadlockResource| -> (Option<String>, Option<String>) {
        match (&r.object, &r.index) {
            (Some(o), Some(i)) if d.resources.iter().filter(|x| x.object.as_ref() == Some(o)).count() > 1 => {
                (Some(o.clone()), Some(i.clone()))
            }
            (object, _) => (object.clone(), None),
        }
    };
    let words = |(object, index): (Option<String>, Option<String>), r: &DeadlockResource| match (object, index) {
        (Some(table), Some(index)) => t!("core.deadlock.story.row_of", table = table, index = index),
        (Some(table), None) => table,
        (None, _) => r.kind.clone(),
    };
    let mut parts = Vec::new();
    for p in &d.processes {
        let held = d.resources.iter().find(|r| r.holders.iter().any(|h| h.process == p.id))?;
        let wanted = d.resources.iter().find(|r| r.waiters.iter().any(|h| h.process == p.id))?;
        if thing(held) == thing(wanted) {
            return None;
        }
        parts.push(t!(
            "core.deadlock.story.held",
            who = d.participant_label(&p.id, parts.is_empty()),
            held = words(thing(held), held),
            wanted = words(thing(wanted), wanted)
        ));
    }
    // "Session 61 held …; session 64 held …".
    let last = parts.pop()?;
    Some(parts.into_iter().rev().fold(last, |rest, first| t!("core.deadlock.story.then", first = first, rest = rest)))
}

/// "Each transaction had already changed rows the other one wanted next: session 539 was running “UPDATE customers …”
/// and session 545 “UPDATE orders …”".
fn who_ran_what(d: &Deadlock) -> Option<String> {
    let clip = |sql: &str| {
        let flat = sql.split_whitespace().collect::<Vec<_>>().join(" ");
        if flat.chars().count() > 60 { format!("{}…", flat.chars().take(59).collect::<String>()) } else { flat }
    };
    let [a, b] = d.processes.as_slice() else { return None };
    let (sa, sb) = (a.statement.as_deref()?, b.statement.as_deref()?);
    Some(t!(
        "core.deadlock.story.ran",
        first = d.participant_label(&a.id, false),
        first_sql = clip(sa),
        second = d.participant_label(&b.id, false),
        second_sql = clip(sb)
    ))
}

fn rcsi(d: &Deadlock, rcsi_sql: Option<(crate::AdviceFragment, crate::AdviceFragment)>) -> DeadlockFix {
    let database = d.processes.iter().find_map(|p| p.database.clone());
    DeadlockFix {
        title: t!("core.deadlock.fix.rcsi.title"),
        detail: t!("core.deadlock.fix.rcsi.detail"),
        sql: database.zip(rcsi_sql).map(|(db, (prefix, suffix))| {
            let mut b = crate::AdviceSql::builder();
            b.fragment(prefix)
                .sensitive(crate::SensitiveKind::DatabaseName, db, crate::AdviceIdentifierQuote::Strict)
                .fragment(suffix);
            b.build()
        }),
        finding: Some("config:read-committed-snapshot".into()),
        kind: Some(DeadlockFixKind::ReadCommittedSnapshot),
    }
}

fn redact_process_statements_and_actors(processes: &mut [DeadlockProcess], grammar: &crate::dialect::GrammarProfile) {
    for process in processes {
        process.statement = process.statement.as_deref().map(|sql| crate::sql::redact_sql_for_grammar(sql, grammar));
        process.login = None;
        process.host = None;
        process.application = None;
    }
}

pub fn redact_processes_for_grammar(processes: &mut [DeadlockProcess], grammar: &crate::dialect::GrammarProfile) {
    redact_process_statements_and_actors(processes, grammar);
    for process in processes {
        process.database = None;
    }
}

/// The single shared deadlock redaction path: scrubs process statements and client actors, classifies
/// patterns and fixes while database presence is still visible, scrubs every `DeadlockFix.sql` in place,
/// and clears `DeadlockProcess.database` so no canary database name survives on the wire.
pub fn redact_for(
    policy: DeadlockPolicy,
    dialect: &dyn crate::Dialect,
    grammar: &crate::dialect::GrammarProfile,
    deadlock: &mut Deadlock,
) {
    redact_process_statements_and_actors(&mut deadlock.processes, grammar);
    classify_for(policy, deadlock);
    for fix in &mut deadlock.fixes {
        fix.sql = fix
            .sql
            .as_ref()
            .and_then(|sql| sql.redact(crate::AdviceDisclosure::Redacted, dialect, grammar).ok());
    }
    for process in &mut deadlock.processes {
        process.database = None;
    }
}
