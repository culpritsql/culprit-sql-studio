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

#[derive(TS, Clone, Debug, PartialEq, crate::EngineOwners)]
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
    /// Owner that classified this deadlock's advice SQL, persisted on the wire and validated
    /// against the active roster/engine fragment registry on read and presentation.
    #[ts(optional)]
    advice_engine: Option<crate::EngineId>,
}

impl<'de> Deserialize<'de> for Deadlock {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de;

        #[derive(Deserialize)]
        struct DeadlockFixWire {
            title: String,
            detail: String,
            sql: Option<crate::advice_sql::DeferredAdviceSql>,
            finding: Option<String>,
            #[serde(default)]
            kind: Option<DeadlockFixKind>,
        }

        #[derive(Deserialize)]
        struct DeadlockWire {
            id: String,
            at: Option<String>,
            source: String,
            processes: Vec<DeadlockProcess>,
            resources: Vec<DeadlockResource>,
            pattern: DeadlockPattern,
            objects: Vec<String>,
            headline: String,
            explanation: String,
            fixes: Vec<DeadlockFixWire>,
            #[serde(default)]
            advice_engine: Option<crate::EngineId>,
        }

        let wire = DeadlockWire::deserialize(deserializer)?;
        let has_advice_sql = wire.fixes.iter().any(|fix| fix.sql.is_some());
        if has_advice_sql && wire.advice_engine.is_none() {
            return Err(de::Error::custom("deadlock advice sql requires an owning advice_engine"));
        }
        let fragments = match &wire.advice_engine {
            Some(owner) => crate::advice_sql::resolve_deadlock_owner_fragments(owner, has_advice_sql)
                .map_err(de::Error::custom)?,
            None => None,
        };
        let mut fixes = Vec::with_capacity(wire.fixes.len());
        for fix in wire.fixes {
            let sql = match fix.sql {
                Some(deferred) => {
                    let set = fragments.ok_or_else(|| {
                        de::Error::custom("deadlock advice sql requires an admitted engine fragment scope")
                    })?;
                    Some(deferred.resolve(set).map_err(de::Error::custom)?)
                }
                None => None,
            };
            fixes.push(DeadlockFix { title: fix.title, detail: fix.detail, sql, finding: fix.finding, kind: fix.kind });
        }
        Ok(Deadlock {
            id: wire.id,
            at: wire.at,
            source: wire.source,
            processes: wire.processes,
            resources: wire.resources,
            pattern: wire.pattern,
            objects: wire.objects,
            headline: wire.headline,
            explanation: wire.explanation,
            fixes,
            advice_engine: wire.advice_engine,
        })
    }
}

impl Deadlock {
    fn serialize_wire<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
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
            #[serde(skip_serializing_if = "Option::is_none")]
            advice_engine: &'a Option<crate::EngineId>,
        }
        Wire {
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
            advice_engine: &self.advice_engine,
        }
        .serialize(serializer)
    }
}

impl Serialize for Deadlock {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let serialize_scoped = || match crate::advice_sql::active_presentation_state() {
            Some(crate::advice_sql::ActivePresentation::Target(target)) if !target.disclosure.allows_original() => {
                // Presentation at a redacted level applies the idempotent redaction transform
                // itself so no caller can accidentally emit unredacted deadlock fields.
                let mut redacted = self.clone();
                redact_with_parts(target.dialect, target.grammar, target.ident_keep_parts, &mut redacted);
                redacted.serialize_wire(serializer)
            }
            Some(crate::advice_sql::ActivePresentation::Unscoped)
                if self.advice_engine.is_some()
                    || crate::advice_sql::active_presentation_disclosure() == Some(crate::AdviceDisclosure::Redacted) =>
            {
                Err(serde::ser::Error::custom("unscoped deadlock in front-door presentation"))
            }
            _ => self.serialize_wire(serializer),
        };
        if let Some(engine) = &self.advice_engine {
            crate::advice_sql::with_engine_presentation(engine, serialize_scoped)
        } else {
            serialize_scoped()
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
fn clip_statement(sql: &str) -> String {
    let flat = sql.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() > 60 { format!("{}…", flat.chars().take(59).collect::<String>()) } else { flat }
}

fn who_ran_what(d: &Deadlock) -> Option<String> {
    let [a, b] = d.processes.as_slice() else { return None };
    let (sa, sb) = (a.statement.as_deref()?, b.statement.as_deref()?);
    Some(t!(
        "core.deadlock.story.ran",
        first = d.participant_label(&a.id, false),
        first_sql = clip_statement(sa),
        second = d.participant_label(&b.id, false),
        second_sql = clip_statement(sb)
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

fn deadlock_ident_keep_parts(grammar: &crate::dialect::GrammarProfile, plan_ident_keep_parts: u8) -> usize {
    if grammar.two_part_relation_leads_with_database { 1 } else { usize::from(plan_ident_keep_parts.max(1)).min(2) }
}

fn grammar_ident_keep_parts(grammar: &crate::dialect::GrammarProfile) -> usize {
    if grammar.two_part_relation_leads_with_database { 1 } else { 2 }
}

fn redact_deadlock_statement(sql: &str, grammar: &crate::dialect::GrammarProfile, keep_parts: usize) -> String {
    let redacted = crate::sql::redact_sql_for_grammar(sql, grammar);
    strip_qualified_identifiers_in_plain(&redacted, grammar, keep_parts)
}

fn redact_processes_with_keep(
    processes: &mut [DeadlockProcess],
    grammar: &crate::dialect::GrammarProfile,
    keep_parts: usize,
) {
    for process in processes {
        process.statement =
            process.statement.as_deref().map(|sql| redact_deadlock_statement(sql, grammar, keep_parts));
        process.procedure = process
            .procedure
            .as_deref()
            .and_then(|proc_name| crate::plan::redact::sanitize_deadlock_identifier(proc_name, grammar, keep_parts));
        process.login = None;
        process.host = None;
        process.application = None;
        process.database = None;
    }
}

fn redact_resources_with_keep(
    resources: &mut [DeadlockResource],
    grammar: &crate::dialect::GrammarProfile,
    keep_parts: usize,
) {
    for resource in resources {
        resource.object = resource
            .object
            .as_deref()
            .and_then(|obj| crate::plan::redact::sanitize_deadlock_identifier(obj, grammar, keep_parts));
        resource.index =
            resource.index.as_deref().and_then(|idx| crate::plan::redact::sanitize_deadlock_identifier(idx, grammar, 1));
    }
}

pub fn redact_processes_for_grammar(processes: &mut [DeadlockProcess], grammar: &crate::dialect::GrammarProfile) {
    redact_processes_with_keep(processes, grammar, grammar_ident_keep_parts(grammar));
}

pub fn redact_resources_for_grammar(resources: &mut [DeadlockResource], grammar: &crate::dialect::GrammarProfile) {
    redact_resources_with_keep(resources, grammar, grammar_ident_keep_parts(grammar));
}

pub fn redact_processes_and_resources_in(
    processes: &mut [DeadlockProcess],
    resources: &mut [DeadlockResource],
    profile: &crate::Profile,
) {
    let grammar = profile.grammar();
    let keep_parts = deadlock_ident_keep_parts(grammar, profile.plan.plan_ident_keep_parts);
    redact_processes_with_keep(processes, grammar, keep_parts);
    redact_resources_with_keep(resources, grammar, keep_parts);
}

/// The single shared deadlock redaction path.
///
/// Redaction transforms an already-classified (or raw) deadlock in place without re-classifying:
/// it scrubs process statements, procedures, client actors, database names, resource objects and
/// indexes, derived `objects`, prose fields (`headline`, `explanation`, `fixes[].title/detail`),
/// and every `DeadlockFix.sql` in place, and is idempotent across repeated invocations.
pub fn redact_for(profile: &crate::Profile, deadlock: &mut Deadlock) {
    redact_with_parts(profile.dialect(), profile.grammar(), profile.plan.plan_ident_keep_parts, deadlock);
}

pub(crate) fn redact_with_parts(
    dialect: &dyn crate::Dialect,
    grammar: &crate::dialect::GrammarProfile,
    plan_ident_keep_parts: u8,
    deadlock: &mut Deadlock,
) {
    let keep_parts = deadlock_ident_keep_parts(grammar, plan_ident_keep_parts);

    // Collect pre-mutation replacements so derived prose loses every stripped qualifier or
    // malformed identifier that classification previously copied from resources/processes.
    let mut ident_replacements: Vec<(String, String)> = Vec::new();
    let mut record_ident = |raw: &str, keep: usize| {
        if raw.is_empty() {
            return;
        }
        let redacted = crate::plan::redact::sanitize_deadlock_identifier(raw, grammar, keep);
        if redacted.as_deref() != Some(raw) {
            ident_replacements.push((raw.to_owned(), redacted.unwrap_or_else(|| crate::REDACTED_PLACEHOLDER.to_owned())));
        }
    };
    for resource in &deadlock.resources {
        if let Some(obj) = resource.object.as_deref() {
            record_ident(obj, keep_parts);
        }
        if let Some(idx) = resource.index.as_deref() {
            record_ident(idx, 1);
        }
    }
    for obj in &deadlock.objects {
        record_ident(obj, keep_parts);
    }
    for process in &deadlock.processes {
        if let Some(proc_name) = process.procedure.as_deref() {
            record_ident(proc_name, keep_parts);
        }
    }
    ident_replacements.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
    ident_replacements.dedup_by(|a, b| a.0 == b.0);

    let mut clip_replacements: Vec<(String, String)> = Vec::new();
    for process in &deadlock.processes {
        if let Some(raw_sql) = process.statement.as_deref() {
            let raw_clip = clip_statement(raw_sql);
            let redacted_sql = redact_deadlock_statement(raw_sql, grammar, keep_parts);
            let redacted_clip = redact_clipped_statement(&redacted_sql, grammar, keep_parts);
            if raw_clip != redacted_clip {
                clip_replacements.push((raw_clip, redacted_clip));
            }
        }
    }

    redact_processes_with_keep(&mut deadlock.processes, grammar, keep_parts);
    redact_resources_with_keep(&mut deadlock.resources, grammar, keep_parts);
    deadlock.objects = deadlock
        .objects
        .iter()
        .filter_map(|obj| crate::plan::redact::sanitize_deadlock_identifier(obj, grammar, keep_parts))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    deadlock.headline =
        redact_deadlock_prose(&deadlock.headline, &ident_replacements, &clip_replacements, grammar, keep_parts);
    deadlock.explanation =
        redact_deadlock_prose(&deadlock.explanation, &ident_replacements, &clip_replacements, grammar, keep_parts);
    for fix in &mut deadlock.fixes {
        fix.title = redact_deadlock_prose(&fix.title, &ident_replacements, &clip_replacements, grammar, keep_parts);
        fix.detail = redact_deadlock_prose(&fix.detail, &ident_replacements, &clip_replacements, grammar, keep_parts);
        fix.sql = fix
            .sql
            .as_ref()
            .and_then(|sql| sql.redact(crate::AdviceDisclosure::Redacted, dialect, grammar).ok());
    }
}

fn redact_clipped_statement(
    redacted_sql: &str,
    grammar: &crate::dialect::GrammarProfile,
    keep_parts: usize,
) -> String {
    let clipped = clip_statement(redacted_sql);
    // Re-run statement redaction after clipping so a clip cutting mid-token (e.g. inside `'?'`)
    // settles on pass 1 and remains idempotent on pass 2.
    redact_deadlock_statement(&clipped, grammar, keep_parts)
}

fn redact_deadlock_prose(
    text: &str,
    ident_replacements: &[(String, String)],
    clip_replacements: &[(String, String)],
    grammar: &crate::dialect::GrammarProfile,
    keep_parts: usize,
) -> String {
    if text.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    while let Some(rel_open) = text[cursor..].find('\u{201C}') {
        let open = cursor + rel_open;
        let plain = &text[cursor..open];
        let plain_clean = redact_deadlock_plain(plain, ident_replacements, grammar, keep_parts);
        out.push_str(&crate::sql::redact_prose_for_grammar(&plain_clean, grammar, crate::sql::ProseSource::Product));
        let body_start = open + '\u{201C}'.len_utf8();
        let rest = &text[body_start..];
        let matched_clip = clip_replacements.iter().find_map(|(raw, replacement)| {
            let after_raw = rest.strip_prefix(raw.as_str())?;
            after_raw.starts_with('\u{201D}').then(|| (raw.len(), replacement.as_str()))
        });
        if let Some((raw_len, replacement)) = matched_clip {
            out.push('\u{201C}');
            out.push_str(&redact_deadlock_plain(replacement, ident_replacements, grammar, keep_parts));
            out.push('\u{201D}');
            cursor = body_start + raw_len + '\u{201D}'.len_utf8();
        } else if let Some(rel_close) = rest.find('\u{201D}') {
            let close = body_start + rel_close;
            let inner = &text[body_start..close];
            let redacted_inner = redact_deadlock_statement(inner, grammar, keep_parts);
            out.push('\u{201C}');
            out.push_str(&redact_deadlock_plain(&redacted_inner, ident_replacements, grammar, keep_parts));
            out.push('\u{201D}');
            cursor = close + '\u{201D}'.len_utf8();
        } else {
            // Unclosed curly quote in prose: fail closed on the remainder.
            out.push_str(crate::REDACTED_PLACEHOLDER);
            cursor = text.len();
            break;
        }
    }
    if cursor < text.len() {
        let plain_clean = redact_deadlock_plain(&text[cursor..], ident_replacements, grammar, keep_parts);
        out.push_str(&crate::sql::redact_prose_for_grammar(&plain_clean, grammar, crate::sql::ProseSource::Product));
    }
    out
}

fn redact_deadlock_plain(
    plain: &str,
    ident_replacements: &[(String, String)],
    grammar: &crate::dialect::GrammarProfile,
    keep_parts: usize,
) -> String {
    let mut text = plain.to_owned();
    for (raw, replacement) in ident_replacements {
        text = replace_bounded_token(&text, raw, replacement);
    }
    strip_qualified_identifiers_in_plain(&text, grammar, keep_parts)
}

fn is_ident_boundary_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_' || ch == '$'
}

fn replace_bounded_token(text: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() || !text.contains(needle) {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    while let Some(rel) = text[cursor..].find(needle) {
        let start = cursor + rel;
        let end = start + needle.len();
        let left_ok = text[..start].chars().next_back().is_none_or(|c| !is_ident_boundary_char(c));
        let right_ok = text[end..].chars().next().is_none_or(|c| !is_ident_boundary_char(c));
        if left_ok && right_ok {
            out.push_str(&text[cursor..start]);
            out.push_str(replacement);
            cursor = end;
        } else {
            let step = text[start..].chars().next().map_or(1, char::len_utf8);
            out.push_str(&text[cursor..start + step]);
            cursor = start + step;
        }
    }
    out.push_str(&text[cursor..]);
    out
}

fn consume_prose_ident_part(text: &str, grammar: &crate::dialect::GrammarProfile) -> Option<usize> {
    let first = *text.as_bytes().first()?;
    if let Some(close) = grammar.plan_identifier_delimiter_close(first) {
        let escapes = match close {
            b'`' => grammar.backtick_identifier_backslash_escapes,
            b'"' => grammar.double_quoted_identifier_backslash_escapes,
            _ => false,
        };
        return crate::dialect::lexical::quoted_end(text.as_bytes(), 0, close, escapes).ok();
    }
    let ch = text.chars().next()?;
    if !(ch.is_alphabetic() || ch == '_') {
        return None;
    }
    let mut end = ch.len_utf8();
    for c in text[end..].chars() {
        if c.is_alphanumeric() || c == '_' || c == '$' {
            end += c.len_utf8();
        } else {
            break;
        }
    }
    Some(end)
}

fn strip_qualified_identifiers_in_plain(
    text: &str,
    grammar: &crate::dialect::GrammarProfile,
    keep_parts: usize,
) -> String {
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut prev_char: Option<char> = None;
    let ellipsis_prefix_len = "….".len();
    while i < text.len() {
        let can_start = prev_char.is_none_or(|c| !is_ident_boundary_char(c) && !matches!(c, '.' | '/' | '\\' | '\''));
        let mut ellipsis_prefixes = 0usize;
        let mut part_start = i;
        if can_start {
            while text[part_start..].starts_with("….") {
                ellipsis_prefixes += 1;
                part_start += ellipsis_prefix_len;
            }
        }
        if can_start && let Some(first_len) = consume_prose_ident_part(&text[part_start..], grammar) {
            let mut end = part_start + first_len;
            let mut parts_count = 1usize;
            let mut had_empty_component = false;
            loop {
                let tail = &text[end..];
                if tail.starts_with("...") {
                    break;
                }
                if let Some(after_double_dot) = tail.strip_prefix("..")
                    && let Some(next_len) = consume_prose_ident_part(after_double_dot, grammar)
                {
                    had_empty_component = true;
                    parts_count += 1;
                    end += 2 + next_len;
                    continue;
                }
                if let Some(after_dot) = tail.strip_prefix('.')
                    && let Some(next_len) = consume_prose_ident_part(after_dot, grammar)
                {
                    parts_count += 1;
                    end += 1 + next_len;
                    continue;
                }
                break;
            }
            if parts_count >= 2 || ellipsis_prefixes > 0 {
                let candidate = &text[i..end];
                if had_empty_component || ellipsis_prefixes > 1 {
                    out.push_str(crate::REDACTED_PLACEHOLDER);
                } else if let Some(clean) =
                    crate::plan::redact::sanitize_deadlock_identifier(candidate, grammar, keep_parts)
                {
                    out.push_str(&clean);
                } else {
                    out.push_str(crate::REDACTED_PLACEHOLDER);
                }
                prev_char = candidate.chars().next_back();
                i = end;
                continue;
            }
        }
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        prev_char = Some(ch);
        i += ch.len_utf8();
    }
    out
}
