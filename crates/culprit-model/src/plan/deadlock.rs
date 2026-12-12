//! Portable deadlock evidence and display DTOs.

use crate::i18n::{Message, MessageValue};
use crate::{MeasurementScope, catalog_key, key, t};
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

/// Recorded catalog messages for a [`DeadlockFix`] so redaction transforms typed arguments
/// before re-rendering in any locale without scanning rendered prose delimiters.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct DeadlockFixMessages {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub title: Option<Message>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub detail: Option<Message>,
}

impl DeadlockFixMessages {
    pub fn is_empty(&self) -> bool {
        self.title.is_none() && self.detail.is_none()
    }
}

/// Recorded catalog messages for a [`Deadlock`] headline and explanation so redaction transforms
/// typed arguments before re-rendering in any locale without scanning rendered prose delimiters.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct DeadlockMessages {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub headline: Option<Message>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub explanation: Option<Message>,
}

impl DeadlockMessages {
    pub fn is_empty(&self) -> bool {
        self.headline.is_none() && self.explanation.is_none()
    }
}

#[derive(Serialize, TS, Clone, Debug, PartialEq, Default, crate::EngineOwners)]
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
    /// Recorded catalog messages behind `title` and `detail`.
    #[serde(default, skip_serializing_if = "DeadlockFixMessages::is_empty")]
    pub messages: DeadlockFixMessages,
}

impl<'de> Deserialize<'de> for DeadlockFix {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            title: String,
            detail: String,
            sql: Option<crate::AdviceSql>,
            finding: Option<String>,
            #[serde(default)]
            kind: Option<DeadlockFixKind>,
            #[serde(default)]
            messages: DeadlockFixMessages,
        }

        let wire = Wire::deserialize(deserializer)?;
        recorded_fix_messages_match(&wire.title, &wire.detail, &wire.messages).map_err(serde::de::Error::custom)?;
        Ok(Self {
            title: wire.title,
            detail: wire.detail,
            sql: wire.sql,
            finding: wire.finding,
            kind: wire.kind,
            messages: wire.messages,
        })
    }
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
    /// Recorded catalog messages behind `headline` and `explanation`.
    #[ts(as = "Option<DeadlockMessages>", optional)]
    pub messages: DeadlockMessages,
    /// Owner that classified this deadlock's advice SQL, persisted on the wire and validated
    /// against the active roster/engine fragment registry on read and presentation.
    #[ts(optional)]
    advice_engine: Option<crate::EngineId>,
}

impl<'de> Deserialize<'de> for Deadlock {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de;

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct DeadlockFixWire {
            title: String,
            detail: String,
            sql: Option<crate::advice_sql::DeferredAdviceSql>,
            finding: Option<String>,
            #[serde(default)]
            kind: Option<DeadlockFixKind>,
            #[serde(default)]
            messages: DeadlockFixMessages,
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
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
            messages: DeadlockMessages,
            #[serde(default)]
            advice_engine: Option<crate::EngineId>,
        }

        let wire = DeadlockWire::deserialize(deserializer)?;
        if let Some(msg) = &wire.messages.headline
            && !prose_matches_recorded_message(&wire.headline, msg)
        {
            return Err(de::Error::custom("deadlock headline does not match recorded message"));
        }
        if let Some(msg) = &wire.messages.explanation
            && !prose_matches_recorded_message(&wire.explanation, msg)
        {
            return Err(de::Error::custom("deadlock explanation does not match recorded message"));
        }
        let has_advice_sql = wire.fixes.iter().any(|fix| fix.sql.is_some());
        if has_advice_sql && wire.advice_engine.is_none() {
            return Err(de::Error::custom("deadlock advice sql requires an owning advice_engine"));
        }
        let fragments = match &wire.advice_engine {
            Some(owner) => {
                crate::advice_sql::resolve_deadlock_owner_fragments(owner, has_advice_sql).map_err(de::Error::custom)?
            }
            None => None,
        };
        let mut fixes = Vec::with_capacity(wire.fixes.len());
        for fix in wire.fixes {
            recorded_fix_messages_match(&fix.title, &fix.detail, &fix.messages).map_err(de::Error::custom)?;
            let sql = match fix.sql {
                Some(deferred) => {
                    let set = fragments.ok_or_else(|| {
                        de::Error::custom("deadlock advice sql requires an admitted engine fragment scope")
                    })?;
                    Some(deferred.resolve(set).map_err(de::Error::custom)?)
                }
                None => None,
            };
            fixes.push(DeadlockFix {
                title: fix.title,
                detail: fix.detail,
                sql,
                finding: fix.finding,
                kind: fix.kind,
                messages: fix.messages,
            });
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
            messages: wire.messages,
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
            #[serde(skip_serializing_if = "DeadlockMessages::is_empty")]
            messages: &'a DeadlockMessages,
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
            messages: &self.messages,
            advice_engine: &self.advice_engine,
        }
        .serialize(serializer)
    }
}

impl Serialize for Deadlock {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if crate::advice_sql::active_presentation_disclosure().is_some() && self.missing_advice_owner() {
            return Err(serde::ser::Error::custom("deadlock advice sql requires an owning advice_engine"));
        }
        let serialize_scoped = || match crate::advice_sql::active_presentation_state() {
            Some(crate::advice_sql::ActivePresentation::Target(target)) if !target.disclosure.allows_original() => {
                // Presentation at a redacted level applies the idempotent redaction transform
                // itself so no caller can accidentally emit unredacted deadlock fields, and fails
                // closed on invalid or foreign advice SQL identically to the granted level.
                let mut redacted = self.clone();
                redact_with_parts(target.dialect, target.grammar, target.ident_keep_parts, &mut redacted)
                    .map_err(|_| serde::ser::Error::custom("invalid deadlock advice sql"))?;
                redacted.serialize_wire(serializer)
            }
            Some(crate::advice_sql::ActivePresentation::Unscoped)
                if self.advice_engine.is_some()
                    || crate::advice_sql::active_presentation_disclosure()
                        == Some(crate::AdviceDisclosure::Redacted) =>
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
            messages: DeadlockMessages::default(),
            advice_engine: None,
        }
    }

    pub fn advice_engine(&self) -> Option<&crate::EngineId> {
        self.advice_engine.as_ref()
    }

    fn missing_advice_owner(&self) -> bool {
        self.advice_engine.is_none() && self.fixes.iter().any(|fix| fix.sql.is_some())
    }

    /// Admit all fixes before a compact or text view publishes any part of the graph.
    pub fn present_fixes(
        &self,
        target: crate::AdvicePresentation,
    ) -> crate::Result<Vec<(&DeadlockFix, Option<String>)>> {
        if self.missing_advice_owner() || self.advice_engine().is_some_and(|owner| Some(owner) != target.engine) {
            return Err(crate::invalid_source());
        }
        self.fixes
            .iter()
            .map(|fix| {
                let sql = fix.sql.as_ref().map(|sql| target.present_advice(sql)).transpose()?;
                Ok((fix, sql))
            })
            .collect()
    }

    pub fn victim(&self) -> Option<&DeadlockProcess> {
        self.processes.iter().find(|p| p.victim)
    }

    /// "session 61", or "process p1" without a session; `opening` at the start of a sentence ("Session 61").
    pub fn participant_label(&self, process: &str, opening: bool) -> String {
        self.participant_message(process, opening).render()
    }

    fn participant_message(&self, process: &str, opening: bool) -> Message {
        match (self.processes.iter().find(|p| p.id == process).and_then(|p| p.session.clone()), opening) {
            (Some(session), false) => Message::catalog(
                catalog_key!("core.deadlock.participant.session"),
                &[("id", MessageValue::Text(session))],
            ),
            (Some(session), true) => Message::catalog(
                catalog_key!("core.deadlock.participant.session_opening"),
                &[("id", MessageValue::Text(session))],
            ),
            (None, false) => Message::catalog(
                catalog_key!("core.deadlock.participant.process"),
                &[("id", MessageValue::Text(process.to_owned()))],
            ),
            (None, true) => Message::catalog(
                catalog_key!("core.deadlock.participant.process_opening"),
                &[("id", MessageValue::Text(process.to_owned()))],
            ),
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
    pub retry_detail: Option<Message>,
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

    let victim_msg = d.victim().map(|v| d.participant_message(&v.id, false));
    let tables = tables_arg(&objects);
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
    let headline_msg = match (pattern, victim_msg) {
        (DeadlockPattern::KeyLookup, None) => match &secondary {
            Some(index) => Message::catalog(
                catalog_key!("core.deadlock.headline.key_lookup"),
                &[("table", MessageValue::Text(lookup_object.clone())), ("index", MessageValue::Text(index.clone()))],
            ),
            None => Message::catalog(
                catalog_key!("core.deadlock.headline.key_lookup_unnamed"),
                &[("table", MessageValue::Text(lookup_object.clone()))],
            ),
        },
        (DeadlockPattern::KeyLookup, Some(victim)) => match &secondary {
            Some(index) => Message::catalog(
                catalog_key!("core.deadlock.headline.key_lookup_victim"),
                &[
                    ("table", MessageValue::Text(lookup_object.clone())),
                    ("index", MessageValue::Text(index.clone())),
                    ("victim", MessageValue::Message(Box::new(victim))),
                ],
            ),
            None => Message::catalog(
                catalog_key!("core.deadlock.headline.key_lookup_unnamed_victim"),
                &[
                    ("table", MessageValue::Text(lookup_object.clone())),
                    ("victim", MessageValue::Message(Box::new(victim))),
                ],
            ),
        },
        (DeadlockPattern::LockConversion, None) => {
            Message::catalog(catalog_key!("core.deadlock.headline.lock_conversion"), &[("tables", tables.clone())])
        }
        (DeadlockPattern::LockConversion, Some(victim)) => Message::catalog(
            catalog_key!("core.deadlock.headline.lock_conversion_victim"),
            &[("tables", tables.clone()), ("victim", MessageValue::Message(Box::new(victim)))],
        ),
        (DeadlockPattern::OppositeOrder, None) => {
            Message::catalog(catalog_key!("core.deadlock.headline.opposite_order"), &[("tables", tables.clone())])
        }
        (DeadlockPattern::OppositeOrder, Some(victim)) => Message::catalog(
            catalog_key!("core.deadlock.headline.opposite_order_victim"),
            &[("tables", tables.clone()), ("victim", MessageValue::Message(Box::new(victim)))],
        ),
        (DeadlockPattern::LockEscalation, None) => {
            Message::catalog(catalog_key!("core.deadlock.headline.lock_escalation"), &[("tables", tables.clone())])
        }
        (DeadlockPattern::LockEscalation, Some(victim)) => Message::catalog(
            catalog_key!("core.deadlock.headline.lock_escalation_victim"),
            &[("tables", tables.clone()), ("victim", MessageValue::Message(Box::new(victim)))],
        ),
        (DeadlockPattern::Parallelism, _) => Message::catalog(catalog_key!("core.deadlock.headline.parallelism"), &[]),
        (DeadlockPattern::Cycle, None) => Message::catalog(
            catalog_key!("core.deadlock.headline.cycle"),
            &[
                ("n", MessageValue::Number(n as f64)),
                ("count", MessageValue::Digits(n.to_string())),
                ("tables", tables.clone()),
            ],
        ),
        (DeadlockPattern::Cycle, Some(victim)) => Message::catalog(
            catalog_key!("core.deadlock.headline.cycle_victim"),
            &[
                ("n", MessageValue::Number(n as f64)),
                ("count", MessageValue::Digits(n.to_string())),
                ("tables", tables.clone()),
                ("victim", MessageValue::Message(Box::new(victim))),
            ],
        ),
    };

    let explanation_msg = match pattern {
        DeadlockPattern::KeyLookup => match &secondary {
            Some(index) => Message::catalog(
                catalog_key!("core.deadlock.explanation.key_lookup"),
                &[("index", MessageValue::Text(index.clone()))],
            ),
            None => Message::catalog(catalog_key!("core.deadlock.explanation.key_lookup_unnamed"), &[]),
        },
        DeadlockPattern::LockConversion => {
            Message::catalog(catalog_key!("core.deadlock.explanation.lock_conversion"), &[])
        }
        DeadlockPattern::OppositeOrder => match who_held_what_message(d).or_else(|| who_ran_what_message(d)) {
            Some(story) => Message::catalog(
                catalog_key!("core.deadlock.explanation.opposite_order_story"),
                &[("story", MessageValue::Message(Box::new(story)))],
            ),
            None => Message::catalog(catalog_key!("core.deadlock.explanation.opposite_order"), &[]),
        },
        DeadlockPattern::LockEscalation => {
            Message::catalog(catalog_key!("core.deadlock.explanation.lock_escalation"), &[])
        }
        DeadlockPattern::Parallelism => Message::catalog(catalog_key!("core.deadlock.explanation.parallelism"), &[]),
        DeadlockPattern::Cycle => Message::catalog(catalog_key!("core.deadlock.explanation.cycle"), &[]),
    };

    let fix_from_messages = |title_msg: Message,
                             detail_msg: Message,
                             sql: Option<crate::AdviceSql>,
                             finding: Option<String>,
                             kind: Option<DeadlockFixKind>| DeadlockFix {
        title: title_msg.render(),
        detail: detail_msg.render(),
        sql,
        finding,
        kind,
        messages: DeadlockFixMessages { title: Some(title_msg), detail: Some(detail_msg) },
    };

    let mut fixes = match pattern {
        DeadlockPattern::KeyLookup if policy.key_lookup_uses_rcsi => vec![
            fix_from_messages(
                Message::catalog(catalog_key!("core.deadlock.fix.skip_lookup.title"), &[]),
                match &secondary {
                    Some(index) => Message::catalog(
                        catalog_key!("core.deadlock.fix.skip_lookup.detail"),
                        &[("index", MessageValue::Text(index.clone()))],
                    ),
                    None => Message::catalog(catalog_key!("core.deadlock.fix.skip_lookup.detail_unnamed"), &[]),
                },
                None,
                None,
                Some(DeadlockFixKind::SkipLookup),
            ),
            rcsi(d, policy.rcsi_sql),
        ],
        DeadlockPattern::KeyLookup => vec![fix_from_messages(
            Message::catalog(catalog_key!("core.deadlock.fix.primary_key.title"), &[]),
            Message::catalog(catalog_key!("core.deadlock.fix.primary_key.detail"), &[]),
            None,
            None,
            Some(DeadlockFixKind::PrimaryKey),
        )],
        DeadlockPattern::LockConversion => vec![fix_from_messages(
            Message::catalog(catalog_key!("core.deadlock.fix.write_lock.title"), &[]),
            Message::catalog(catalog_key!("core.deadlock.fix.write_lock.detail"), &[]),
            policy.write_lock_hint_sql.map(crate::AdviceSql::from_fragment),
            None,
            Some(DeadlockFixKind::WriteLock),
        )],
        DeadlockPattern::OppositeOrder | DeadlockPattern::Cycle => vec![
            fix_from_messages(
                Message::catalog(catalog_key!("core.deadlock.fix.same_order.title"), &[]),
                Message::catalog(catalog_key!("core.deadlock.fix.same_order.detail"), &[("tables", tables)]),
                None,
                None,
                Some(DeadlockFixKind::SameOrder),
            ),
            fix_from_messages(
                Message::catalog(catalog_key!("core.deadlock.fix.short_transactions.title"), &[]),
                Message::catalog(catalog_key!("core.deadlock.fix.short_transactions.detail"), &[]),
                None,
                None,
                Some(DeadlockFixKind::ShortTransactions),
            ),
        ],
        DeadlockPattern::LockEscalation => vec![fix_from_messages(
            Message::catalog(catalog_key!("core.deadlock.fix.fewer_rows.title"), &[]),
            Message::catalog(catalog_key!("core.deadlock.fix.fewer_rows.detail"), &[]),
            None,
            None,
            Some(DeadlockFixKind::FewerRows),
        )],
        DeadlockPattern::Parallelism => vec![fix_from_messages(
            Message::catalog(catalog_key!("core.deadlock.fix.parallel_plan.title"), &[]),
            Message::catalog(catalog_key!("core.deadlock.fix.parallel_plan.detail"), &[]),
            None,
            Some("config:cost-threshold-for-parallelism".into()),
            Some(DeadlockFixKind::ParallelPlan),
        )],
    };
    if pattern != DeadlockPattern::Parallelism
        && let Some(detail_msg) = policy.retry_detail
    {
        fixes.push(fix_from_messages(
            Message::catalog(catalog_key!("core.deadlock.fix.retry.title"), &[]),
            detail_msg,
            None,
            None,
            Some(DeadlockFixKind::Retry),
        ));
    }

    deadlock.pattern = pattern;
    deadlock.objects = objects;
    deadlock.headline = headline_msg.render();
    deadlock.explanation = explanation_msg.render();
    deadlock.messages = DeadlockMessages { headline: Some(headline_msg), explanation: Some(explanation_msg) };
    deadlock.fixes = fixes;
    if let Some(owner) = policy.owner {
        deadlock.advice_engine = Some(owner);
    }
}

fn tables_arg(objects: &[String]) -> MessageValue {
    let Some((last, rest)) = objects.split_last() else {
        return MessageValue::Message(Box::new(Message::catalog(catalog_key!("core.deadlock.tables.unknown"), &[])));
    };
    let Some((before, rest)) = rest.split_last() else {
        return MessageValue::Text(last.clone());
    };
    let tail = Message::catalog(
        catalog_key!("common.list.pair"),
        &[("first", MessageValue::Text(before.clone())), ("last", MessageValue::Text(last.clone()))],
    );
    let msg = rest.iter().rev().fold(tail, |tail, first| {
        Message::catalog(
            catalog_key!("common.list.more"),
            &[("first", MessageValue::Text(first.clone())), ("rest", MessageValue::Message(Box::new(tail)))],
        )
    });
    MessageValue::Message(Box::new(msg))
}

/// "Session 73 held shop.orders and wanted shop.customers; session 75 held shop.customers and wanted shop.orders".
fn who_held_what_message(d: &Deadlock) -> Option<Message> {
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
        (Some(table), Some(index)) => MessageValue::Message(Box::new(Message::catalog(
            catalog_key!("core.deadlock.story.row_of"),
            &[("table", MessageValue::Text(table)), ("index", MessageValue::Text(index))],
        ))),
        (Some(table), None) => MessageValue::Text(table),
        (None, _) => MessageValue::Text(r.kind.clone()),
    };
    let mut parts = Vec::new();
    for p in &d.processes {
        let held = d.resources.iter().find(|r| r.holders.iter().any(|h| h.process == p.id))?;
        let wanted = d.resources.iter().find(|r| r.waiters.iter().any(|h| h.process == p.id))?;
        if thing(held) == thing(wanted) {
            return None;
        }
        parts.push(Message::catalog(
            catalog_key!("core.deadlock.story.held"),
            &[
                ("who", MessageValue::Message(Box::new(d.participant_message(&p.id, parts.is_empty())))),
                ("held", words(thing(held), held)),
                ("wanted", words(thing(wanted), wanted)),
            ],
        ));
    }
    // "Session 61 held …; session 64 held …".
    let last = parts.pop()?;
    Some(parts.into_iter().rev().fold(last, |rest, first| {
        Message::catalog(
            catalog_key!("core.deadlock.story.then"),
            &[("first", MessageValue::Message(Box::new(first))), ("rest", MessageValue::Message(Box::new(rest)))],
        )
    }))
}

/// The most characters a statement quoted in the story takes, the `…` that marks a cut included.
const STORY_SQL_MAX_CHARS: usize = 60;

/// The two participants a who-ran-what story quotes, in the order it names them.
fn story_participants(processes: &[DeadlockProcess]) -> Option<[&DeadlockProcess; 2]> {
    match processes {
        [a, b] => Some([a, b]),
        _ => None,
    }
}

/// "Each transaction had already changed rows the other one wanted next: session 539 was running “UPDATE customers …”
/// and session 545 “UPDATE orders …”", as the granted level tells it: the statement as the engine recorded it, its
/// whitespace collapsed, cut to the story's length. A redacted level never redacts this clip; it takes its own from the
/// whole redacted statement ([`clip_redacted_statement`]).
fn clip_statement(sql: &str) -> String {
    let flat = sql.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() > STORY_SQL_MAX_CHARS {
        format!("{}…", flat.chars().take(STORY_SQL_MAX_CHARS - 1).collect::<String>())
    } else {
        flat
    }
}

/// The story's clip at a redacted level, taken from a statement the one SQL entry has already redacted in full: runs
/// of whitespace collapse to one space and a cut falls only between spans of the one scanner, so a quoted name, a
/// masked literal, a comment or a placeholder is never split; a cut is marked with `…`.
fn clip_redacted_statement(redacted: &str, grammar: &crate::dialect::GrammarProfile) -> String {
    use crate::sql::scanner::{RawSpan, ScanOptions, scan_spanned};
    let options = ScanOptions::for_redact(grammar, crate::sql::redact::double_quote_for(grammar, false));
    let mut flat = String::new();
    let mut flat_chars = 0usize;
    // `flat`'s byte length and character count after each whole span that is not whitespace.
    let mut cuts: Vec<(usize, usize)> = Vec::new();
    let mut gap = false;
    let mut scanned = 0usize;
    scan_spanned(redacted, options, |start, end, span| {
        scanned = end;
        if matches!(span, RawSpan::Whitespace(_)) {
            gap = !flat.is_empty();
            return true;
        }
        if gap {
            flat.push(' ');
            flat_chars += 1;
            gap = false;
        }
        let raw = &redacted[start..end];
        flat.push_str(raw);
        flat_chars += raw.chars().count();
        cuts.push((flat.len(), flat_chars));
        true
    });
    if scanned == redacted.len() && flat_chars <= STORY_SQL_MAX_CHARS {
        return flat;
    }
    let placeholders: Vec<(usize, usize)> =
        flat.match_indices(crate::REDACTED_PLACEHOLDER).map(|(at, placeholder)| (at, at + placeholder.len())).collect();
    let cut = cuts
        .iter()
        .rev()
        .find(|&&(bytes, chars)| {
            chars < STORY_SQL_MAX_CHARS && !placeholders.iter().any(|&(from, to)| from < bytes && bytes < to)
        })
        .map_or(0, |&(bytes, _)| bytes);
    let mut clipped = flat[..cut].to_owned();
    if !clipped.ends_with('…') {
        clipped.push('…');
    }
    clipped
}

fn who_ran_what_message(d: &Deadlock) -> Option<Message> {
    let [a, b] = story_participants(&d.processes)?;
    let (sa, sb) = (a.statement.as_deref()?, b.statement.as_deref()?);
    Some(Message::catalog(
        catalog_key!("core.deadlock.story.ran"),
        &[
            ("first", MessageValue::Message(Box::new(d.participant_message(&a.id, false)))),
            ("first_sql", MessageValue::Text(clip_statement(sa))),
            ("second", MessageValue::Message(Box::new(d.participant_message(&b.id, false)))),
            ("second_sql", MessageValue::Text(clip_statement(sb))),
        ],
    ))
}

fn rcsi(d: &Deadlock, rcsi_sql: Option<(crate::AdviceFragment, crate::AdviceFragment)>) -> DeadlockFix {
    let database = d.processes.iter().find_map(|p| p.database.clone());
    let title_msg = Message::catalog(catalog_key!("core.deadlock.fix.rcsi.title"), &[]);
    let detail_msg = Message::catalog(catalog_key!("core.deadlock.fix.rcsi.detail"), &[]);
    DeadlockFix {
        title: title_msg.render(),
        detail: detail_msg.render(),
        sql: database.zip(rcsi_sql).map(|(db, (prefix, suffix))| {
            let mut b = crate::AdviceSql::builder();
            b.fragment(prefix)
                .sensitive(crate::SensitiveKind::DatabaseName, db, crate::AdviceIdentifierQuote::Strict)
                .fragment(suffix);
            b.build()
        }),
        finding: Some("config:read-committed-snapshot".into()),
        kind: Some(DeadlockFixKind::ReadCommittedSnapshot),
        messages: DeadlockFixMessages { title: Some(title_msg), detail: Some(detail_msg) },
    }
}

const MAX_DEADLOCK_MESSAGE_DEPTH: usize = 128;
const MAX_DEADLOCK_MESSAGE_NODES: usize = 512;

const ALLOWED_DEADLOCK_MESSAGE_KEYS: &[&str] = &[
    "common.list.pair",
    "common.list.more",
    "core.deadlock.tables.unknown",
    "core.deadlock.participant.session",
    "core.deadlock.participant.session_opening",
    "core.deadlock.participant.process",
    "core.deadlock.participant.process_opening",
    "core.deadlock.headline.key_lookup",
    "core.deadlock.headline.key_lookup_unnamed",
    "core.deadlock.headline.key_lookup_victim",
    "core.deadlock.headline.key_lookup_unnamed_victim",
    "core.deadlock.headline.lock_conversion",
    "core.deadlock.headline.lock_conversion_victim",
    "core.deadlock.headline.opposite_order",
    "core.deadlock.headline.opposite_order_victim",
    "core.deadlock.headline.lock_escalation",
    "core.deadlock.headline.lock_escalation_victim",
    "core.deadlock.headline.parallelism",
    "core.deadlock.headline.cycle",
    "core.deadlock.headline.cycle_victim",
    "core.deadlock.explanation.key_lookup",
    "core.deadlock.explanation.key_lookup_unnamed",
    "core.deadlock.explanation.lock_conversion",
    "core.deadlock.explanation.opposite_order",
    "core.deadlock.explanation.opposite_order_story",
    "core.deadlock.explanation.lock_escalation",
    "core.deadlock.explanation.parallelism",
    "core.deadlock.explanation.cycle",
    "core.deadlock.story.row_of",
    "core.deadlock.story.held",
    "core.deadlock.story.then",
    "core.deadlock.story.ran",
    "core.deadlock.fix.skip_lookup.title",
    "core.deadlock.fix.skip_lookup.detail",
    "core.deadlock.fix.skip_lookup.detail_unnamed",
    "core.deadlock.fix.primary_key.title",
    "core.deadlock.fix.primary_key.detail",
    "core.deadlock.fix.write_lock.title",
    "core.deadlock.fix.write_lock.detail",
    "core.deadlock.fix.same_order.title",
    "core.deadlock.fix.same_order.detail",
    "core.deadlock.fix.short_transactions.title",
    "core.deadlock.fix.short_transactions.detail",
    "core.deadlock.fix.fewer_rows.title",
    "core.deadlock.fix.fewer_rows.detail",
    "core.deadlock.fix.parallel_plan.title",
    "core.deadlock.fix.parallel_plan.detail",
    "core.deadlock.fix.retry.title",
    "core.deadlock.fix.retry.detail_code",
    "core.deadlock.fix.retry.detail_error",
    "core.deadlock.fix.rcsi.title",
    "core.deadlock.fix.rcsi.detail",
];

fn is_valid_deadlock_message_tree(message: &Message, depth: usize, nodes: &mut usize) -> bool {
    if depth > MAX_DEADLOCK_MESSAGE_DEPTH || *nodes >= MAX_DEADLOCK_MESSAGE_NODES {
        return false;
    }
    *nodes += 1;
    let Some((key_text, arguments)) = message.as_catalog() else {
        return false;
    };
    if !ALLOWED_DEADLOCK_MESSAGE_KEYS.contains(&key_text) {
        return false;
    }
    // An argument the template does not use renders nowhere, so the prose cannot vouch for it (R49b-L1).
    let Some(used) = crate::i18n::english_argument_names(key_text) else {
        return false;
    };
    if !arguments.keys().all(|name| used.contains(name)) {
        return false;
    }
    for value in arguments.values() {
        if let MessageValue::Message(nested) = value
            && !is_valid_deadlock_message_tree(nested, depth + 1, nodes)
        {
            return false;
        }
    }
    true
}

fn recorded_fix_messages_match(title: &str, detail: &str, messages: &DeadlockFixMessages) -> Result<(), &'static str> {
    if let Some(msg) = &messages.title
        && !prose_matches_recorded_message(title, msg)
    {
        return Err("deadlock fix title does not match recorded message");
    }
    if let Some(msg) = &messages.detail
        && !prose_matches_recorded_message(detail, msg)
    {
        return Err("deadlock fix detail does not match recorded message");
    }
    Ok(())
}

fn prose_matches_recorded_message(prose: &str, message: &Message) -> bool {
    let mut nodes = 0usize;
    if !is_valid_deadlock_message_tree(message, 0, &mut nodes) {
        return false;
    }
    if message.render() == prose {
        return true;
    }
    crate::i18n::languages()
        .iter()
        .any(|lang| message.render_in(&crate::i18n::LanguageContext::new(&lang.code)) == prose)
}

fn is_safe_participant_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'(' | b')'))
}

fn is_safe_retry_code(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value.split(' ').count() <= 2
        && value.split(' ').all(|tok| {
            !tok.is_empty() && tok.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        })
}

fn is_safe_ascii_digits(value: &str) -> bool {
    !value.is_empty() && value.len() <= 16 && value.bytes().all(|b| b.is_ascii_digit())
}

/// What redacting a deadlock's recorded messages needs besides the messages themselves.
struct MessageRedaction<'a> {
    grammar: &'a crate::dialect::GrammarProfile,
    keep_parts: usize,
    /// The who-ran-what story's `first_sql` and `second_sql`, clipped from the two participants' statements after
    /// they were redacted in full; `None` withholds the argument.
    story_sql: [Option<String>; 2],
}

impl<'a> MessageRedaction<'a> {
    /// Call after `processes` are redacted: the story's clips come from the redacted statements, never from the raw
    /// clip the story recorded.
    fn after_redacting(
        processes: &[DeadlockProcess],
        grammar: &'a crate::dialect::GrammarProfile,
        keep_parts: usize,
    ) -> Self {
        let story_sql = story_participants(processes).map_or([None, None], |participants| {
            participants.map(|p| p.statement.as_deref().map(|sql| clip_redacted_statement(sql, grammar)))
        });
        Self { grammar, keep_parts, story_sql }
    }
}

fn redact_deadlock_message(message: &mut Message, redaction: &MessageRedaction<'_>) {
    let mut nodes = 0usize;
    if !is_valid_deadlock_message_tree(message, 0, &mut nodes) {
        *message = Message::Text { text: crate::REDACTED_PLACEHOLDER.to_owned() };
        return;
    }
    let Some((key_text, arguments)) = message.as_catalog_mut() else {
        *message = Message::Text { text: crate::REDACTED_PLACEHOLDER.to_owned() };
        return;
    };
    let key_text = key_text.to_owned();
    for (arg_name, arg_value) in arguments.iter_mut() {
        redact_deadlock_arg(&key_text, arg_name, arg_value, redaction);
    }
}

fn redact_deadlock_arg(key: &str, arg_name: &str, value: &mut MessageValue, redaction: &MessageRedaction<'_>) {
    let (grammar, keep_parts) = (redaction.grammar, redaction.keep_parts);
    match value {
        MessageValue::Message(nested) => redact_deadlock_message(nested, redaction),
        MessageValue::Text(text) => {
            *text = match (key, arg_name) {
                // The recorded argument is a raw clip: it is replaced, never redacted (R49b-H2).
                ("core.deadlock.story.ran", "first_sql") => {
                    redaction.story_sql[0].clone().unwrap_or_else(|| crate::REDACTED_PLACEHOLDER.to_owned())
                }
                ("core.deadlock.story.ran", "second_sql") => {
                    redaction.story_sql[1].clone().unwrap_or_else(|| crate::REDACTED_PLACEHOLDER.to_owned())
                }
                (
                    "core.deadlock.headline.key_lookup"
                    | "core.deadlock.headline.key_lookup_unnamed"
                    | "core.deadlock.headline.key_lookup_victim"
                    | "core.deadlock.headline.key_lookup_unnamed_victim"
                    | "core.deadlock.story.row_of",
                    "table",
                )
                | (
                    "core.deadlock.headline.lock_conversion"
                    | "core.deadlock.headline.lock_conversion_victim"
                    | "core.deadlock.headline.opposite_order"
                    | "core.deadlock.headline.opposite_order_victim"
                    | "core.deadlock.headline.lock_escalation"
                    | "core.deadlock.headline.lock_escalation_victim"
                    | "core.deadlock.headline.cycle"
                    | "core.deadlock.headline.cycle_victim"
                    | "core.deadlock.fix.same_order.detail",
                    "tables",
                )
                | ("core.deadlock.story.held", "held" | "wanted")
                | ("common.list.pair", "first" | "last")
                | ("common.list.more", "first") => {
                    crate::plan::redact::sanitize_deadlock_identifier(text, grammar, keep_parts)
                        .unwrap_or_else(|| crate::REDACTED_PLACEHOLDER.to_owned())
                }
                (
                    "core.deadlock.headline.key_lookup"
                    | "core.deadlock.headline.key_lookup_victim"
                    | "core.deadlock.explanation.key_lookup"
                    | "core.deadlock.story.row_of"
                    | "core.deadlock.fix.skip_lookup.detail",
                    "index",
                ) => crate::plan::redact::sanitize_deadlock_identifier(text, grammar, 1)
                    .unwrap_or_else(|| crate::REDACTED_PLACEHOLDER.to_owned()),
                (
                    "core.deadlock.participant.session"
                    | "core.deadlock.participant.session_opening"
                    | "core.deadlock.participant.process"
                    | "core.deadlock.participant.process_opening",
                    "id",
                ) => {
                    if is_safe_participant_id(text) {
                        text.clone()
                    } else {
                        crate::REDACTED_PLACEHOLDER.to_owned()
                    }
                }
                ("core.deadlock.fix.retry.detail_code", "code") => {
                    if is_safe_retry_code(text) {
                        text.clone()
                    } else {
                        crate::REDACTED_PLACEHOLDER.to_owned()
                    }
                }
                ("core.deadlock.fix.retry.detail_error", "error") => {
                    if is_safe_ascii_digits(text) {
                        text.clone()
                    } else {
                        crate::REDACTED_PLACEHOLDER.to_owned()
                    }
                }
                _ => crate::REDACTED_PLACEHOLDER.to_owned(),
            };
        }
        MessageValue::Number(n) => {
            let allowed = matches!(
                (key, arg_name),
                ("core.deadlock.headline.cycle" | "core.deadlock.headline.cycle_victim", "n")
            );
            if !allowed || !n.is_finite() || *n < 0.0 {
                *value = MessageValue::Text(crate::REDACTED_PLACEHOLDER.to_owned());
            }
        }
        MessageValue::Digits(digits) => {
            let allowed = matches!(
                (key, arg_name),
                ("core.deadlock.headline.cycle" | "core.deadlock.headline.cycle_victim", "count")
                    | ("core.deadlock.fix.retry.detail_error", "error")
            );
            if !allowed || !is_safe_ascii_digits(digits) {
                *value = MessageValue::Text(crate::REDACTED_PLACEHOLDER.to_owned());
            }
        }
        MessageValue::EngineError(_)
        | MessageValue::Keyword(_)
        | MessageValue::Timestamp(_)
        | MessageValue::Count(_)
        | MessageValue::Duration(_)
        | MessageValue::Bytes(_)
        | MessageValue::Percent(_)
        | MessageValue::DateSpan { .. } => {
            *value = MessageValue::Text(crate::REDACTED_PLACEHOLDER.to_owned());
        }
    }
}

fn redact_recorded_prose(prose: &mut String, recorded: &mut Option<Message>, redaction: &MessageRedaction<'_>) {
    if let Some(msg) = recorded.as_mut() {
        let mut nodes = 0usize;
        if !is_valid_deadlock_message_tree(msg, 0, &mut nodes) {
            *recorded = None;
            *prose = crate::REDACTED_PLACEHOLDER.to_owned();
            return;
        }
        redact_deadlock_message(msg, redaction);
        *prose = msg.render();
    } else if !prose.is_empty() {
        *prose = crate::REDACTED_PLACEHOLDER.to_owned();
    }
}

fn deadlock_ident_keep_parts(plan_ident_keep_parts: u8) -> usize {
    usize::from(plan_ident_keep_parts.max(1)).min(2)
}

fn redact_processes_with_keep(
    processes: &mut [DeadlockProcess],
    grammar: &crate::dialect::GrammarProfile,
    keep_parts: usize,
) {
    for process in processes {
        process.statement = process.statement.as_deref().map(|sql| crate::sql::redact_sql_for_grammar(sql, grammar));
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
        resource.index = resource
            .index
            .as_deref()
            .and_then(|idx| crate::plan::redact::sanitize_deadlock_identifier(idx, grammar, 1));
    }
}

pub fn redact_processes_and_resources_in(
    processes: &mut [DeadlockProcess],
    resources: &mut [DeadlockResource],
    profile: &crate::Profile,
) {
    let grammar = profile.grammar();
    let keep_parts = deadlock_ident_keep_parts(profile.plan.plan_ident_keep_parts);
    redact_processes_with_keep(processes, grammar, keep_parts);
    redact_resources_with_keep(resources, grammar, keep_parts);
}

fn redact_deadlock_body(grammar: &crate::dialect::GrammarProfile, keep_parts: usize, deadlock: &mut Deadlock) {
    redact_processes_with_keep(&mut deadlock.processes, grammar, keep_parts);
    redact_resources_with_keep(&mut deadlock.resources, grammar, keep_parts);
    deadlock.objects = deadlock
        .objects
        .iter()
        .filter_map(|obj| crate::plan::redact::sanitize_deadlock_identifier(obj, grammar, keep_parts))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let redaction = MessageRedaction::after_redacting(&deadlock.processes, grammar, keep_parts);
    redact_recorded_prose(&mut deadlock.headline, &mut deadlock.messages.headline, &redaction);
    redact_recorded_prose(&mut deadlock.explanation, &mut deadlock.messages.explanation, &redaction);
    for fix in &mut deadlock.fixes {
        redact_recorded_prose(&mut fix.title, &mut fix.messages.title, &redaction);
        redact_recorded_prose(&mut fix.detail, &mut fix.messages.detail, &redaction);
    }
}

/// The single shared deadlock redaction path.
///
/// Redaction transforms an already-classified (or raw) deadlock in place without re-classifying:
/// it scrubs process statements, procedures, client actors, database names, resource objects and
/// indexes, derived `objects`, recorded message arguments (re-rendering `headline`, `explanation`,
/// and `fixes[].title/detail`, or withholding unrecorded prose whole), and every `DeadlockFix.sql`,
/// and is idempotent across repeated invocations.
pub fn redact_for(profile: &crate::Profile, deadlock: &mut Deadlock) {
    let dialect = profile.dialect();
    let grammar = profile.grammar();
    let keep_parts = deadlock_ident_keep_parts(profile.plan.plan_ident_keep_parts);
    redact_deadlock_body(grammar, keep_parts, deadlock);
    for fix in &mut deadlock.fixes {
        fix.sql = fix.sql.as_ref().map(|sql| {
            sql.redact(crate::AdviceDisclosure::Redacted, dialect, grammar)
                .unwrap_or_else(|_| crate::AdviceSql::fail_closed_invalid())
        });
    }
}

pub(crate) fn redact_with_parts(
    dialect: &dyn crate::Dialect,
    grammar: &crate::dialect::GrammarProfile,
    plan_ident_keep_parts: u8,
    deadlock: &mut Deadlock,
) -> crate::Result<()> {
    let keep_parts = deadlock_ident_keep_parts(plan_ident_keep_parts);
    redact_deadlock_body(grammar, keep_parts, deadlock);
    for fix in &mut deadlock.fixes {
        if let Some(sql) = &fix.sql {
            fix.sql = Some(sql.redact(crate::AdviceDisclosure::Redacted, dialect, grammar)?);
        }
    }
    Ok(())
}
