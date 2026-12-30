//! Portable deadlock evidence and display DTOs.

mod diagnosis;
pub mod disclosure;
mod identity;
mod recording;
mod separate;

use crate::ClientName;
pub use identity::{DeadlockIdentity, DeadlockParticipant};
use recording::MessageSlot;

use crate::i18n::{Message, MessageValue};
use crate::redact::public;
use crate::{
    Digest, LocalizedText, MeasurementScope, QueryHash, SharedResourceIdentity, catalog_key, hide_secrets, key, t,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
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
    /// Only the beginning of the statement is here, because the whole was too long to hide its values.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub statement_is_cut: bool,
    /// What the server calls every statement of this shape. Its query history has the statement that waited under the same
    /// hash, with its whole text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub query_hash: Option<QueryHash>,
    /// The server had no text of the statement that waited. Then `statement` is all that the session sent, or the call around
    /// it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub is_only_batch: bool,
    /// Stored procedure or function the statement ran in.
    pub procedure: Option<String>,
    pub login: Option<ClientName>,
    pub host: Option<ClientName>,
    pub application: Option<ClientName>,
    pub database: Option<String>,
    pub isolation: Option<String>,
    /// The lock mode it was waiting for.
    pub wait_mode: Option<String>,
    /// Transaction log the victim had written (SQL Server): bigger means more work rolled back.
    pub log_used: Option<f64>,
}

impl DeadlockProcess {
    fn hide_secrets(&mut self) {
        for name in [&mut self.login, &mut self.host, &mut self.application].into_iter().flatten() {
            name.hide_secrets();
        }
    }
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

/// The graph pattern and its exact, ordered object names identify one diagnosed group.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct DeadlockGroup {
    pub pattern: DeadlockPattern,
    pub objects: Vec<String>,
}

impl DeadlockGroup {
    pub fn contains(&self, graph: &Deadlock) -> bool {
        self.pattern == graph.pattern && self.objects == graph.objects
    }

    /// Names the objects as the shared copy of its graphs does, so that the group still finds them there.
    pub fn share(&mut self, grammar: &crate::dialect::GrammarProfile) {
        self.objects = shared_objects(&self.objects, grammar);
    }
}

/// How often the same deadlock came back until the newest one that was just read.
#[derive(Clone, Debug, PartialEq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct RepeatedDeadlock {
    pub group: DeadlockGroup,
    pub times: u32,
    /// In so many hours.
    pub hours: f64,
    /// The IDs of the incidents that tell some of them, the newest first.
    pub incidents: Vec<Digest>,
    /// Each one that was just read has such an incident.
    pub all_told: bool,
}

/// The names stay. Text that isn't a name could be anything, so it goes.
fn shared_objects(objects: &[String], grammar: &crate::dialect::GrammarProfile) -> Vec<String> {
    let names = objects.iter().filter_map(|object| crate::plan::redact::sanitize_deadlock_identifier(object, grammar));
    names.collect::<BTreeSet<_>>().into_iter().collect()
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
    fn related_finding(self) -> Option<&'static str> {
        match self {
            Self::ParallelPlan => Some(PARALLELISM_FINDING),
            Self::ReadCommittedSnapshot => Some(RCSI_FINDING),
            _ => None,
        }
    }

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
    /// The same for the same deadlock, wherever somebody reads it: see [`DeadlockIdentity`].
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
            && !MessageSlot::Headline.matches_prose(&wire.headline, msg)
        {
            return Err(de::Error::custom("deadlock headline does not match recorded message"));
        }
        if let Some(msg) = &wire.messages.explanation
            && !MessageSlot::Explanation.matches_prose(&wire.explanation, msg)
        {
            return Err(de::Error::custom("deadlock explanation does not match recorded message"));
        }
        let has_advice_sql = wire.fixes.iter().any(|fix| fix.sql.is_some());
        if has_advice_sql && wire.advice_engine.is_none() {
            return Err(de::Error::custom("deadlock advice sql requires an owning advice_engine"));
        }
        let fragments = match &wire.advice_engine {
            Some(owner) => {
                crate::advice_sql::resolve_scoped_advice_fragments(owner, has_advice_sql).map_err(de::Error::custom)?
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
        // A saved scan can still hold a password in the name that a client reported.
        let mut processes = wire.processes;
        processes.iter_mut().for_each(DeadlockProcess::hide_secrets);
        Ok(Deadlock {
            id: wire.id,
            at: wire.at,
            source: wire.source,
            processes,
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
                redact_with_parts(target, &mut redacted)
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
    #[serde(serialize_with = "disclosure::write_source")]
    pub source: String,
    pub since_hours: f64,
    /// Deadlocks the server counted, when it keeps a counter but not the graphs (Postgres).
    pub counted: Option<f64>,
    /// Since when `counted` counts (statistics reset), RFC 3339.
    #[serde(serialize_with = "disclosure::write_timestamp")]
    pub counted_since: Option<String>,
    /// Why there are no graphs, or what unlocks more.
    #[serde(serialize_with = "disclosure::write_note")]
    pub note: Option<LocalizedText>,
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
    /// Takes the passwords out of the names. A reader with query access sees everything else as it was recorded.
    pub fn hide_secrets(&mut self) {
        hide_secrets([&mut self.source]);
        for deadlock in &mut self.deadlocks {
            hide_secrets([&mut deadlock.id, &mut deadlock.source]);
            hide_names_secrets(&mut deadlock.processes, &mut deadlock.resources);
        }
    }

    /// What a reader without query access sees, and what a shared scan keeps.
    pub fn redact(&mut self, plan: &crate::PlanProfile, grammar: &crate::GrammarProfile) {
        let DeadlockReport {
            scope,
            deadlocks,
            source,
            since_hours,
            counted,
            counted_since,
            note,
            recent_only,
            lock_waits_logged,
        } = self;
        public((scope, since_hours, counted, recent_only, lock_waits_logged));
        hide_secrets([source]);
        *counted_since = counted_since.take().filter(|at| disclosure::is_timestamp(at));
        for deadlock in deadlocks {
            redact_with_policy(plan, grammar, deadlock);
        }
        if let Some(note) = note {
            note.share(grammar);
        }
    }

    /// Whether the report covers what somebody judges by it: this whole server, or one database if there is none. The
    /// deadlocks of a server aren't those of one database, and those of a database say nothing about its server.
    pub fn is_about(&self, whole_server: Option<&SharedResourceIdentity>) -> bool {
        self.scope == Some(whole_server.map_or(MeasurementScope::Database, |_| MeasurementScope::Server))
    }

    /// Only a database-scoped source can establish counts and findings for the snapshot's current database.
    pub fn has_database_scope(&self) -> bool {
        self.is_about(None)
    }
}

impl Deadlock {
    /// Compare instants without rewriting the spelling used for native identity and disclosure.
    pub fn occurred_at(&self) -> Option<chrono::DateTime<chrono::Utc>> {
        crate::parse_utc_instant(self.at.as_deref()?).ok()
    }

    /// Keep delivery order for simultaneous events. Undated graphs follow every dated observation.
    pub fn sort_newest_first(graphs: &mut [Self]) {
        graphs.sort_by_cached_key(|graph| std::cmp::Reverse(graph.occurred_at()));
    }

    pub fn group(&self) -> DeadlockGroup {
        DeadlockGroup { pattern: self.pattern, objects: self.objects.clone() }
    }

    /// A deadlock as an engine read it, before `classify` names it. Its ID comes from [`DeadlockIdentity::id`].
    pub fn with_id(
        id: Digest,
        source: &str,
        at: Option<String>,
        processes: Vec<DeadlockProcess>,
        resources: Vec<DeadlockResource>,
    ) -> Deadlock {
        Deadlock {
            id: id.into_string(),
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

    /// A deadlock that a test made up. The product has the server's own numbers and uses [`Self::with_id`].
    #[cfg(any(test, feature = "test-support"))]
    pub fn new(
        source: &str,
        at: Option<String>,
        processes: Vec<DeadlockProcess>,
        resources: Vec<DeadlockResource>,
    ) -> Deadlock {
        let participant = |process: &DeadlockProcess| DeadlockParticipant {
            victim: process.victim,
            numbers: vec![("session", process.session.clone().unwrap_or_else(|| process.id.clone()))],
        };
        let participants = processes.iter().map(participant).collect();
        let id = DeadlockIdentity { at: at.clone(), participants, locks: Vec::new() }.id();
        Self::with_id(id, source, at, processes, resources)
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

/// Presentation facts selected by the owner at the deadlock boundary.
pub struct DeadlockPolicy {
    pub owner: Option<crate::EngineId>,
    pub key_lookup_avoided_by_row_versions: bool,
    pub write_lock_hint_sql: Option<crate::AdviceFragment>,
    pub rcsi_sql: Option<(crate::AdviceFragment, crate::AdviceFragment)>,
    pub retry_detail: Option<Message>,
}

pub fn classify_for(policy: DeadlockPolicy, deadlock: &mut Deadlock) {
    let database = recorded_database(deadlock);
    classify_with_database(policy, deadlock, database);
}

pub(crate) fn recorded_database(deadlock: &Deadlock) -> Option<crate::AdvicePart> {
    let name = deadlock.processes.iter().find_map(|process| process.database.as_ref())?;
    let quote = crate::AdviceIdentifierQuote::Strict;
    Some(crate::AdvicePart::identifier(name, quote))
}

pub(crate) fn classify_with_database(
    policy: DeadlockPolicy,
    deadlock: &mut Deadlock,
    database: Option<crate::AdvicePart>,
) {
    let objects: Vec<String> =
        deadlock.resources.iter().filter_map(|r| r.object.clone()).collect::<BTreeSet<_>>().into_iter().collect();
    let tables = tables_arg(&objects);
    let cause = diagnosis::detect(deadlock);
    let pattern = cause.pattern();
    let headline_msg = cause.headline(deadlock, &tables);
    let explanation_msg = cause.explanation(deadlock);
    let fixes = cause.fixes(&policy, database, tables);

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
    for p in diagnosis::placed(d) {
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
/// whole redacted statement ([`crate::sql::scanner::one_line_template`]).
fn clip_statement(sql: &str) -> String {
    let flat = sql.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() > STORY_SQL_MAX_CHARS {
        format!("{}…", flat.chars().take(STORY_SQL_MAX_CHARS - 1).collect::<String>())
    } else {
        flat
    }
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

const PARALLELISM_FINDING: &str = "config:cost-threshold-for-parallelism";
const RCSI_FINDING: &str = "config:read-committed-snapshot";

fn recorded_fix_messages_match(title: &str, detail: &str, messages: &DeadlockFixMessages) -> Result<(), &'static str> {
    if let Some(msg) = &messages.title
        && !MessageSlot::FixTitle.matches_prose(title, msg)
    {
        return Err("deadlock fix title does not match recorded message");
    }
    if let Some(msg) = &messages.detail
        && !MessageSlot::FixDetail.matches_prose(detail, msg)
    {
        return Err("deadlock fix detail does not match recorded message");
    }
    Ok(())
}

fn is_safe_ascii_digits(value: &str) -> bool {
    !value.is_empty() && value.len() <= 16 && value.bytes().all(|b| b.is_ascii_digit())
}

/// What redacting a deadlock's recorded messages needs besides the messages themselves.
struct MessageRedaction<'a> {
    plan: Option<&'a crate::PlanProfile>,
    grammar: &'a crate::dialect::GrammarProfile,
    /// The who-ran-what story's `first_sql` and `second_sql`, clipped from the two participants' statements after
    /// they were redacted in full; `None` withholds the argument.
    story_sql: [Option<String>; 2],
}

impl<'a> MessageRedaction<'a> {
    /// Call after `processes` are redacted: the story's clips come from the redacted statements, never from the raw
    /// clip the story recorded.
    fn after_redacting(
        processes: &[DeadlockProcess],
        plan: Option<&'a crate::PlanProfile>,
        grammar: &'a crate::dialect::GrammarProfile,
    ) -> Self {
        let story_sql = story_participants(processes).map_or([None, None], |participants| {
            participants.map(|p| {
                p.statement
                    .as_deref()
                    .map(|sql| crate::sql::scanner::one_line_template(sql, grammar, STORY_SQL_MAX_CHARS))
            })
        });
        Self { grammar, story_sql, plan }
    }
}

/// The complete tree was validated once by `redact_recorded_prose` before mutating any argument.
fn redact_deadlock_message(message: &mut Message, redaction: &MessageRedaction<'_>) {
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
    if let MessageValue::Message(nested) = value {
        redact_deadlock_message(nested, redaction);
        return;
    }
    // Only the two cycle-count slots have a numeric shape. Every other leaf is a
    // recorded text value whose semantics depend on its catalog key and position.
    let admissible = match (key, arg_name) {
        ("core.deadlock.headline.cycle" | "core.deadlock.headline.cycle_victim", "n") => {
            matches!(value, MessageValue::Number(n) if n.is_finite() && *n >= 0.0)
        }
        ("core.deadlock.headline.cycle" | "core.deadlock.headline.cycle_victim", "count") => {
            matches!(value, MessageValue::Digits(digits) if is_safe_ascii_digits(digits))
        }
        _ => matches!(value, MessageValue::Text(_)),
    };
    if !admissible {
        *value = MessageValue::Text(crate::REDACTED_PLACEHOLDER.into());
        return;
    }
    crate::redact::redact_recorded_value(value, &|text| redact_deadlock_text(key, arg_name, text, redaction));
}

fn redact_deadlock_text(key: &str, arg_name: &str, text: &str, redaction: &MessageRedaction<'_>) -> String {
    let grammar = redaction.grammar;
    match (key, arg_name) {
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
        | ("common.list.more", "first") => crate::plan::redact::sanitize_deadlock_identifier(text, grammar)
            .unwrap_or_else(|| crate::REDACTED_PLACEHOLDER.to_owned()),
        (
            "core.deadlock.headline.key_lookup"
            | "core.deadlock.headline.key_lookup_victim"
            | "core.deadlock.explanation.key_lookup"
            | "core.deadlock.story.row_of"
            | "core.deadlock.fix.skip_lookup.detail",
            "index",
        ) => crate::plan::redact::sanitize_deadlock_identifier(text, grammar)
            .unwrap_or_else(|| crate::REDACTED_PLACEHOLDER.to_owned()),
        (
            "core.deadlock.participant.session"
            | "core.deadlock.participant.session_opening"
            | "core.deadlock.participant.process"
            | "core.deadlock.participant.process_opening",
            "id",
        ) => crate::without_secrets(text).into_owned(),
        ("core.deadlock.fix.retry.detail_code" | "core.deadlock.fix.retry.detail_error", "code") => redaction
            .plan
            .and_then(|plan| plan.deadlock_retry_detail)
            .filter(|spec| {
                crate::i18n::catalog_key_text(spec.key) == key
                    && spec.args.iter().any(|&(name, expected)| name == arg_name && text == expected)
            })
            .map_or_else(|| crate::REDACTED_PLACEHOLDER.into(), |_| text.into()),
        _ => crate::REDACTED_PLACEHOLDER.to_owned(),
    }
}

fn redact_recorded_prose(
    prose: &mut String,
    recorded: &mut Option<Message>,
    slot: MessageSlot,
    redaction: &MessageRedaction<'_>,
) {
    if let Some(msg) = recorded.as_mut() {
        if !slot.admits(msg) {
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

/// Keep who took part, and close the engine's own words to the spellings that are known. A lock's native ID can hold the
/// key of a row, so each one gets its place in the graph instead.
fn redact_participants(
    processes: &mut [DeadlockProcess],
    resources: &mut [DeadlockResource],
    grammar: &crate::dialect::GrammarProfile,
) {
    hide_names_secrets(processes, resources);
    let name = |raw: &mut Option<String>| {
        *raw = raw.take().and_then(|name| crate::plan::redact::sanitize_deadlock_identifier(&name, grammar));
    };
    let word = |raw: &mut Option<String>, known: fn(&str) -> &'static str| {
        *raw = raw.as_deref().map(|word| known(word).into());
    };
    for process in processes {
        let DeadlockProcess {
            id,
            session,
            victim,
            statement,
            statement_is_cut,
            query_hash,
            is_only_batch,
            procedure,
            login,
            host,
            application,
            database,
            isolation,
            wait_mode,
            log_used,
        } = process;
        public((id, session, victim, query_hash, is_only_batch, login, host, application, database, log_used));
        if let Some(sql) = statement {
            let shown = crate::sql::redact_long_sql(sql, grammar, &|_| false);
            *statement_is_cut |= shown.is_cut;
            *sql = shown.text;
        }
        name(procedure);
        word(isolation, disclosure::isolation);
        word(wait_mode, disclosure::lock_mode);
    }
    for (place, resource) in resources.iter_mut().enumerate() {
        let DeadlockResource { id, kind, object, index, holders, waiters } = resource;
        *id = format!("r{}", place + 1);
        *kind = disclosure::resource_kind(kind).into();
        name(object);
        name(index);
        for LockHolder { process, mode } in holders.iter_mut().chain(waiters) {
            public(process);
            word(mode, disclosure::lock_mode);
        }
    }
}

/// The names of sessions and databases without a password that somebody put into one.
fn hide_names_secrets(processes: &mut [DeadlockProcess], resources: &mut [DeadlockResource]) {
    for process in processes {
        process.hide_secrets();
        hide_secrets(std::iter::once(&mut process.id).chain(&mut process.session).chain(&mut process.database));
    }
    for resource in resources {
        hide_secrets(resource.holders.iter_mut().chain(&mut resource.waiters).map(|lock| &mut lock.process));
    }
}

pub fn redact_processes_and_resources_in(
    processes: &mut [DeadlockProcess],
    resources: &mut [DeadlockResource],
    profile: &crate::Profile,
) {
    redact_participants(processes, resources, profile.grammar());
}

fn redact_deadlock_body(
    grammar: &crate::dialect::GrammarProfile,
    plan: Option<&crate::PlanProfile>,
    deadlock: &mut Deadlock,
) {
    let Deadlock {
        id,
        at,
        source,
        processes,
        resources,
        pattern,
        objects,
        headline,
        explanation,
        fixes,
        messages: DeadlockMessages { headline: headline_recipe, explanation: explanation_recipe },
        advice_engine,
    } = deadlock;
    public((pattern, advice_engine));
    *id = disclosure::graph_id(id).to_owned();
    hide_secrets([source]);
    *at = at.take().filter(|at| disclosure::is_timestamp(at));
    redact_participants(processes, resources, grammar);
    *objects = shared_objects(objects, grammar);

    let redaction = MessageRedaction::after_redacting(processes, plan, grammar);
    redact_recorded_prose(headline, headline_recipe, MessageSlot::Headline, &redaction);
    redact_recorded_prose(explanation, explanation_recipe, MessageSlot::Explanation, &redaction);
    for fix in fixes {
        let DeadlockFix { title, detail, sql, finding, kind, messages } = fix;
        let DeadlockFixMessages { title: title_recipe, detail: detail_recipe } = messages;
        // Each caller redacts the SQL, because one of them refuses what can't be redacted.
        public(sql);
        let allowed = kind.and_then(DeadlockFixKind::related_finding);
        *finding = finding.take().filter(|id| Some(id.as_str()) == allowed);
        redact_recorded_prose(title, title_recipe, MessageSlot::FixTitle, &redaction);
        redact_recorded_prose(detail, detail_recipe, MessageSlot::FixDetail, &redaction);
    }
}

/// The single shared deadlock redaction path.
///
/// Redaction transforms an already-classified (or raw) deadlock in place without re-classifying:
/// it scrubs process statements, lock IDs, resource objects and
/// indexes, derived `objects`, recorded message arguments (re-rendering `headline`, `explanation`,
/// and `fixes[].title/detail`, or withholding unrecorded prose whole), and every `DeadlockFix.sql`,
/// and is idempotent across repeated invocations.
pub fn redact_for(profile: &crate::Profile, deadlock: &mut Deadlock) {
    redact_with_policy(profile.plan, profile.grammar(), deadlock);
}

/// Standalone codecs have a plan policy without a connection or authentication profile.
pub fn redact_for_policy(policy: &crate::PlanPolicy, deadlock: &mut Deadlock) {
    redact_with_policy(policy.plan, policy.grammar(), deadlock);
}

fn redact_with_policy(plan: &crate::PlanProfile, grammar: &crate::GrammarProfile, deadlock: &mut Deadlock) {
    let dialect = plan.dialect;
    redact_deadlock_body(grammar, Some(plan), deadlock);
    for fix in &mut deadlock.fixes {
        fix.sql = fix.sql.as_ref().map(|sql| {
            sql.redact(crate::AdviceDisclosure::Redacted, dialect, grammar)
                .unwrap_or_else(|_| crate::AdviceSql::fail_closed_invalid())
        });
    }
}

fn redact_with_parts(target: crate::AdvicePresentation, deadlock: &mut Deadlock) -> crate::Result<()> {
    let (dialect, grammar) = (target.dialect, target.grammar);
    redact_deadlock_body(grammar, target.plan, deadlock);
    for fix in &mut deadlock.fixes {
        if let Some(sql) = &fix.sql {
            fix.sql = Some(sql.redact(crate::AdviceDisclosure::Redacted, dialect, grammar)?);
        }
    }
    Ok(())
}
