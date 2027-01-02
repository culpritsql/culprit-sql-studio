use serde::{Deserialize, Serialize};
use ts_rs::TS;

use culprit_model::snapshot_options::SnapshotOptions;

#[cfg(any(test, feature = "test-support"))]
pub mod live_fixture;
mod native_facts;
#[cfg(test)]
mod snapshot_admission_tests;
mod snapshot_pair;
#[cfg(test)]
mod tests;
mod workload;

pub use native_facts::{
    NativeIndexFacts, NativeMaintenanceCommand, NativeMaintenanceWait, NativeQueryCosts, NativeRecoveryConflict,
    NativeSnapshotFacts, NativeStatementRetries, NativeTableFacts,
};
pub use snapshot_pair::{IndexNative, Snapshot, SnapshotAcquisition, SnapshotNative, TableNative};

pub use workload::{
    PlanAttachment, PlanHistory, PlanVariant, QueryNative, QueryStat, Workload, WorkloadNative, WorkloadPlanSlot,
};

/// The format a snapshot is saved in. One saved in another (by an older Culprit) isn't read: its fields may be missing
/// or mean something else.
pub const SNAPSHOT_FORMAT: u32 = 75;

/// [`SNAPSHOT_FORMAT`] as a snapshot writes it, and the refusal of any other as it is read.
mod current_format {
    use super::SNAPSHOT_FORMAT;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(format: &u32, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(*format)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
        let format = u32::deserialize(deserializer)?;
        if format == SNAPSHOT_FORMAT {
            Ok(format)
        } else {
            Err(serde::de::Error::custom(format!(
                "this snapshot was saved by another version of Culprit (format {format}); this version reads format {SNAPSHOT_FORMAT}"
            )))
        }
    }
}

mod telemetry_model {
    use super::current_format;
    use super::{
        Deserialize, QueryStat, Serialize, SnapshotOptions, TS, Workload, native_facts::validate_native_facts,
    };
    use culprit_model::{Environment, MissingCapability, ServerInfo, SessionAction, catalog::StatisticsInfo};
    use culprit_protocol::{
        ActivityBlockingStatus, Session, SessionActionRequest, SessionActionRoute, SessionActionTarget,
        blocking::LiveShortage,
    };

    #[derive(Serialize, Deserialize, TS, Clone, Debug)]
    #[ts(export)]
    #[derive(culprit_model::EngineOwners)]
    pub struct TableStat {
        #[serde(flatten)]
        #[ts(flatten)]
        pub base: culprit_model::catalog::TableStat,
        /// What only this table's own engine knows about it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub native: Option<super::NativeTableFacts>,
    }
    impl TableStat {
        pub(crate) fn lookup(tables: &[Self], schema: &str, name: &str) -> Option<culprit_model::catalog::TableMatch> {
            culprit_model::catalog::TableMatch::find(
                tables.iter().map(|t| (t.schema.as_str(), t.name.as_str())),
                Some(schema),
                name,
            )
        }
    }

    impl std::ops::Deref for TableStat {
        type Target = culprit_model::catalog::TableStat;

        fn deref(&self) -> &Self::Target {
            &self.base
        }
    }

    impl std::ops::DerefMut for TableStat {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.base
        }
    }

    #[derive(Serialize, Deserialize, TS, Clone, Debug)]
    #[ts(export)]
    #[derive(culprit_model::EngineOwners)]
    pub struct IndexStat {
        #[serde(flatten)]
        #[ts(flatten)]
        pub base: culprit_model::catalog::IndexStat,
        /// What only this index's own engine knows about it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub native: Option<super::NativeIndexFacts>,
    }

    impl IndexStat {
        /// Catalog key layout as interpreted by the owning engine specification.
        pub fn key_layout_for(
            &self,
            engine: &culprit_model::EngineId,
        ) -> culprit_checks::indexes::catalog::KeyLayout<'_> {
            crate::engines::own_catalog::own_catalog(engine).key_layout(self)
        }
    }

    impl std::ops::Deref for IndexStat {
        type Target = culprit_model::catalog::IndexStat;

        fn deref(&self) -> &Self::Target {
            &self.base
        }
    }

    impl std::ops::DerefMut for IndexStat {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.base
        }
    }

    use culprit_model::catalog::ColumnInfo;

    use culprit_model::catalog::ForeignKey;

    use culprit_model::catalog::MissingIndex;

    pub use culprit_model::waits::NamedWait as WaitStat;

    use culprit_model::catalog::Setting;

    pub type ResourceSample =
        culprit_model::resources::ResourceSample<Option<Box<crate::telemetry::ResourceMeasurement>>>;

    use culprit_model::CollectorNote;

    macro_rules! snapshot_shape {
        ($(#[$attribute:meta])* $visibility:vis $name:ident { $($request:tt)* }) => {
            $(#[$attribute])*
            $visibility struct $name {
                #[serde(default, skip_serializing_if = "Vec::is_empty")]
                pub observations: Vec<crate::Observation>,
                #[serde(with = "current_format")]
                #[ts(as = "u32")]
                pub format: u32,
                pub id: String,
                pub connection: String,
                pub environment: Environment,
                pub taken_at: String,
                pub duration_ms: f64,
                pub server: ServerInfo,
                /// Alternatives discovered by the native workload source, even when no workload could be read.
                /// A catalog is neither a selected population nor proof of current physical-replica ownership.
                #[serde(skip_serializing_if = "Option::is_none")]
                #[ts(optional)]
                pub runtime_populations: Option<culprit_model::workload::RuntimePopulationCatalog>,
                pub workload: Option<Workload>,
                pub tables: Vec<TableStat>,
                pub indexes: Vec<IndexStat>,
                pub columns: Vec<ColumnInfo>,
                pub foreign_keys: Vec<ForeignKey>,
                pub missing_indexes: Vec<MissingIndex>,
                pub statistics: Vec<StatisticsInfo>,
                pub waits: Vec<WaitStat>,
                pub resources: Vec<ResourceSample>,
                pub settings: Vec<Setting>,
                pub notes: Vec<CollectorNote>,
                /// Pressure signals from cheap counters (compiles, memory grants, cache hits, open transactions).
                pub pressure: Option<crate::waits::Pressure>,
                /// What the scan asked for; the workload's own window says what the source could actually cover.
                $($request)*
                /// Statements that differ only in literal values (Query Store query_hash, pg_stat_statements entries).
                pub query_families: Vec<culprit_model::workload::QueryFamily>,
                /// Facts only this snapshot's engine has.
                #[serde(default, skip_serializing_if = "Option::is_none")]
                #[ts(optional)]
                pub native: Option<super::NativeSnapshotFacts>,
                /// Deadlocks the engine recorded in the last day (graphs on SQL Server and MySQL, a counter on Postgres).
                pub deadlocks: Option<culprit_model::deadlock::DeadlockReport>,
                /// Constraints the optimizer can't rely on: unchecked against existing rows or switched off.
                pub constraints: Vec<culprit_model::catalog::ConstraintIssue>,
                /// Column histograms (MySQL 8, MariaDB); `None` when the engine has none or they couldn't be read.
                pub histograms: Option<Vec<culprit_model::catalog::ColumnHistogram>>,
                /// pg_stat_statements' eviction rounds an earlier scan counted, set from the scans Culprit keeps: what tells rounds
                /// since then from old ones, since the count outlives restarts and a higher limit. `None` without an earlier scan
                /// that read them.
                pub evictions_before: Option<culprit_model::resources::CountBaseline>,
                /// How big each table's data was at an earlier scan of the same database, set from the scans Culprit keeps: what
                /// tells how fast a table grows. `None` without an earlier scan.
                pub sizes_before: Option<culprit_model::resources::SizeBaseline>,
                // What became of each source the scan read, separate from informational notes. A source not listed wasn't
                // recorded: nothing is concluded from it, neither a problem nor a clean result.
                #[serde(default, skip_serializing_if = "Vec::is_empty")]
                pub sources: Vec<culprit_model::coverage::SourceOutcome>,
                // What the login may not read, once for each right that it lacks.
                #[serde(default, skip_serializing_if = "Vec::is_empty")]
                pub closed: Vec<culprit_model::coverage::ClosedSources>,
                // Endpoint identity captured with the scan, never borrowed from today's connection.
                #[serde(default, skip_serializing_if = "Option::is_none")]
                pub identity: Option<culprit_model::identity::DatabaseIdentity>,
            }
        };
    }

    snapshot_shape! {
        #[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
        #[ts(export, rename = "Snapshot", as = "SnapshotDeclaration")]
        #[serde(remote = "SnapshotDraft")]
        #[engine_owners(source = Self::admission_owner, validate = Self::validate_admission_identity)]
        pub SnapshotDraft {
            #[serde(flatten, with = "culprit_model::snapshot_options::recorded_scan_request")]
            pub options: Option<SnapshotOptions>,
        }
    }

    snapshot_shape! {
        #[derive(Serialize, TS)]
        pub SnapshotDeclaration {
            #[serde(flatten)]
            #[ts(flatten)]
            request: culprit_model::snapshot_options::RecordedScanRequest,
        }
    }

    impl SnapshotDraft {
        fn admission_owner(&self) -> culprit_model::EngineId {
            self.server.engine.clone()
        }

        fn validate_admission_identity(
            &self,
            visitor: &mut culprit_model::OwnerVisitor<'_, culprit_model::EngineId>,
        ) -> culprit_model::OwnerWalkResult {
            visitor.check_integrity(
                self.identity_names_this_database()
                    && crate::facts::validate_snapshot_facts(&self.observations).is_ok()
                    && validate_native_facts(&self.server, self.identity.as_ref(), self.native.as_ref()).is_ok(),
            )
        }

        pub fn render_recorded_messages(&mut self) {
            self.render_observation_messages();
            if let Some(workload) = &mut self.workload {
                workload.refresh_language();
                for query in &mut workload.queries {
                    if let Some(plan) = &mut query.plan {
                        plan.render_recorded_messages();
                    }
                    if let Some(history) = &mut query.plan_history {
                        history.source.render();
                        history.note.render();
                        if let Some(plan) = &mut history.captured_plan {
                            plan.render_recorded_messages();
                        }
                    }
                }
            }
            for missing in &mut self.server.missing {
                missing.render_messages();
            }
            for note in &mut self.notes {
                note.refresh_language();
            }
            for source in &mut self.sources {
                source.refresh_language();
            }
            for closed in &mut self.closed {
                closed.refresh_language();
            }
        }

        pub fn missing_workload(&self) -> Option<&MissingCapability> {
            if self.workload.is_some() {
                return None;
            }
            self.server.missing.iter().find(|m| m.capability.is_workload_source())
        }

        /// Why this scan has no query statistics ("Query Store is OFF on this database."), or `None` when it has them.
        pub fn no_workload_reason(&self) -> Option<String> {
            self.no_workload_message().map(|message| message.render())
        }

        pub fn no_workload_message(&self) -> Option<culprit_model::i18n::Message> {
            if self.workload.is_some() {
                return None;
            }
            Some(
                self.missing_workload()
                    .map(|missing| missing.reason.message())
                    .unwrap_or_else(|| culprit_model::message!("model.no_query_history")),
            )
        }

        pub fn table(&self, schema: &str, name: &str) -> Option<&TableStat> {
            self.tables.get(TableStat::lookup(&self.tables, schema, name)?.position()?)
        }

        pub fn indexes_on<'a>(&'a self, schema: &'a str, table: &'a str) -> impl Iterator<Item = &'a IndexStat> + 'a {
            self.indexes
                .iter()
                .filter(move |i| i.schema.eq_ignore_ascii_case(schema) && i.table.eq_ignore_ascii_case(table))
        }

        pub fn setting(&self, name: &str) -> Option<&Setting> {
            Setting::named(&self.settings, name)
        }

        pub fn queries(&self) -> &[QueryStat] {
            self.workload.as_ref().map(|w| w.queries.as_slice()).unwrap_or_default()
        }
    }

    /// What only the finished read can say, so no engine says it. [`LiveState::finish_read`] fills it in.
    #[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, culprit_model::EngineOwners)]
    pub struct FinishedRead {
        /// The sessions the engine classifies as idle inside an open transaction: holding locks and an old snapshot
        /// while running nothing. Nothing downstream infers it from the native `state` text.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        #[ts(as = "Option<Vec<String>>", optional)]
        pub idle_in_transaction: Vec<String>,
        /// Someone who waits for a lock may be missing from `blocking`, so no chains doesn't mean that nobody waits.
        #[serde(default)]
        pub blocking_incomplete: bool,
        /// The one part the engine's read says itself: its notes are about something else than who waits for whom.
        /// Without it, a note means that a waiting session may be missing.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        #[ts(as = "Option<bool>", optional)]
        pub notes_beside_blocking: bool,
        /// What sessions wait for because there isn't enough of it for all of them, and who has it. The server names nobody
        /// whom they wait for, so none of this is in `blocking`. Empty also if the engine's read doesn't show such waits.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        #[ts(as = "Option<Vec<LiveShortage>>", optional)]
        pub shortages: Vec<LiveShortage>,
        /// The server doesn't show this login what the sessions of others do. Then nobody can say that nothing waits or runs,
        /// and every count is a minimum. The engine's read says it, with what would show them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub unseen_sessions: Option<culprit_model::i18n::ReportText>,
    }

    impl FinishedRead {
        /// For a read whose notes never concern blocking.
        pub fn notes_beside_blocking() -> Self {
            Self { notes_beside_blocking: true, ..Self::default() }
        }
    }

    #[derive(Serialize, Deserialize, TS, Clone, Debug)]
    #[ts(export)]
    #[derive(culprit_model::EngineOwners)]
    pub struct LiveState {
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub activity_census: Option<Box<crate::telemetry::ActivityCensusRead>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub session_census: Option<Box<culprit_protocol::reports::session_census_report::SessionCensusReport>>,
        pub notes: Vec<culprit_model::i18n::ReportText>,
        pub taken_at: String,
        pub sessions: Vec<Session>,
        #[serde(flatten)]
        pub finished: FinishedRead,
        pub waits: Vec<WaitStat>,
        /// What Live may do to other sessions on this connection; empty on production connections.
        pub session_actions: Vec<SessionAction>,
        /// Why `session_actions` is empty, in plain language.
        pub session_actions_note: Option<String>,
        /// The exact saved route that produced action candidates. Only the workspace can bind this route.
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub session_action_route: Option<SessionActionRoute>,
        /// Who blocks whom, as chains under each head blocker, when anyone waits on a lock.
        pub blocking: Option<crate::blocking::Blocking>,
    }

    impl LiveState {
        /// Records what only the finished read can say: which sessions `profile`, the engine's own classifier, calls
        /// idle in a transaction, whether everyone who waits was found, and who is responsible for each chain and for each
        /// shortage.
        pub fn finish_read(&mut self, profile: &culprit_model::Profile) {
            let idle_in_transaction = self
                .sessions
                .iter()
                .filter(|session| {
                    session.activity_in(profile) == culprit_model::profile::SessionActivity::IdleInTransaction
                })
                .map(|session| session.id.clone())
                .collect();
            self.finished.blocking_incomplete = self.blocking_incomplete();
            self.finished.idle_in_transaction = idle_in_transaction;
            match self.shortages(profile) {
                Ok(shortages) => self.finished.shortages = shortages,
                Err(failed) => self.notes.push(culprit_checks::case::live::no_answer(&failed)),
            }
            let Some(blocking) = &mut self.blocking else { return };
            let read = culprit_checks::case::live::LiveRead {
                engine: profile.id,
                grammar: profile.grammar,
                taken_at: &self.taken_at,
                sessions: &self.sessions,
                is_complete: !self.finished.blocking_incomplete,
            };
            self.notes.extend(culprit_checks::case::live::answer(blocking, profile, &read));
        }

        /// Only a read with the rows of an activity poll shows who has what the others wait for. The same signals are
        /// asked as for an incident.
        fn shortages(&self, profile: &culprit_model::Profile) -> culprit_model::error::Result<Vec<LiveShortage>> {
            use culprit_checks::{
                blocking::SeenAt,
                case::live::{SeenSessions, shortages},
            };
            let Some(read) = &self.activity_census else { return Ok(Vec::new()) };
            let frame = read.live_frame()?;
            let wait_rules = crate::own_policies(profile.id).wait_rules;
            let seen = SeenAt::from(&frame).with_wait_rules(wait_rules);
            let sessions = SeenSessions { engine: profile.id, seen, coverage: &frame.native().coverage };
            shortages(sessions, profile, |row| crate::engines::signals::seen_in(profile.id, row))
        }

        /// How many sessions wait for another one. Every answer about live sessions gives this number.
        pub fn waiting(&self) -> u32 {
            self.blocking.as_ref().map_or(0, |blocking| blocking.waiting)
        }

        /// Everything that a reader has to know about this answer. What concerns the chains comes first.
        pub fn all_notes(&self) -> impl Iterator<Item = &culprit_model::i18n::ReportText> {
            let about_chains = self.blocking.iter().filter_map(|blocking| blocking.note.as_ref());
            self.finished.unseen_sessions.iter().chain(about_chains).chain(&self.notes)
        }

        /// Whether someone who waits may be missing: this login may not see everybody, the read has limitations that concern
        /// blocking, or a session waits and the read names no other session that it waits for.
        pub fn blocking_incomplete(&self) -> bool {
            let unnamed = |s: &Session| s.blocked_by.as_ref().is_none_or(|blocker| *blocker == s.id);
            let limited = !self.notes.is_empty() && !self.finished.notes_beside_blocking;
            let waits = |s: &Session| {
                s.waiting_on_lock == Some(true) || s.blocking_status == Some(ActivityBlockingStatus::Unknown)
            };
            self.finished.unseen_sessions.is_some() || limited || self.sessions.iter().any(|s| waits(s) && unnamed(s))
        }

        pub fn action_request_in(
            &self,
            session: &str,
            action: SessionAction,
            roster: &culprit_model::Roster,
        ) -> culprit_model::error::Result<SessionActionRequest> {
            self.action_request_with(session, action, |id| roster.require(&id).map(|owner| owner.spec()))
        }

        fn action_request_with(
            &self,
            session: &str,
            action: SessionAction,
            profile_for_claim: impl FnOnce(
                culprit_model::EngineId,
            ) -> culprit_model::error::Result<&'static culprit_model::Profile>,
        ) -> culprit_model::error::Result<SessionActionRequest> {
            if !self.session_actions.contains(&action) {
                return Err(SessionActionTarget::unavailable());
            }
            let mut rows = self.sessions.iter().filter(|row| row.id == session);
            let row = rows.next().ok_or_else(SessionActionTarget::changed)?;
            if rows.next().is_some() {
                return Err(SessionActionTarget::changed());
            }
            let request = SessionActionRequest {
                route: self.session_action_route.clone().ok_or_else(SessionActionTarget::unavailable)?,
                target: row.action_target.clone().ok_or_else(SessionActionTarget::unavailable)?,
                action,
            };
            if request.validated_session_with(profile_for_claim)? != row.id {
                return Err(SessionActionTarget::changed());
            }
            Ok(request)
        }
    }
}

pub use telemetry_model::{
    FinishedRead, IndexStat, LiveState, ResourceSample, SnapshotDeclaration, SnapshotDraft, TableStat, WaitStat,
};
