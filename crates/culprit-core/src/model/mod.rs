use serde::{Deserialize, Serialize};
use ts_rs::TS;

use culprit_model::snapshot_options::SnapshotOptions;

#[cfg(test)]
mod snapshot_admission_tests;
mod snapshot_pair;
#[cfg(test)]
mod tests;
mod workload;

pub use snapshot_pair::{IndexNative, Snapshot, SnapshotAcquisition, SnapshotNative, TableNative};

pub use workload::{
    PlanAttachment, PlanHistory, PlanVariant, QueryCostsNative, QueryNative, QueryStat, Workload, WorkloadNative,
    WorkloadPlanSlot,
};

/// The format a snapshot is saved in. One saved in another (by an older Culprit) isn't read: its fields may be missing
/// or mean something else.
pub const SNAPSHOT_FORMAT: u32 = 73;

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
    use super::{Deserialize, QueryStat, Serialize, SnapshotOptions, TS, Workload, snapshot_pair};
    use culprit_model::{Environment, MissingCapability, ServerInfo, SessionAction, catalog::StatisticsInfo};
    use culprit_protocol::{Session, SessionActionRequest, SessionActionRoute, SessionActionTarget};

    use culprit_mssql::catalog::projection::{MssqlIndexExt, MssqlTableExt};

    #[derive(Serialize, Deserialize, TS, Clone, Debug)]
    #[ts(export)]
    #[derive(culprit_model::EngineOwners)]
    pub struct TableStat {
        #[serde(flatten)]
        #[ts(flatten)]
        pub base: culprit_model::catalog::TableStat<crate::signals::TableStorage>,
        /// SQL Server table-scoped catalog metadata; absent on other engines or when none was collected.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub mssql: Option<MssqlTableExt>,
    }
    impl TableStat {
        pub(crate) fn lookup(tables: &[Self], schema: &str, name: &str) -> Option<culprit_model::catalog::TableMatch> {
            culprit_model::catalog::TableMatch::find(
                tables.iter().map(|t| (t.schema.as_str(), t.name.as_str())),
                Some(schema),
                name,
            )
        }

        pub fn mssql_mut(&mut self) -> &mut MssqlTableExt {
            self.mssql.get_or_insert_with(MssqlTableExt::default)
        }
    }

    impl std::ops::Deref for TableStat {
        type Target = culprit_model::catalog::TableStat<crate::signals::TableStorage>;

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
        /// SQL Server index-scoped catalog metadata; absent on other engines or when none was collected.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub mssql: Option<MssqlIndexExt>,
        #[serde(flatten)]
        #[ts(flatten)]
        pub base: culprit_model::catalog::IndexStat,
        /// Lock and latch waits on this index (SQL Server).
        pub contention: Option<culprit_mssql::catalog::index_operations::contention::IndexContention>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        pub docdb: Option<culprit_yugabyte_knowledge::catalog_scan::DocdbIndex>,
    }

    impl IndexStat {
        pub fn mssql_mut(&mut self) -> &mut MssqlIndexExt {
            self.mssql.get_or_insert_with(MssqlIndexExt::default)
        }

        /// Catalog key layout as interpreted by the owning engine specification.
        pub fn key_layout_for(
            &self,
            engine: &culprit_model::EngineId,
        ) -> culprit_checks::indexes::catalog::KeyLayout<'_> {
            crate::engines::native_spec_for_id(engine).catalog().index_key_layout(self)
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
                #[serde(default, skip_serializing_if = "Option::is_none")]
                #[ts(optional)]
                pub suspect_pages: Option<culprit_mssql::suspect_pages::SuspectPagesRead>,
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
                /// Single-use plans in the plan cache (SQL Server).
                pub plan_cache: Option<culprit_mssql::plan_cache::PlanCacheUse>,
                /// Query Store's tuning recommendations, forced plans and hints (SQL Server).
                pub tuning: Option<culprit_mssql::workload_advice::TuningAdvice>,
                /// Deadlocks the engine recorded in the last day (graphs on SQL Server and MySQL, a counter on Postgres).
                pub deadlocks: Option<culprit_model::deadlock::DeadlockReport>,
                /// The database's cloud metric is independent of native graph availability and retention.
                #[serde(default, skip_serializing_if = "Option::is_none")]
                #[ts(optional)]
                pub cloud_deadlock_total: Option<culprit_model::deadlock::CloudDeadlockTotal>,
                /// Constraints the optimizer can't rely on: unchecked against existing rows or switched off.
                pub constraints: Vec<culprit_model::catalog::ConstraintIssue>,
                /// Column histograms (MySQL 8, MariaDB); `None` when the engine has none or they couldn't be read.
                pub histograms: Option<Vec<culprit_model::catalog::ColumnHistogram>>,
                /// The lock escalations an earlier scan counted (SQL Server), set from the scans Culprit keeps or a previous
                /// digest: what tells escalations since then from old ones. `None` without an earlier scan to compare with.
                pub escalations_before: Option<culprit_mssql::catalog::index_operations::contention::history::EscalationBaseline>,
                /// Exact compiler counters from one earlier native read, independent of selected runtime populations.
                #[serde(skip_serializing_if = "Option::is_none")]
                #[ts(optional)]
                pub compilations_before: Option<culprit_mssql::query_store::compilation::baseline::CompilationBaseline>,
                /// Per-index lock counters read by an earlier scan of this database; absent without comparable history.
                pub contention_before: Option<culprit_mssql::catalog::index_operations::contention::history::ContentionBaseline>,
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
                // Endpoint identity captured with the scan, never borrowed from today's connection.
                #[serde(default, skip_serializing_if = "Option::is_none")]
                pub identity: Option<culprit_model::identity::DatabaseIdentity>,
                // Pre-stamped workspace redaction tokens (cleared on sharing; omitted from TypeScript).
                #[serde(default, skip_serializing_if = "culprit_model::RedactionStamps::omit_from_snapshot")]
                #[ts(skip)]
                pub redaction_stamps: Option<culprit_model::RedactionStamps>,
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
                    && snapshot_pair::validate_suspect_pages(
                        &self.server,
                        self.identity.as_ref(),
                        self.suspect_pages.as_ref(),
                    )
                    .is_ok(),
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
        pub notes: Vec<String>,
        pub taken_at: String,
        pub sessions: Vec<Session>,
        /// The sessions the engine classifies as idle inside an open transaction: holding locks and an old snapshot
        /// while running nothing. Set when the read is bound to its engine (`classify_sessions`), so nothing
        /// downstream infers it from the native `state` text.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        #[ts(as = "Option<Vec<String>>", optional)]
        pub idle_in_transaction: Vec<String>,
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
        /// Records which sessions `profile`, the engine's own classifier, calls idle in a transaction.
        pub fn classify_sessions(&mut self, profile: &culprit_model::Profile) {
            self.idle_in_transaction = self
                .sessions
                .iter()
                .filter(|session| {
                    session.activity_in(profile) == culprit_model::profile::SessionActivity::IdleInTransaction
                })
                .map(|session| session.id.clone())
                .collect();
        }

        pub fn blocking_incomplete(&self) -> bool {
            !self.notes.is_empty()
                || self.sessions.iter().any(|s| s.blocked_by.is_none() && s.waiting_on_lock == Some(true))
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
    IndexStat, LiveState, ResourceSample, SnapshotDeclaration, SnapshotDraft, TableStat, WaitStat,
};
