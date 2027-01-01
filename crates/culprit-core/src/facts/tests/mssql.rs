//! SQL Server native facts and helpers used by Core's unit tests.

use crate::{
    IndexStat, NativeIndexFacts, ObservationBody, SnapshotDraft,
    facts::EngineFact,
    telemetry::{
        mssql::{MssqlReadableSecondaryRecoveryPoint, TaskSpaceObservation},
        *,
    },
};
use culprit_model::identity::ScanReference;
use culprit_mssql::dataset::MssqlDataset;
use culprit_mssql::{
    catalog::{
        index_operations::contention::{
            IndexContention,
            history::{ContentionBaseline, EscalationBaseline, IndexPopulation},
        },
        projection::MssqlIndexExt,
    },
    columnstore_rowgroups::MssqlColumnstoreTarget,
    operations::full_text_populations::MssqlFullTextPopulationTarget,
    request_work::{
        compiler::focus::ActivityCompilationAdmissionFocusResult, memory::focused::ActivityRequestMemoryFocusResult,
        page_waits::focus::ActivityWaitFocusResult,
    },
    resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE,
    snapshot_facts::MssqlSnapshotFacts,
    suspect_pages::SuspectPagesRead,
};
use culprit_mssql_portable::{plan::MssqlObjectIdentity, reports::page_holders::AskedRequests};
use culprit_protocol::{DiagnosticCaptureRef, NativeReadContext};

pub(crate) type MssqlFact =
    culprit_mssql::facts::MssqlFact<ActivityObservation, CollectionDescription, crate::Observation>;

pub(crate) struct IndexBaselines {
    pub contention: Option<ContentionBaseline>,
    pub escalations: Option<EscalationBaseline>,
    pub unchanged_locks: bool,
    pub unchanged_escalations: bool,
}

impl SnapshotDraft {
    pub(crate) fn mssql(&self) -> Option<&MssqlSnapshotFacts> {
        self.own()
    }

    pub(crate) fn mssql_mut(&mut self) -> Option<&mut MssqlSnapshotFacts> {
        self.own_mut()
    }

    pub(crate) fn mssql_suspect_pages(&self) -> Option<&SuspectPagesRead> {
        self.mssql()?.suspect_pages.as_ref()
    }

    pub(crate) fn index_counters(&self) -> IndexPopulation<'_> {
        let reference =
            if self.identity_names_this_database() { self.into() } else { ScanReference::dated(&self.taken_at) };
        IndexPopulation::from_scan(reference, self.indexes.iter().map(|index| (&index.base, index.contention())))
    }

    pub(crate) fn index_baselines_from(&self, previous: &Self) -> IndexBaselines {
        let (later, earlier) = (self.index_counters(), previous.index_counters());
        IndexBaselines {
            contention: later.locks_from(&earlier),
            escalations: later.escalations_from(&earlier),
            unchanged_locks: later.locks_since(&earlier).unchanged,
            unchanged_escalations: later.escalations_since(&earlier).unchanged,
        }
    }
}

impl IndexStat {
    pub(crate) fn mssql(&self) -> Option<&MssqlIndexExt> {
        self.own()
    }

    pub(crate) fn mssql_mut(&mut self) -> Option<&mut MssqlIndexExt> {
        self.own_mut()
    }

    pub(crate) fn contention(&self) -> Option<&IndexContention> {
        self.mssql()?.contention.as_ref()
    }

    pub(crate) fn contention_mut(&mut self) -> Option<&mut IndexContention> {
        self.mssql_mut()?.contention.as_mut()
    }
}

impl From<IndexContention> for NativeIndexFacts {
    fn from(contention: IndexContention) -> Self {
        MssqlIndexExt { contention: Some(contention), ..Default::default() }.into()
    }
}

pub(crate) fn bind_plan(
    plan: culprit_model::plan::PlanWire<culprit_mssql_portable::plan::MssqlPlanFacts>,
) -> culprit_model::error::Result<culprit_portable_roster::BuiltinPlan> {
    if plan.engine_id() != &culprit_mssql_portable::ID {
        return Err(culprit_model::EngineRefusal::InvalidSource.into());
    }
    culprit_portable_roster::lift_plan(plan)
}

pub(crate) mod plan_capture {
    use super::bind_plan;
    use crate::telemetry::CollectionDescription;
    use culprit_model::Result;
    use culprit_mssql::plan_cache::definitions::{MssqlCachedDefinition, MssqlRetainedPlanDefinition};
    use culprit_mssql_portable::plan;
    use culprit_portable_roster::BuiltinPlan;

    pub(crate) fn parse(xml: &str) -> Result<BuiltinPlan> {
        bind_plan(culprit_mssql::plan_capture::finish(plan::parse(xml)?)?)
    }

    pub(crate) fn parse_native_statement(xml: &str, query_hash: Option<&str>) -> Result<BuiltinPlan> {
        bind_plan(culprit_mssql::plan_capture::finish(plan::parse_native_statement(xml, query_hash)?)?)
    }

    pub(crate) fn parse_cached_definition(
        definition: &MssqlCachedDefinition,
        source: &CollectionDescription,
    ) -> Result<BuiltinPlan> {
        bind_plan(culprit_mssql::plan_capture::parse_cached_definition_plan(definition, source)?)
    }

    pub(crate) fn parse_retained_definition(
        definition: &MssqlRetainedPlanDefinition,
        source: &CollectionDescription,
    ) -> Result<BuiltinPlan> {
        bind_plan(culprit_mssql::plan_capture::parse_retained_definition_plan(definition, source)?)
    }
}

pub(crate) fn focused_request_memory(
    snapshot: StateSnapshotDescription,
    result: impl Into<Box<ActivityRequestMemoryFocusResult<ActivityObservation>>>,
) -> SourceObservation {
    SourceObservation::engine_snapshot(snapshot, MssqlFact::FocusedRequestMemoryScope { result: result.into() })
}

impl CollectionDescription {
    pub(crate) fn focused_request_memory_result(
        &self,
    ) -> Option<(&StateSnapshotDescription, &ActivityRequestMemoryFocusResult<ActivityObservation>)> {
        match &self.observation {
            SourceObservation::Snapshot {
                snapshot,
                header: None,
                scope: Some(EngineFact::Mssql(MssqlFact::FocusedRequestMemoryScope { result })),
            } => Some((snapshot, result)),
            _ => None,
        }
    }

    fn investigation_snapshot(&self) -> Option<&MssqlFact> {
        match &self.observation {
            SourceObservation::Snapshot { header: None, scope: Some(EngineFact::Mssql(fact)), .. } => Some(fact),
            _ => None,
        }
    }

    pub(crate) fn focused_page_wait(&self) -> Option<&ActivityWaitFocusResult<ActivityObservation>> {
        let fact = self.investigation_snapshot()?;
        let result = fact.page_wait_focus_result()?;
        fact.snapshot_scope_covers_request(self.observation.snapshot()?).then_some(result)
    }

    pub(crate) fn focused_compilation_admission(
        &self,
    ) -> Option<&ActivityCompilationAdmissionFocusResult<ActivityObservation>> {
        match self.investigation_snapshot()? {
            MssqlFact::FocusedCompilationAdmissionScope { result } => Some(result),
            _ => None,
        }
    }
}

impl ObservationBody {
    pub(crate) fn task_allocation(&self) -> Option<&TaskSpaceObservation> {
        let Self::Engine(EngineFact::Mssql(MssqlFact::TaskSpace(point))) = self else { return None };
        Some(point)
    }
}

impl From<culprit_mssql::query_store::fragment::QueryStoreFragment> for TelemetryRecord {
    fn from(fragment: culprit_mssql::query_store::fragment::QueryStoreFragment) -> Self {
        use culprit_mssql::query_store::fragment::QueryStoreFragment;
        match fragment {
            QueryStoreFragment::QueryRuntime(row) => Self::QueryRuntime(row),
            QueryStoreFragment::QueryWaits(row) => Self::QueryWaits(row),
        }
    }
}

impl From<culprit_mssql::native_failures::extended_events::MssqlExtendedEventsSnapshot> for EngineFact {
    fn from(snapshot: culprit_mssql::native_failures::extended_events::MssqlExtendedEventsSnapshot) -> Self {
        MssqlFact::ExtendedEvents(Box::new(snapshot)).into()
    }
}

impl From<MssqlReadableSecondaryRecoveryPoint> for EngineFact {
    fn from(point: MssqlReadableSecondaryRecoveryPoint) -> Self {
        MssqlFact::ReadableSecondaryRecovery(Box::new(point.into())).into()
    }
}

pub(crate) fn table_memory_selection(target: impl Into<Box<MssqlObjectIdentity>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TableMemory)),
        MssqlFact::TableMemorySelection(target.into()),
    )
}

pub(crate) fn columnstore_rowgroups_selection(target: impl Into<Box<MssqlColumnstoreTarget>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ColumnstoreRowgroups)),
        MssqlFact::ColumnstoreRowgroupsSelection(target.into()),
    )
}

pub(crate) fn full_text_populations_selection(
    target: impl Into<Box<MssqlFullTextPopulationTarget>>,
) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::FullTextPopulations)),
        MssqlFact::FullTextPopulationsSelection(target.into()),
    )
}

pub(crate) fn page_wait_tasks_selection(
    activity: DiagnosticCaptureRef,
    original_context: impl Into<Box<NativeReadContext>>,
    original_requests: AskedRequests,
) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
        MssqlFact::PageWaitTasksSelection { activity, original_context: original_context.into(), original_requests },
    )
}

pub(crate) fn page_task_holders_selection(focus: impl Into<Box<PageTaskHolderFocus>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageTaskHolders)),
        MssqlFact::PageTaskHoldersSelection(focus.into()),
    )
}

pub(crate) fn resource_pool_settings_selection() -> CollectionSelection {
    CollectionSelection::source_snapshot(SnapshotDataset::Settings, MSSQL_POOL_SETTINGS_SOURCE)
}

pub(crate) const fn resource_pool_settings_selector() -> RecipeSelector {
    RecipeSelector::source(TelemetryCollection::Snapshot(SnapshotDataset::Settings), MSSQL_POOL_SETTINGS_SOURCE)
}

mod reader_work {
    use crate::telemetry::ReadWorkMetrics;
    use culprit_model::{
        DatabaseIdentity, NativeActivityIdentity,
        plan::{DefinitionPayload, digest},
    };
    use culprit_mssql::resources::session_read::{
        MssqlSessionReadInterval, MssqlSessionReadPoint, MssqlSessionReadWork, NativeReadSettlement,
        NativeReadWorkIssue,
        qualification::{Phase, Qualification, SourceReadMetrics},
    };
    use culprit_protocol::read_metrics::ClientReadMetrics;
    use culprit_protocol::{CollectionBudget, NativeReadContext, ReadQueryMetrics, SourcePartition};

    fn interval(session_id: &str, final_ordinal: u32) -> MssqlSessionReadInterval {
        let database = DatabaseIdentity::server(
            culprit_mssql::ID,
            "sample",
            "fixture.invalid",
            1433,
            Some("db-incarnation".into()),
        );
        MssqlSessionReadInterval {
            context: NativeReadContext {
                target: database.into(),
                partition: SourcePartition::Target,
                database_writable: Some(true),
                observed_from: "2020-01-01T06:00:00Z".into(),
                observed_until: "2020-01-01T06:00:01Z".into(),
            },
            session: NativeActivityIdentity { id: session_id.into(), generation: "2020-01-01T05:00:00".into() },
            reader_generation: "1".into(),
            initial: MssqlSessionReadPoint {
                query_ordinal: 0,
                cpu_ms: Some(culprit_model::Counter::new(10)),
                reads: Some(culprit_model::Counter::new(20)),
                logical_reads: Some(culprit_model::Counter::new(30)),
                dirty_marks: Some(culprit_model::Counter::new(0)),
                memory_pages: Some(culprit_model::Counter::new(2)),
            },
            latest: Some(MssqlSessionReadPoint {
                query_ordinal: final_ordinal,
                cpu_ms: Some(culprit_model::Counter::new(12)),
                reads: Some(culprit_model::Counter::new(24)),
                logical_reads: Some(culprit_model::Counter::new(40)),
                dirty_marks: Some(culprit_model::Counter::new(0)),
                memory_pages: Some(culprit_model::Counter::new(2)),
            }),
        }
    }

    #[test]
    fn captured_read_serializes_identically_to_bound_core_read_work() {
        let unqualified = SourceReadMetrics::unqualified(
            ClientReadMetrics::default(),
            Some(MssqlSessionReadWork {
                qualification_work: None,
                settlement: NativeReadSettlement::Unconfirmed,
                issue: Some(NativeReadWorkIssue::NativeScopeUnqualified),
                interval: None,
            }),
        );
        let bound_unqualified = ReadWorkMetrics::from(unqualified.clone());
        assert_eq!(serde_json::to_value(&unqualified).unwrap(), serde_json::to_value(&bound_unqualified).unwrap());

        let qualified = SourceReadMetrics {
            client: ClientReadMetrics::default(),
            session: Some(MssqlSessionReadWork {
                qualification_work: Some(Box::new(Qualification {
                    aggregate_budget: CollectionBudget::default(),
                    preparation: Phase {
                        queries: 2,
                        client: ClientReadMetrics::default(),
                        session: Some(MssqlSessionReadWork {
                            qualification_work: None,
                            settlement: NativeReadSettlement::Quiescent,
                            issue: None,
                            interval: Some(Box::new(interval("51", 2))),
                        }),
                        session_setup: ClientReadMetrics::default(),
                    },
                    observer: Phase {
                        queries: 1,
                        client: ClientReadMetrics::default(),
                        session: Some(MssqlSessionReadWork {
                            qualification_work: None,
                            settlement: NativeReadSettlement::Quiescent,
                            issue: None,
                            interval: Some(Box::new(interval("52", 1))),
                        }),
                        session_setup: ClientReadMetrics::default(),
                    },
                })),
                settlement: NativeReadSettlement::Quiescent,
                issue: None,
                interval: Some(Box::new(interval("51", 3))),
            }),
        };
        let bound_qualified = ReadWorkMetrics::from(qualified.clone());
        assert_eq!(serde_json::to_value(&qualified).unwrap(), serde_json::to_value(&bound_qualified).unwrap());
    }

    #[test]
    fn bind_reader_work_preserves_settlement_and_restricts_statement_previews_in_summary() {
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        let owner = crate::test_support::engine(&roster, &culprit_portable_roster::engine_ids::MSSQL);
        let metric = ReadQueryMetrics {
            template_id: digest(b"SELECT @P1 AS label"),
            statement: DefinitionPayload::sql_with_grammar("SELECT @P1 AS label", owner.grammar()),
            completed_tasks: 2,
            failures: 0,
            timeouts: 0,
            cancellations: 0,
            unconfirmed_cancellations: 0,
            stop_causes: vec![],
            rows_decoded: culprit_model::Counter::new(2),
            charged_value_bytes: culprit_model::Counter::new(32),
            client_elapsed_ms: 1.5,
            slowest: None,
        };
        let settled = ReadWorkMetrics::from(SourceReadMetrics {
            client: ClientReadMetrics { templates: vec![metric.clone()], ..Default::default() },
            session: None,
        });
        assert!(settled.is_valid());
        assert!(!settled.has_unconfirmed_work());
        let summary = settled.summary(None).unwrap();
        let summary_json = serde_json::to_value(&summary).unwrap();
        assert_eq!(summary_json["templates"].as_array().unwrap().len(), 1);
        assert_eq!(summary_json["templates"][0]["statement"]["state"], "unavailable");
        assert!(!serde_json::to_string(&summary).unwrap().contains("SELECT @P1 AS label"));

        let unconfirmed_session = ReadWorkMetrics::from(SourceReadMetrics {
            client: ClientReadMetrics { templates: vec![metric], ..Default::default() },
            session: Some(MssqlSessionReadWork {
                qualification_work: None,
                settlement: NativeReadSettlement::Unconfirmed,
                issue: Some(NativeReadWorkIssue::MissingFinalObservation),
                interval: None,
            }),
        });
        assert!(unconfirmed_session.is_valid());
        assert!(unconfirmed_session.has_unconfirmed_work());
    }
}
