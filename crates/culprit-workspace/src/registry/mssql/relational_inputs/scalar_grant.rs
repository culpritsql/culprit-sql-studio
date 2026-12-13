//! The live fixture keeps the native clients. Workspace qualifies only the sealed captures and reopens them
//! after those clients retire; the report and copied receipt rows never become native reader authority.

use culprit_core::telemetry::NativeDataset;
use culprit_mssql::{
    plan_cache::definitions::MssqlRetainedPlanDefinition,
    request_work::memory::{ExecutionGrantState, RequestGrantAssociation},
};

use culprit_mssql_portable::reports::admission::GrantStatementRelationship;

use super::*;
use crate::collector::{
    analytical::test_support::{
        fixture_capture_route,
        native_capture::{Captured, OwnedCaptures},
    },
    outbox::CompletedSnapshot,
};
use culprit_model::coverage::SourceOutcome;
use culprit_model::reports::memory_participants::{MemoryParticipantMechanism, MemoryParticipantsReport};
use culprit_model::{
    NativeActivityIdentity, error::Result, error_detail::CollectionStop, limits::OperationGuard,
    plan::facts::PlanParameterComparison, time::ObservationBounds,
};
use culprit_mssql::{
    dataset::MssqlDataset, plan_cache::runtime::CachedStatementContext, plan_capture::MssqlPlan,
    resources::session_read::NativeReadSettlement,
};
use culprit_mssql_provider::{
    MssqlProvider,
    native_test_support::{
        ScalarGrantArchive, ScalarGrantComparison, ScalarGrantPoint, ScalarGrantWait, run_scalar_grant_archive,
        save_cost_receipt, scalar_grant_future_sizes,
    },
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_portable_roster::BuiltinPlanExt;
use culprit_protocol::NativeReadContext;
use culprit_read::cancellation::CollectionCancellation;
use serde_json::json;
use std::path::Path;

const CONNECTION: &str = "owned-scalar-grant";
const SAVED_ID: &str = "scalar-grant-route";
const MEMORY: SnapshotDataset = SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CurrentRequestMemory));
const ORIGINAL_SOURCE_QUERY_CAP: u32 = 9 + 9 + 12;

struct Archive {
    owner: OwnedCaptures,
    holder_point: Option<Captured>,
    waiting_point: Option<Captured>,
    plan_point: Option<Captured>,
    holder: Option<ExecutionGrantObservation>,
    waiter: Option<ExecutionGrantObservation>,
    retained: Option<RetainedSelection>,
}

struct RetainedSelection {
    position: usize,
    parameters: culprit_model::plan::facts::PlanParameterContext,
    lookup_insights: Vec<culprit_plans::insights::PlanInsight>,
}

struct MemoryPoint {
    context: NativeReadContext,
    grants: Vec<ExecutionGrantObservation>,
    report: MemoryParticipantsReport,
}

fn invalid() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

impl Archive {
    fn new() -> Result<Self> {
        Ok(Self {
            owner: OwnedCaptures::new()?,
            holder_point: None,
            waiting_point: None,
            plan_point: None,
            holder: None,
            waiter: None,
            retained: None,
        })
    }

    fn holder_point(&self) -> Result<&Captured> {
        self.holder_point.as_ref().ok_or_else(invalid)
    }
    fn waiting_point(&self) -> Result<&Captured> {
        self.waiting_point.as_ref().ok_or_else(invalid)
    }
    fn plan_point(&self) -> Result<&Captured> {
        self.plan_point.as_ref().ok_or_else(invalid)
    }

    async fn read<T: Send + 'static>(
        &self,
        capture: &Captured,
        dataset: SnapshotDataset,
        project: impl FnOnce(CompletedSnapshot) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let operation = OperationGuard::new(Duration::from_secs(30))?;
        self.owner
            .delivery()
            .with_completed_snapshot(
                CompletedCaptureLookup {
                    connection_id: SAVED_ID,
                    observation_id: &capture.manifest.capture.observation_id,
                },
                dataset,
                CompletedCaptureBudget::default(),
                operation.handle(),
                (),
                project,
            )
            .await
    }

    async fn memory(&self, capture: &Captured) -> Result<MemoryPoint> {
        self.read(capture, MEMORY, project_memory).await
    }

    async fn plan(&self, capture: &Captured, position: usize) -> Result<Plan> {
        self.read(capture, SnapshotDataset::RetainedPlans, move |original| {
            let row = original.records().get(position).ok_or_else(invalid)?;
            original.reference(position)?.validate_canonical_record(original.source(), &row.record)?;
            let definition = retained_definition(&row.record).ok_or_else(invalid)?;
            let plan =
                culprit_core::analysis::mssql_plan_capture::parse_retained_definition(definition, original.source())?;
            let proof = definition.parameter_context_proof.as_ref().ok_or_else(invalid)?;
            let context = plan.facts().parameter_context.as_ref().ok_or_else(invalid)?;
            assert_eq!(context, &proof.context);
            assert!(context.is_valid());
            let encoded = serde_json::to_string(context).unwrap();
            assert!(!encoded.contains("ParameterCompiledValue") && !encoded.contains("ParameterRuntimeValue"));
            let roster = culprit_portable_roster::builtin_roster();
            let insights = insights(&plan, &roster)?;
            assert!(insights.items.iter().filter(|item| item.rule.as_str() == "parameter-context").all(|item| {
                item.severity == culprit_model::Severity::Low && item.impact == 0.0 && item.fix_sql.is_none()
            }));
            if context.parameters.iter().all(|parameter| parameter.comparison == PlanParameterComparison::Unavailable) {
                assert!(!insights.items.iter().any(|item| item.rule.as_str() == "parameter-context"));
            }
            Ok(plan)
        })
        .await
    }
}

#[async_trait::async_trait(?Send)]
impl ScalarGrantArchive for Archive {
    fn read_receipt(
        work: culprit_mssql::resources::session_read::qualification::SourceReadMetrics,
    ) -> serde_json::Value {
        serde_json::json!(culprit_core::telemetry::ReadWorkMetrics::from(work))
    }
    async fn capture(
        &mut self,
        provider: MssqlProvider,
        point: ScalarGrantPoint,
        cancellation: &CollectionCancellation,
    ) -> Result<NativeReadSettlement> {
        let (slot, dataset) = match point {
            ScalarGrantPoint::Holder => (&mut self.holder_point, MEMORY),
            ScalarGrantPoint::Waiter => (&mut self.waiting_point, MEMORY),
            ScalarGrantPoint::RetainedPlan => (&mut self.plan_point, SnapshotDataset::RetainedPlans),
        };
        if slot.is_some() {
            return Err(invalid());
        }
        let capture = self
            .owner
            .capture_saved(
                CONNECTION,
                fixture_capture_route(SAVED_ID),
                owned_snapshot_request(dataset),
                cancellation,
                |_| OwnedSqlSource(MssqlBinding(provider)),
            )
            .await?;
        let native = capture
            .manifest
            .read_metrics
            .as_ref()
            .and_then(|metrics| metrics.native_session_work.as_ref())
            .ok_or_else(invalid)?;
        let settlement = native.settlement();
        *slot = Some(capture);
        Ok(settlement)
    }

    async fn holder(&mut self, session: &NativeActivityIdentity, directory: &Path) -> Result<u64> {
        let capture = self.holder_point()?;
        save_cost_receipt(
            directory,
            "canonical-memory-source-before-cache-recheck",
            &json!({
                "phase":"original-memory-capture-complete-before-cache-recheck",
                "manifest":capture.manifest,
                "original_records":capture.records,
                "capture_export_ms":capture.capture_export_ms,
                "cache_transition_cause_established":false,
                "native_cost_approved":false,
            }),
        )?;
        let point = self.memory(capture).await?;
        let holder = actor_grant(&point, session)?;
        require_holder_report(&point, holder);
        let demand = requested_kibibytes(holder)?;
        self.holder = Some(holder.clone());
        Ok(demand)
    }

    async fn waiter(
        &mut self,
        session: &NativeActivityIdentity,
        statement: &CachedStatementContext,
    ) -> Result<ScalarGrantWait> {
        let capture = self.waiting_point()?;
        require_consecutive(self.holder_point()?, capture)?;
        let point = self.memory(capture).await?;
        let holder = self.holder.as_ref().ok_or_else(invalid)?;
        let waiter = qualify_waiter(&point, session, statement, holder)?;
        let mut reused = session.clone();
        reused.generation = "2000-01-01T00:00:00.0000000".into();
        assert!(qualify_waiter(&point, &reused, statement, holder).is_err());
        let request = waiter.request.as_ref().unwrap();
        let mut another_statement = statement.clone();
        another_statement.identity.sql_handle = "0x01020304".into();
        assert!(!matches_native_statement(request, &another_statement));
        let demand = ScalarGrantWait {
            requested_kibibytes: requested_kibibytes(waiter)?,
            wait_ms: waiter.wait_ms.as_deref().ok_or_else(invalid)?.parse().map_err(|_| invalid())?,
        };
        self.waiter = Some(waiter.clone());
        Ok(demand)
    }

    fn waiter_captured(&self, directory: &Path) -> Result<()> {
        let point = self.waiting_point()?;
        save_cost_receipt(
            directory,
            "original-memory-before-holder-drain",
            &json!({
                "phase":"original-waiter-observed-before-intervention",
                "manifest":point.manifest,
                "original_records":point.records,
                "same_original_holder":self.holder.as_ref().ok_or_else(invalid)?,
                "original_scalar_waiter":self.waiter.as_ref().ok_or_else(invalid)?,
                "intervention_performed":false,
                "native_cost_approved":false,
            }),
        )
    }

    async fn retained_plan(&mut self, statement: &CachedStatementContext) -> Result<()> {
        let capture = self.plan_point()?;
        require_consecutive(self.waiting_point()?, capture)?;
        let key = statement.identity.key()?;
        let mut matches = capture.records.iter().enumerate().filter(|(_, row)| {
            retained_definition(&row.record)
                .is_some_and(|definition| definition.context.identity.key().is_ok_and(|candidate| candidate == key))
        });
        let (position, _) = matches.next().ok_or_else(invalid)?;
        if matches.next().is_some() {
            return Err(invalid());
        }
        let plan = self.plan(capture, position).await?;
        self.retained = Some(RetainedSelection {
            position,
            parameters: plan.facts().parameter_context.as_ref().ok_or_else(invalid)?.clone(),
            lookup_insights: lookup_insights(&plan)?,
        });
        Ok(())
    }

    fn comparison_recorded(&self, directory: &Path, comparison: ScalarGrantComparison<'_>) -> Result<()> {
        let retained = self.plan_point()?;
        let waiter = self.waiter.as_ref().ok_or_else(invalid)?;
        save_cost_receipt(
            directory,
            "completed-original-and-counterpart",
            &json!({
                "phase":"both-original-responses-complete-before-comparison",
                "retained_manifest":retained.manifest,
                "original_retained_records":retained.records,
                "original_plan":redacted(comparison.original)?,
                "counterpart_plan":redacted(comparison.counterpart)?,
                "original_controller_window_ms":comparison.controller_window.as_secs_f64()*1000.0,
                "original_sampled_wait_ms":waiter.wait_ms,
                "controller_window_includes_metadata_and_is_only_an_elapsed_upper_bound":true,
                "native_cost_approved":false,
            }),
        )
    }

    async fn verify_waiter(&mut self) -> Result<()> {
        self.owner.verify_retained(self.waiting_point.as_ref().ok_or_else(invalid)?).await
    }

    async fn replay(&mut self, directory: &Path, comparison: ScalarGrantComparison<'_>) -> Result<()> {
        for capture in [&self.holder_point, &self.waiting_point, &self.plan_point] {
            self.owner.verify_retained(capture.as_ref().ok_or_else(invalid)?).await?;
        }
        let retained = self.retained.as_ref().ok_or_else(invalid)?;
        let plan = self.plan(self.plan_point()?, retained.position).await?;
        assert_eq!(plan.facts().parameter_context.as_ref(), Some(&retained.parameters));
        assert_eq!(
            serde_json::to_value(lookup_insights(&plan)?).unwrap(),
            serde_json::to_value(&retained.lookup_insights).unwrap()
        );
        assert_eq!(
            culprit_mssql_portable::plan::runtime_input_relation(
                (plan.portable(), plan.mssql_facts()),
                (comparison.counterpart.portable(), comparison.counterpart.native()),
            ),
            culprit_model::plan::NativeRuntimeInputRelation::Unavailable,
        );
        let holder = self.holder.as_ref().ok_or_else(invalid)?;
        let waiting = self.memory(self.waiting_point()?).await?;
        let actor = &self.waiter.as_ref().ok_or_else(invalid)?.request.as_ref().ok_or_else(invalid)?.key.session;
        qualify_waiter(&waiting, actor, comparison.statement, holder)?;

        let captures = [self.holder_point()?, self.waiting_point()?, self.plan_point()?];
        let source_queries = captures.iter().map(|capture| capture.manifest.source_queries).sum::<u32>();
        assert!(source_queries <= ORIGINAL_SOURCE_QUERY_CAP);
        save_cost_receipt(
            directory,
            "original-scalar-grant-pressure",
            &json!({
                "successful":true,
                "captures":captures.iter().map(|capture| &capture.manifest).collect::<Vec<_>>(),
                "original_holder_point_records":self.holder_point()?.records,
                "original_memory_records":self.waiting_point()?.records,
                "original_retained_records":self.plan_point()?.records,
                "original_waiter":self.waiter.as_ref().ok_or_else(invalid)?,
                "original_holder":holder,
                "original_memory_report":waiting.report,
                "original_plan":redacted(comparison.original)?,
                "counterpart_plan":redacted(comparison.counterpart)?,
                "same_complete_runtime_input_tuple":true,
                "same_cached_statement_incarnation":true,
                "same_result_and_own_access_work":true,
                "native_admission_delay_decreased":true,
                "native_original_grant_wait_ms":comparison.original.facts().memory_grant_wait_ms,
                "native_counterpart_grant_wait_ms":comparison.counterpart.facts().memory_grant_wait_ms,
                "retained_source_grant_wait_ms":plan.facts().memory_grant_wait_ms,
                "original_controller_window_ms":comparison.controller_window.as_secs_f64()*1000.0,
                "controller_window_includes_metadata_and_is_only_an_elapsed_upper_bound":true,
                "source_queries":source_queries,
                "canonical_source_dispatch_cap":ORIGINAL_SOURCE_QUERY_CAP,
                "fixture_holder_observation_limit":1,
                "canonical_source_captures":3,
                "holder_interventions":1,
                "separately_paid_scalar_fixture_dispatch_caps": {
                    "probe_preparation_including_own_session_setup":9,
                    "same_client_native_resource_route":1,
                    "three_original_actual_capture_commands_each_three_dispatches":9,
                    "cache_metadata_and_bindings":10,
                    "metadata_reader_session_setups":3,
                    "two_module_selections_with_conditional_same_caller_exact_checks":6,
                    "pre_execution_conditional_predicate_diagnostic_dispatch_cap":2,
                    "post_execution_conditional_module_diagnostic_dispatch_cap":2,
                    "cache_transition_reader_session_setups":2,
                    "live_and_closed_original_actor_verifiers_including_session_setups":6,
                    "total":50,
                },
                "existing_grant_fixture_work_separate_from_canonical_sources":true,
                "held_holder_point_preparation_and_observer_work":"none; all original source reads use the same canonical capture owner",
                "source_session_setup_is_separate_from_manifest_source_queries":true,
                "changed_sql_input_plan_statistics_or_forcing":false,
                "elapsed_difference_attributed_to_parameter_or_grant":false,
                "native_cost_approved":false,
            }),
        )
    }
}

fn retained_definition(row: &TelemetryRecord) -> Option<&MssqlRetainedPlanDefinition> {
    let TelemetryRecord::ObjectDefinition(record) = row else { return None };
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlRetainedPlan(definition),
    )) = &record.fact
    else {
        return None;
    };
    Some(definition)
}

fn insights(plan: &Plan, roster: &culprit_model::Roster) -> Result<culprit_plans::insights::PlanInsights> {
    let view = culprit_core::engines::PlanView::resolve(plan, roster)?;
    culprit_core::analysis::plan_presentation::insights_in(
        culprit_core::analysis::plan_presentation::PlanInput::from_view(view),
    )
}

fn lookup_insights(plan: &Plan) -> Result<Vec<culprit_plans::insights::PlanInsight>> {
    let roster = culprit_portable_roster::builtin_roster();
    Ok(insights(plan, &roster)?.items.into_iter().filter(|item| item.rule.as_str() == "key-lookups").collect())
}

fn redacted(plan: &MssqlPlan) -> Result<MssqlPlan> {
    culprit_plans::redact_plan_in(plan, culprit_mssql::plan_capture::scope())
}

fn require_consecutive(earlier: &Captured, later: &Captured) -> Result<()> {
    let earlier = earlier.source()?.snapshot_read_context()?;
    let later = later.source()?.snapshot_read_context()?;
    assert_eq!(earlier.target, later.target);
    assert_eq!(earlier.partition, later.partition);
    assert!(ObservationBounds::new(&earlier.observed_until, &later.observed_from).is_some());
    Ok(())
}

fn project_memory(original: CompletedSnapshot) -> Result<MemoryPoint> {
    let source = original.source();
    let context = source.snapshot_read_context()?;
    let [coverage] = source.observation.snapshot().ok_or_else(invalid)?.sources.as_slice() else {
        return Err(invalid());
    };
    let outcome = SourceOutcome {
        source: culprit_model::SourceId::parse(&coverage.source).map_err(|_| invalid())?,
        state: coverage.state,
        reason: None,
    };
    let grants = original
        .records()
        .iter()
        .enumerate()
        .map(|(index, row)| {
            original.reference(index)?.validate_canonical_record(source, &row.record)?;
            let TelemetryRecord::Operational(culprit_core::Observation {
                body:
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::ExecutionGrant(grant),
                    )),
                ..
            }) = &row.record
            else {
                return Err(invalid());
            };
            Ok(grant.as_ref().clone())
        })
        .collect::<Result<Vec<_>>>()?;
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&source.target.engine())?;
    let observations = grants.iter().collect::<Vec<_>>();
    let report = culprit_core::analysis::request_memory::explain_in(
        culprit_core::analysis::request_memory::RequestMemoryEvidence {
            context: &context,
            observations: &observations,
        },
        Some(&outcome),
        culprit_model::engine_access::EngineAccess::admitted(owner),
    )?;
    Ok(MemoryPoint { context, grants, report })
}

fn actor_grant<'a>(point: &'a MemoryPoint, actor: &NativeActivityIdentity) -> Result<&'a ExecutionGrantObservation> {
    let mut matching =
        point.grants.iter().filter(|grant| grant.request.as_ref().is_some_and(|request| &request.key.session == actor));
    let grant = matching.next().ok_or_else(invalid)?;
    if matching.next().is_some() {
        return Err(invalid());
    }
    Ok(grant)
}

fn requested_kibibytes(grant: &ExecutionGrantObservation) -> Result<u64> {
    grant.requested_kibibytes.as_deref().ok_or_else(invalid)?.parse().map_err(|_| invalid())
}

fn require_holder_report(point: &MemoryPoint, holder: &ExecutionGrantObservation) {
    assert!(point.report.entries.iter().any(|entry| entry.observation_identity == holder.identity
        && entry.mechanism == Some(MemoryParticipantMechanism::ReservationDuringClientOutputWait)));
}

fn qualify_waiter<'a>(
    point: &'a MemoryPoint,
    actor: &NativeActivityIdentity,
    statement: &CachedStatementContext,
    original_holder: &ExecutionGrantObservation,
) -> Result<&'a ExecutionGrantObservation> {
    let waiter = actor_grant(point, actor)?;
    let request = waiter.request.as_ref().unwrap();
    assert!(request.key.request.is_some());
    assert_eq!(waiter.request_association, RequestGrantAssociation::GenerationChecked);
    assert_eq!(waiter.statement_relationship, GrantStatementRelationship::ObservedCurrentStatement);
    assert_eq!(waiter.state, ExecutionGrantState::Waiting);
    assert!(waiter.wait_ms.as_deref().is_some_and(|value| value.parse::<u64>().is_ok_and(|value| value > 0)));
    assert!(matches!(waiter.granted_kibibytes.as_deref(), None | Some("0")));
    assert!(matches_native_statement(request, statement));
    let mut held = point.grants.iter().filter(|row| row.identity == original_holder.identity);
    let holder = held.next().ok_or_else(invalid)?;
    if held.next().is_some() {
        return Err(invalid());
    }
    assert_eq!(holder.request.as_ref().unwrap().key, original_holder.request.as_ref().unwrap().key);
    assert_eq!(holder.resource, original_holder.resource);
    assert!(holder.shares_admission_resource(waiter, &point.context.target.database().ok_or_else(invalid)?.database));
    require_holder_report(point, holder);
    assert!(point.report.entries.iter().any(|entry| entry.observation_identity == waiter.identity
        && entry.qualified_request.as_ref() == Some(&request.key)
        && entry.grant_admission == waiter.resource));
    Ok(waiter)
}

fn matches_native_statement(request: &ActivityObservation, statement: &CachedStatementContext) -> bool {
    request.is_valid()
        && request
            .statement_identity
            .as_ref()
            .zip(request.query_hash.as_deref())
            .is_some_and(|(identity, hash)| statement.matches_activity_statement(identity, hash))
}

#[tokio::test]
#[ignore = "requires nonce-owned loopback SQL Server and a fresh receipt directory; same native scalar and holder until pre-release report qualification"]
async fn original_scalar_grant_queue_and_unchanged_work_survive_holder_release_and_retained_recovery() {
    run_scalar_grant_archive(Box::new(Archive::new().unwrap())).await;
}

#[test]
fn the_live_scalar_grant_future_keeps_the_archive_out_of_its_inline_frame() {
    fn check<F: std::future::Future>(_: impl FnOnce(Box<Archive>) -> F) {
        const MAX_INLINE_BYTES: usize = 4096;
        assert!(std::mem::size_of::<F>() <= MAX_INLINE_BYTES);
    }
    check(run_scalar_grant_archive);
    for (phase, (future, response)) in
        ["episode", "waiter observation", "holder release"].into_iter().zip(scalar_grant_future_sizes::<Archive>())
    {
        assert!(future <= 4096 && response <= 4096, "{phase} inlines {future} bytes and returns {response} bytes");
    }
}

#[tokio::test]
async fn sealed_grant_memory_report_withholds_holder_authority_when_source_owner_is_missing() {
    use crate::capture_fixtures::grant_output::{GrantOutputCase, grant_output_evidence};

    for (case, qualified) in [(GrantOutputCase::Qualified, true), (GrantOutputCase::UnknownOwner, false)] {
        let (source, rows) = grant_output_evidence(case);
        let fixture = LocalCaptureFixture::snapshot(source, rows).await;
        let operation = OperationGuard::new(Duration::from_secs(30)).unwrap();
        let point = fixture
            .outbox
            .as_ref()
            .unwrap()
            .delivery()
            .with_completed_snapshot(
                CompletedCaptureLookup {
                    connection_id: "local-evidence",
                    observation_id: &fixture.manifest.capture.observation_id,
                },
                MEMORY,
                CompletedCaptureBudget::default(),
                operation.handle(),
                (),
                project_memory,
            )
            .await
            .unwrap();
        assert_eq!(point.context.has_qualified_local_owner(), qualified);
        assert!(point.grants.iter().any(|grant| grant.state == ExecutionGrantState::Granted));
        assert_eq!(
            point.report.entries.iter().any(|entry| {
                entry.mechanism == Some(MemoryParticipantMechanism::ReservationDuringClientOutputWait)
            }),
            qualified
        );
    }
}
