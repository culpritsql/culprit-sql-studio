//! The native PSP fixture supplies its exact measured populations and two selected cache incarnations.
//! Workspace owns Check Kit composition, canonical files, and reopening after the native actor is retired.

use culprit_mssql::plan_cache::definitions::MssqlRetainedPlanDefinition;

use culprit_model::{error::Result, limits::OperationGuard, plan::DefinitionPayload};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::DiagnosticEvidenceRef;

use super::*;
use crate::collector::analytical::test_support::{
    fixture_capture_route,
    native_capture::{Captured, OwnedCaptures},
};
use culprit_core::{SnapshotDraft as Snapshot, coverage::CoverageExt as _};
use culprit_model::error_detail::OutboxProblem;
use culprit_model::{Environment, ServerInfo};
use culprit_mssql_provider::{
    MssqlProvider,
    native_test_support::{PspAcceptanceHost, PspPopulations, PspVariant, run_psp_acceptance},
};
use culprit_read::cancellation::CollectionCancellation;

const CONNECTION: &str = "owned-psp-native";
const SAVED_ID: &str = "psp-route";

#[derive(Clone)]
struct SelectedVariant {
    position: usize,
    reference: DiagnosticEvidenceRef,
    variant: PspVariant,
    parameters: culprit_model::plan::facts::PlanParameterContext,
}

struct RetainedVariants {
    owner: OwnedCaptures,
    capture: Captured,
    selected: Vec<SelectedVariant>,
}

#[derive(Default)]
struct Host {
    retained: Option<Box<RetainedVariants>>,
}

#[async_trait::async_trait(?Send)]
impl PspAcceptanceHost for Host {
    fn populations(&mut self, evidence: Box<PspPopulations>) {
        let PspPopulations { server, identity, workload, waits, coverage, children } = *evidence;
        let mut snapshot = snapshot(server, workload);
        snapshot.bind_identity(identity);
        snapshot.waits = waits.into_iter().map(Into::into).collect();
        coverage.append_to(&mut snapshot);

        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::MSSQL]).unwrap();
        let engines = culprit_core::check::CheckEngines::Admitted(&roster);
        let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let check = culprit_core::analysis::all()
            .into_iter()
            .find(|check| check.info_in(engines).id == "parameter-sensitive")
            .unwrap();
        assert!(
            check
                .run_in(&snapshot, culprit_model::engine_access::EngineAccess::admitted(owner), engines.plans())
                .unwrap()
                .iter()
                .all(|finding| finding.queries.iter().all(|query| !children.contains(&query.id))),
            "healthy native children are not a plan-switch regression"
        );
    }

    async fn archive(
        &mut self,
        provider: MssqlProvider,
        variants: [PspVariant; 2],
        cancellation: &CollectionCancellation,
    ) {
        let mut owner = OwnedCaptures::new().unwrap();
        let capture = owner
            .capture_saved(
                CONNECTION,
                fixture_capture_route(SAVED_ID),
                owned_snapshot_request(SnapshotDataset::RetainedPlans),
                cancellation,
                |_| OwnedSqlSource(MssqlBinding(provider)),
            )
            .await
            .unwrap();
        let selected = variants.into_iter().map(|variant| select(&capture, variant)).collect();
        let witness = RetainedVariants { owner, capture, selected };
        witness.check_replay().await;
        let original = witness.capture.capture_ref().unwrap();
        eprintln!(
            "owned PSP original observation={} manifest_sha256={} source_scope_id={} variants={}",
            original.capture.observation_id,
            original.manifest_sha256,
            original.source_scope_id,
            witness.selected.len(),
        );
        self.retained = Some(Box::new(witness));
    }

    async fn replay(&mut self) {
        let witness = self.retained.as_mut().expect("native variants were archived before actor retirement");
        witness.owner.verify_retained(&witness.capture).await.unwrap();
        witness.check_replay().await;
    }
}

fn select(capture: &Captured, variant: PspVariant) -> SelectedVariant {
    let key = variant.identity.key().unwrap();
    let mut positions = capture.records.iter().enumerate().filter(|(_, row)| {
        definition(&row.record).is_some_and(|definition| {
            definition.context.database_id == variant.database_id && definition.context.identity.key().unwrap() == key
        })
    });
    let (position, row) = positions.next().expect("each native variant has one retained original");
    assert!(positions.next().is_none(), "multiple retained originals cannot qualify the same variant");
    let source = capture.source().unwrap();
    let reference = capture.reference(position).unwrap();
    reference.validate_canonical_record(source, &row.record).unwrap();
    let plan = explain(source, &row.record, &variant);
    let parameters = plan.facts().parameter_context.as_ref().unwrap().clone();
    SelectedVariant { position, reference, variant, parameters }
}

impl RetainedVariants {
    async fn check_replay(&self) {
        let delivery = self.owner.delivery();
        let operation = OperationGuard::new(Duration::from_secs(30)).unwrap();
        let lookup = CompletedCaptureLookup {
            connection_id: SAVED_ID,
            observation_id: &self.capture.manifest.capture.observation_id,
        };
        let hidden = delivery
            .with_completed_snapshot(
                CompletedCaptureLookup { connection_id: CONNECTION, ..lookup },
                SnapshotDataset::RetainedPlans,
                CompletedCaptureBudget::default(),
                operation.handle(),
                (),
                |_| -> Result<()> { panic!("a display alias has no authority to open the saved capture") },
            )
            .await
            .unwrap_err();
        assert_eq!(hidden.detail, OutboxProblem::MissingCapture.error().detail);
        let selected = self.selected.clone();
        delivery
            .with_completed_snapshot(
                lookup,
                SnapshotDataset::RetainedPlans,
                CompletedCaptureBudget::default(),
                operation.handle(),
                (),
                move |original| {
                    let roster = culprit_portable_roster::builtin_roster();
                    for selected in selected {
                        let row = &original.records()[selected.position];
                        let reference = original.reference(selected.position)?;
                        assert_eq!(reference, selected.reference);
                        reference.validate_canonical_record(original.source(), &row.record)?;
                        let plan = explain(original.source(), &row.record, &selected.variant);
                        assert_eq!(plan.facts().parameter_context.as_ref(), Some(&selected.parameters));
                        let input = culprit_core::analysis::plan_presentation::PlanInput::from_view(
                            culprit_core::engines::PlanView::resolve(&plan, &roster)?,
                        );
                        let insights = culprit_core::analysis::plan_presentation::insights_in(input)?;
                        assert!(insights.items.iter().filter(|item| item.rule.as_str() == "parameter-context").all(
                            |item| {
                                item.severity == culprit_model::Severity::Low
                                    && item.impact == 0.0
                                    && item.fix_sql.is_none()
                            }
                        ));
                    }
                    Ok(())
                },
            )
            .await
            .unwrap();
    }
}

fn definition(row: &TelemetryRecord) -> Option<&MssqlRetainedPlanDefinition> {
    let TelemetryRecord::ObjectDefinition(record) = row else { return None };
    match &record.fact {
        ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlRetainedPlan(definition),
        )) => Some(definition.as_ref()),
        _ => None,
    }
}

fn explain(source: &CollectionDescription, row: &TelemetryRecord, variant: &PspVariant) -> Plan {
    let definition = definition(row).expect("retained native definition");
    assert_eq!(definition.context.database_id, variant.database_id);
    assert_eq!(definition.context.identity.key().unwrap(), variant.identity.key().unwrap());
    assert!(definition.parameter_context_proof.is_some());
    let DefinitionPayload::Available { text: xml, .. } = &definition.batch_plan.payload else {
        panic!("original native variant XML is unavailable")
    };
    assert!(variant.matches_original_plan(xml));
    let plan = culprit_core::analysis::mssql_plan_capture::parse_retained_definition(definition, source).unwrap();
    let context = plan.facts().parameter_context.as_ref().unwrap();
    assert!(context.is_valid());
    let encoded = serde_json::to_string(context).unwrap();
    assert!(!encoded.contains("ParameterCompiledValue") && !encoded.contains("ParameterRuntimeValue"));
    plan
}

#[tokio::test]
#[ignore = "requires SQL2022 nonce-owned loopback fixture; exact variants,100application calls and2owned controls; no production replay/cost qualification"]
async fn owned_healthy_psp_variants_preserve_semantics_native_populations_and_original_retained_proofs() {
    run_psp_acceptance(Host::default()).await;
}

#[test]
fn psp_host_retains_the_archive_without_inlining_native_row_data() {
    const MAX_INLINE_BYTES: usize = 4096;
    assert!(std::mem::size_of::<Captured>() <= MAX_INLINE_BYTES);
    assert!(std::mem::size_of::<Host>() <= MAX_INLINE_BYTES);
    fn assert_capture_future<F: std::future::Future>(
        _capture: impl FnOnce(&'static mut OwnedCaptures, &'static CollectionCancellation) -> F,
    ) {
        assert!(std::mem::size_of::<F>() <= MAX_INLINE_BYTES);
    }
    assert_capture_future(|owner, cancellation| {
        owner.capture_saved(
            CONNECTION,
            fixture_capture_route(SAVED_ID),
            owned_snapshot_request(SnapshotDataset::RetainedPlans),
            cancellation,
            |_| -> OwnedSqlSource { unreachable!("stack check never polls a fixture") },
        )
    });
}

fn snapshot(server: ServerInfo, workload: culprit_mssql::scan_workload::Workload) -> Box<Snapshot> {
    let snapshot = Snapshot {
        observations: Vec::new(),
        suspect_pages: None,
        format: culprit_core::SNAPSHOT_FORMAT,
        redaction_stamps: None,
        id: "owned-psp-native".into(),
        connection: "owned-psp-native".into(),
        environment: Environment::Development,
        taken_at: chrono::Utc::now().to_rfc3339(),
        duration_ms: 0.0,
        server,
        runtime_populations: workload.population_catalog.clone(),
        workload: None,
        tables: vec![],
        indexes: vec![],
        columns: vec![],
        foreign_keys: vec![],
        missing_indexes: vec![],
        statistics: vec![],
        waits: vec![],
        resources: vec![],
        settings: vec![],
        notes: vec![],
        pressure: None,
        options: None,
        query_families: vec![],
        plan_cache: None,
        tuning: None,
        deadlocks: None,
        constraints: vec![],
        histograms: None,
        escalations_before: None,
        compilations_before: None,
        contention_before: None,
        evictions_before: None,
        sizes_before: None,
        sources: vec![],
        identity: None,
    };
    let pair = snapshot.checked_pair().unwrap();
    let mut fields = pair.base().fields().clone();
    let mut native = pair.native().clone();
    fields.workload = native.record_mssql_workload(Some(workload)).unwrap();
    let base = culprit_model::SnapshotBase::assemble(fields, Default::default()).unwrap();
    Box::new(culprit_core::Snapshot::from_parts(base, native).unwrap().into_draft().unwrap())
}
