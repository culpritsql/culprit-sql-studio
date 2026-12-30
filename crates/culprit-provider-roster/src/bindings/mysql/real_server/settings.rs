//! Eventual production admission and existing collector/manifest owner; no fake verifier or native workload.

use super::operational::OwnedServer;
use crate::mysql::{Provider, SourceProfileAdmission, TelemetryRequest, recipe_catalog, verify_builtin_safety};
use culprit_admission::SourceGate;
use culprit_core::telemetry::*;
use culprit_model::error::Result;
use culprit_model::{error_detail::CollectionStop, plan::digest};
use culprit_mysql_knowledge::reads::{capture::recipes::DECLARED, session::SESSION_SETUP_QUERIES};
use culprit_mysql_provider::native_test_support::require_owned_settings;
use culprit_native_collector::collector::analytical::test_support::native_capture::OwnedCaptures;
use culprit_native_collector::collector::capture::{self, SourceFactory};
use culprit_portable_roster::engine_ids;
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, SourcePartition, SourceShutdown, TelemetryStream,
};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio_util::sync::CancellationToken;
/// The opening context and first page precede the final check of the same connection.
const FIRST_PAGE_QUERIES: u32 = SESSION_SETUP_QUERIES + 5;
const SOURCE_QUERIES: u32 = FIRST_PAGE_QUERIES + 3;

struct Factory {
    provider: Arc<dyn Provider>,
    admission: SourceProfileAdmission,
}
#[async_trait::async_trait]
impl SourceFactory<culprit_core::telemetry::BuiltinCaptureFiles> for Factory {
    fn capture_admission(
        &self,
    ) -> std::sync::Arc<
        dyn culprit_native_collector::collector::capture::CaptureAdmission<culprit_core::telemetry::BuiltinCaptureFiles>,
    > {
        crate::mysql::real_server::capture_roster()
    }

    async fn open(&self, request: &CollectionRequest) -> Result<Box<TelemetrySource>> {
        self.provider
            .as_telemetry()
            .expect("installed MySQL reader")
            .telemetry_source(TelemetryRequest::Profiled { request, profile: &self.admission })
    }
}
fn request() -> CollectionRequest {
    let declaration = DECLARED.iter().find(|read| read.id == "mysql.settings").unwrap();
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Settings),
        budget: declaration.bounded(&CollectionBudget { page_rows: 2, page_bytes: 4096, ..Default::default() }),
    }
}
fn admission(request: &CollectionRequest, active: Arc<AtomicBool>) -> SourceProfileAdmission {
    let recipe = recipe_catalog().into_iter().find(|recipe| recipe.selector.matches(request)).unwrap();
    let RecipeAdmission::BuiltinSafety(policy) = recipe.admission else {
        panic!("apply only the separate eventual production Settings policy locally for owned acceptance")
    };
    assert!(verify_builtin_safety(&policy).unwrap());
    let admission = SourceProfileAdmission::for_builtin(
        digest(b"owned-native-settings-route"),
        *policy,
        None,
        request.budget.clone(),
        move || active.load(Ordering::Acquire),
    )
    .unwrap();
    assert!(admission.qualification().is_none());
    admission
}
async fn owned() -> Arc<dyn Provider> {
    let owned = OwnedServer::open();
    assert_eq!(std::env::var("CULPRIT_SMOKE_ENGINE").unwrap(), "mysql");
    assert_eq!(std::env::var("CULPRIT_SMOKE_DATABASE").unwrap(), "culprit_smoke");
    let port = owned.specification.port.unwrap();
    assert!(port >= 1024 && port != 3306);
    require_owned_settings(&owned.specification, &owned.owner).await.expect("original owned Settings context");
    Arc::from(crate::mysql::real_server::provider(&owned.specification).unwrap())
}
#[tokio::test]
#[ignore = "requires nonce-owned MySQL8.4/MariaDB11.8 and deliberate actual production Settings policy"]
async fn owned_settings_profile_accounts_for_every_query_and_binds_the_current_member_and_global_raw_values() {
    let request = request();
    let provider = owned().await;
    let profile = admission(&request, Arc::new(AtomicBool::new(true)));
    let mut captures = OwnedCaptures::new().unwrap();
    let captured = captures
        .capture("owned-global-settings", request.clone(), &CancellationToken::new(), |_| Factory {
            provider: provider.clone(),
            admission: profile.clone(),
        })
        .await
        .unwrap();
    assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
    let manifest = &captured.manifest;
    assert_eq!(manifest.status, CollectionStatus::Complete);
    assert_eq!(manifest.source_queries, SOURCE_QUERIES);
    let source = manifest.description.as_ref().unwrap();
    let context = source.observation.snapshot_acquisition_context().unwrap();
    assert!(context.has_qualified_local_owner());
    assert_eq!(context.database_writable, Some(true));
    assert_eq!(context.target, source.target);
    assert_eq!(source.partition, SourcePartition::Target);
    assert!(source.target.database().unwrap().incarnation.is_none());
    let metadata = source.observation.snapshot_settings_context().unwrap().clone();
    assert!(metadata.is_valid_for(engine_ids::MYSQL));
    let metrics = manifest.read_metrics.as_ref().unwrap();
    assert!(metrics.is_valid() && !metrics.has_unconfirmed_work());
    assert_eq!((metrics.active_tasks, metrics.untracked_tasks), (0, 0));
    assert_eq!(metrics.templates.iter().map(|metric| metric.completed_tasks).sum::<u32>(), manifest.source_queries);

    assert!(!captured.records.is_empty());
    let mut names = BTreeSet::new();
    for row in &captured.records {
        let TelemetryRecord::Setting(setting) = &row.record else { panic!() };
        assert!(names.insert(setting.name.clone()));
        assert_eq!(setting.scope, culprit_model::MeasurementScope::Server);
        assert_eq!(setting.native_context.as_deref(), Some("global"));
        assert_eq!(setting.value, None);
        assert_eq!(setting.native_is_default, None);
        assert!(metadata.project(setting).is_some());
    }
    assert!(names.contains("slow_query_log") && names.contains("performance_schema"));
    assert!(
        captured.manifest.files.iter().map(|file| u64::from(file.bytes)).sum::<u64>()
            <= u64::from(request.budget.total_bytes)
    );
    assert!(captured.manifest.files.iter().all(|file| {
        file.pages > 0
            && u64::from(file.rows) <= u64::from(file.pages) * u64::from(request.budget.page_rows)
            && u64::from(file.bytes) <= u64::from(file.pages) * u64::from(request.budget.page_bytes)
    }));
    assert_eq!(captures.delivery().status(10, None).await.unwrap().source_debts, 0);
    eprintln!(
        "owned global Settings phases={SOURCE_QUERIES}; format={:?}; native rows={}; source cost/CPU remain unmeasured",
        metadata.format,
        captured.records.len()
    );
}
#[tokio::test]
#[ignore = "requires nonce-owned MySQL8.4/MariaDB11.8 and deliberate actual production Settings policy"]
async fn owned_settings_short_budget_and_retired_profile_cannot_seal_or_replace_the_original_native_owner() {
    let directory = tempfile::tempdir().unwrap();
    let mut limited = request();
    limited.budget.max_queries = SOURCE_QUERIES - 1;
    let factory = Factory { provider: owned().await, admission: admission(&limited, Arc::new(AtomicBool::new(true))) };
    let output = directory.path().join("limited");
    let result =
        capture::collect_once(&SourceGate::default(), &factory, limited, &output, &CancellationToken::new()).await;
    if let Err(error) = result {
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::QueryLimit);
    }
    assert_eq!(factory.provider.source_shutdown(), SourceShutdown::Quiescent);
    let manifest: CollectionManifest =
        serde_json::from_slice(&std::fs::read(output.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest.status, CollectionStatus::Incomplete(CollectionStop::QueryLimit));
    assert_eq!(manifest.source_queries, SOURCE_QUERIES - 1);
    assert!(manifest.description.as_ref().unwrap().observation.snapshot_acquisition_context().is_none());
    let request = request();
    let active = Arc::new(AtomicBool::new(true));
    let provider = owned().await;
    let mut source = provider
        .as_telemetry()
        .expect("installed MySQL reader")
        .telemetry_source(TelemetryRequest::Profiled {
            request: &request,
            profile: &admission(&request, active.clone()),
        })
        .unwrap();
    let before = source.describe().await.unwrap();
    assert!(before.observation.snapshot_acquisition_context().is_none());
    let CollectionRead::Page { next_cursor: Some(cursor), .. } =
        source.read_page(TelemetryStream::SettingObservations, None).await.unwrap()
    else {
        panic!()
    };
    active.store(false, Ordering::Release);
    let at_retirement = source.query_count();
    assert_eq!(at_retirement, FIRST_PAGE_QUERIES);
    assert!(source.read_page(TelemetryStream::SettingObservations, Some(&cursor)).await.is_err());
    assert!(source.finish().await.is_err());
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    assert_eq!(provider.source_shutdown(), SourceShutdown::Quiescent);
    let metrics = source.read_metrics().unwrap();
    assert!(metrics.is_valid() && !metrics.has_unconfirmed_work());
    assert!(
        source.query_count() <= at_retirement + 2,
        "only the existing separately paid emergency cleanup can add control commands"
    );
}
