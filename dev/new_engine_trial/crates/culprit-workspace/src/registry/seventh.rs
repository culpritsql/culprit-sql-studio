//! The new engine trial's provider. It reads the saved SQLite demo under its own name.

use crate::{Provider, ProviderReads, ProviderRegistration};
use culprit_core::facts::EngineFact;
use culprit_core::{LiveState, Observation, ObservationBody, SnapshotAcquisition, SnapshotDraft};
use culprit_model::{
    Ability, Engine, ServerInfo,
    error::Result,
    interactive::{ExplainMode, ResultSet},
    snapshot_options::SnapshotOptions,
};
use culprit_portable_roster::BuiltinPlan as Plan;
use culprit_protocol::SourceShutdown;
use culprit_seventh_knowledge::{CACHE_FILE, ID, SeventhFact};
use std::sync::Arc;

const CACHE_PATH: &str = "/var/lib/seventh/cache";
const CUSTOMER_VALUE: &str = "jane.doe@example.com";

struct Seventh(Engine);

pub(super) fn registration() -> Result<ProviderRegistration> {
    ProviderRegistration::new(
        ID,
        Arc::new(|spec, context| {
            let owner = super::driver_owner(spec, &context, ID)?;
            context.complete_reader_coverage();
            Ok(Box::new(Seventh(owner)))
        }),
        crate::ProviderConstructionPolicy::DeferredNativeWork,
        Vec::new(),
    )
}

fn saved() -> SnapshotDraft {
    let demo = include_str!("../../../../fixtures/sqlite-demo.json").replace(r#""sqlite""#, r#""seventh""#);
    let mut demo: serde_json::Value = serde_json::from_str(&demo).unwrap();
    for query in demo["workload"]["queries"].as_array_mut().unwrap() {
        query["plan"].take(); // This engine has no plan format, so a plan of its own can't be read.
    }
    let mut scan: SnapshotDraft = serde_json::from_value(demo).unwrap();
    let fact =
        EngineFact::from(SeventhFact::CacheFile { path: CACHE_PATH.into(), sampled_value: CUSTOMER_VALUE.into() });
    scan.observations.push(Observation::database(CACHE_FILE, ObservationBody::Engine(fact)));
    scan
}

#[async_trait::async_trait]
impl ProviderReads for Seventh {
    fn engine(&self) -> Engine {
        self.0
    }
    fn source_shutdown(&self) -> SourceShutdown {
        SourceShutdown::Quiescent
    }
    async fn probe(&self) -> Result<ServerInfo> {
        Ok(saved().server)
    }
    async fn acquire(&self, _: &str, _: &SnapshotOptions) -> Result<SnapshotAcquisition> {
        SnapshotAcquisition::from_snapshot(saved())
    }
}

#[async_trait::async_trait]
impl Provider for Seventh {
    async fn explain(&self, _: &str, _: ExplainMode) -> Result<Plan> {
        Err(self.0.refused(Ability::PlanEstimates))
    }
    async fn live(&self) -> Result<LiveState> {
        Err(self.0.refused(Ability::Sessions))
    }
    async fn run(&self, _: &str, _: usize) -> Result<ResultSet> {
        Err(self.0.refused(Ability::Writes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_protocol::connection::ConnectionSpec;

    #[tokio::test]
    async fn a_scan_of_the_new_engine_becomes_a_report_and_its_shared_copy_holds_no_customer_value() {
        let roster = culprit_portable_roster::builtin_roster();
        let engine = roster.require(&ID).unwrap();
        assert_eq!(super::super::sources(ID), culprit_seventh_knowledge::SOURCES);

        let spec = ConnectionSpec { engine: Some(ID), ..Default::default() };
        let provider = super::super::provider(&spec).unwrap();
        let scan = provider.acquire("trial", &SnapshotOptions::default()).await.unwrap();
        let mut scan = scan.compose(engine, &roster).unwrap();
        let report = crate::analysis::admitted(scan.clone().into(), &[], &roster, engine).unwrap();
        assert_eq!(report.snapshot.server.engine, ID);
        assert!(serde_json::to_string(&report).unwrap().contains(CUSTOMER_VALUE));

        let opened = culprit_core::ResolvedSnapshot::open(&scan, &roster, engine).unwrap();
        let shared = serde_json::to_string(&culprit_core::redact::redact_snapshot_in(&opened).unwrap()).unwrap();
        assert!(shared.contains(CACHE_PATH), "a path is not customer data");
        assert!(!shared.contains(CUSTOMER_VALUE));

        scan.observations.push(scan.observations.last().unwrap().clone());
        assert!(SnapshotAcquisition::from_snapshot(scan).is_err(), "a fact has one place in a snapshot");
    }
}
