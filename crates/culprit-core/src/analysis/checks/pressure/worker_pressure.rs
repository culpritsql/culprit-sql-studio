//! Bind the qualified worker observation to the portable pressure check.

use crate::analysis::checks::context::CheckContext;

#[cfg(test)]
use super::Snapshot;
use super::{EngineAccess, Finding};
use culprit_check_kit::Contributed;
use culprit_checks::worker_pressure::WorkerPressureDiagnosis;

use culprit_model::{SectionProvenance, UtcInstant};

check!(WorkerPressureCheck: culprit_checks::worker_pressure::DECLARATION, kit = run);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>) -> culprit_model::error::Result<WorkerPressureDiagnosis> {
    let snapshot = source.wire();
    let engine = source.engine();
    let origin = SectionProvenance {
        engine: engine.id(),
        scan_id: Some(snapshot.id.clone()),
        database: snapshot.identity.clone(),
        taken_at: UtcInstant::parse(&snapshot.taken_at)?,
    };
    let queue = crate::native_spec(engine).pressure().worker_queue(snapshot, EngineAccess::admitted(engine));
    let words = crate::own_policies(&engine.id()).worker_pressure.unwrap_or_default();
    Ok(WorkerPressureDiagnosis::bind(queue.map(|queue| Contributed::new(origin, queue)), words))
}

fn run(context: &CheckContext<'_>) -> culprit_model::error::Result<Vec<Finding>> {
    context.evaluate(&bind(context.source)?)
}

/// The worker-pressure findings of the admitted test scan.
#[cfg(test)]
pub(crate) fn worker_pressure(snapshot: &Snapshot) -> Vec<Finding> {
    let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
    let owner = roster.require(&snapshot.server.engine).unwrap();
    let source = crate::ResolvedSnapshot::open(snapshot, &roster, owner).unwrap();
    let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
    let contributions = culprit_check_kit::Contributions::default();
    let scan = inputs.scan(&contributions).unwrap();
    run(&crate::analysis::checks::context::CheckContext::new(source, &scan).unwrap()).unwrap()
}

#[cfg(test)]
mod tests {
    use super::{CheckContext, run};
    use culprit_check_kit::{
        SharedCheck,
        engine_policy::{AnalysisPolicies, EngineAnalysisPolicy},
    };
    use culprit_model::{
        EngineId, Profile, Roster, SignalScope,
        products::ProductDescriptor,
        resources::{Signal, SignalUnit, signal_id},
    };

    #[test]
    fn synthetic_non_mysql_non_mssql_engine_uses_neutral_worker_pressure_wording() {
        static SYNTHETIC_ID: EngineId = EngineId::from_static("synthetic-threads");
        static SYNTHETIC_PRODUCTS: [ProductDescriptor; 1] = [ProductDescriptor {
            id: "synthetic",
            label: "SyntheticDB",
            ..culprit_mysql_portable::PROFILE.products[0]
        }];
        let profile = Box::leak(Box::new(Profile {
            id: &SYNTHETIC_ID,
            debug_name: "SyntheticDB",
            products: &SYNTHETIC_PRODUCTS,
            ..culprit_mysql_portable::PROFILE
        }));
        let roster = Roster::new([&*profile], &[&SYNTHETIC_ID]).unwrap();
        let owner = roster.require(&SYNTHETIC_ID).unwrap();

        let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::MYSQL);
        snapshot.server.engine = SYNTHETIC_ID.clone();
        snapshot.server.product = "synthetic".into();
        snapshot.workload = None;
        snapshot.resources.clear();
        snapshot.observations.clear();
        snapshot.sources.clear();
        snapshot.identity = None;
        let pressure = snapshot.pressure.get_or_insert_default();
        pressure.native = Default::default();
        pressure.uptime_hours = Some(48.0);
        pressure.signals = vec![Signal {
            measurement_scope: Some(culprit_model::MeasurementScope::Server),
            ..Signal::new(signal_id::CONNECTIONS, "Connections", 92.0, SignalUnit::Percent, SignalScope::Now)
        }];

        static POLICY: EngineAnalysisPolicy = EngineAnalysisPolicy {
            opt_in_checks: &[SharedCheck::WorkerPressure],
            ..EngineAnalysisPolicy::default_for(&SYNTHETIC_ID)
        };
        let policies = AnalysisPolicies::default().with_entry(&POLICY).unwrap();
        let source = crate::ResolvedSnapshot::open(&snapshot, &roster, owner).unwrap().with_policies(&policies);
        let inputs = crate::analysis::portable::ScanInputs::new(source).unwrap();
        let contributions = culprit_check_kit::Contributions::default();
        let scan = inputs.scan(&contributions).unwrap();
        let findings = run(&CheckContext::new(source, &scan).unwrap()).unwrap();
        assert_eq!(findings.len(), 1);
        let finding = &findings[0];
        assert!(finding.title.contains("92%"));
        let fix = finding.fix.as_ref().unwrap().summary.as_str();
        for leaked in ["MySQL", "ProxySQL", "PgBouncer", "THREADPOOL", "MAXDOP", "thread_cache_size"] {
            assert!(!finding.summary.contains(leaked), "summary leaked {leaked:?}: {}", finding.summary);
            assert!(!fix.contains(leaked), "fix leaked {leaked:?}: {fix}");
        }
    }
}
