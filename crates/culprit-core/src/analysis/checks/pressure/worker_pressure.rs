//! Bind the qualified worker observation to the portable pressure check.

use crate::analysis::checks::context::CheckContext;

#[cfg(test)]
use super::Snapshot;
use super::{EngineAccess, Finding};
use crate::analysis::evidence::Requirement as Evidence;
use culprit_check_kit::{CheckDecl, Contributed};
use culprit_checks::worker_pressure::{WordsPolicy, WorkerPressureDiagnosis, declaration};
use culprit_model::finding::{Category, CheckInfo};
use culprit_model::{CheckId, SectionProvenance, UtcInstant, t};
use std::sync::LazyLock;

const ID: &str = "worker-pressure";

fn declared_id() -> CheckId {
    CheckId::parse(ID).expect("declared check ID")
}

pub(super) static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| declaration(declared_id()));

pub fn worker_pressure_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.worker_pressure.info.title"),
        category: Category::Configuration,
        engines: engines.where_supported(|s| s.operational_signals),
        requires: vec![],
        description: t!("check.worker_pressure.info.description"),
    }
}

check!(
    WorkerPressureCheck: worker_pressure_info,
    kit = run,
    evidence = &[Evidence::Pressure {
        signal: Some(culprit_model::resources::signal_id::CONNECTIONS),
        timed_files: false,
        complete: true,
    }],
);

pub(crate) fn bind(source: crate::ResolvedSnapshot<'_>) -> culprit_model::error::Result<WorkerPressureDiagnosis> {
    let snapshot = source.wire();
    let engine = source.engine();
    let origin = SectionProvenance {
        engine: engine.id(),
        scan_id: Some(snapshot.id.clone()),
        database: snapshot.identity.clone(),
        taken_at: UtcInstant::parse(&snapshot.taken_at)?,
    };
    let queue = crate::native_spec(engine)
        .worker_queue(snapshot, EngineAccess::admitted(engine))
        .map(|queue| Contributed::new(origin, queue));
    type ConnectionAdviceText = fn() -> String;
    let (idle, fix): (ConnectionAdviceText, ConnectionAdviceText) =
        if engine.spec().connection_slot_uses_processes() == Some(true) {
            use culprit_postgres_knowledge::family::connection_limit_words as connections;
            (connections::idle, connections::fix)
        } else {
            use culprit_mysql_knowledge::connection_limit_words as connections;
            (connections::idle, connections::fix)
        };
    let policy = WordsPolicy { idle, fix, queue: culprit_mssql::worker_queue::words };
    Ok(WorkerPressureDiagnosis::new(declared_id(), queue, policy))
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
