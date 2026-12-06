//! Project qualified original compilation rows and their exact workload links to SQL Server knowledge.

use crate::analysis::evidence::Requirement as Evidence;
use crate::{
    EngineAccess, Finding, QueryStat, ResolvedSnapshot, SnapshotBase, SnapshotDraft as Snapshot, SourceOutcome, key,
    source_id, t,
};
use culprit_check_kit::{Contributed, Scan};
use culprit_model::finding::{Category, CheckInfo};
use culprit_mssql::pressure_checks::compilation_policy::{
    CompilationPolicyDiagnosis, CompileStage, CompileTimings, PolicyEvidence, RecompileReading,
};
use culprit_mssql::query_store::compilation::MssqlQueryCompilation;
use culprit_mssql::query_store::compilation::view::{
    CompilationObservation, QualifiedCompilationCase, coverage, qualify_cases, workload_query_for,
};

const ID: &str = "compilation-policy";

pub fn compilation_policy_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    engines.restrict(CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.compilation_policy.info.title"),
        category: Category::Queries,
        engines: vec![crate::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.compilation_policy.info.description"),
    })
}

check!(
    CompilationPolicyCheck: compilation_policy_info,
    kit = run,
    evidence = &[Evidence::Source(source_id::QUERY_COMPILATION), Evidence::Incomplete(key!("evidence.compilation_policy_historical"))],
);

pub(super) struct CapturedCompilations<'s> {
    pub read: &'s crate::telemetry::CompilationSnapshot,
    pub source: Option<&'s SourceOutcome>,
    pub cases: Vec<QualifiedCompilationCase<'s>>,
}

pub(super) fn captured_compilations<'s>(
    snapshot: &'s Snapshot,
    access: EngineAccess,
) -> Option<CapturedCompilations<'s>> {
    let read = crate::facts::mssql::query_compilation(snapshot)
        .filter(|read| read.is_valid() && read.fits_database(&snapshot.database_identity()))?;
    let source = snapshot.source_outcome(&read.source);
    let mut observations = Vec::with_capacity(read.observations.len());
    for row in &read.observations {
        if !row.is_valid() {
            return None;
        }
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlQueryCompilation(native),
        )) = &row.body
        else {
            return None;
        };
        observations.push(CompilationObservation { source: row.source.as_str(), key: row.key.as_str(), native });
    }
    let cases = qualify_cases(&observations, source, access.grammar(), crate::sql::has_mssql_recompile_hint).ok()?;
    Some(CapturedCompilations { read, source, cases })
}

pub(super) fn workload_query<'s>(
    snapshot: &'s Snapshot,
    read: &crate::telemetry::CompilationSnapshot,
    native: &MssqlQueryCompilation,
) -> Option<&'s QueryStat> {
    if !read.matches_database_namespace(&snapshot.database_identity()) {
        return None;
    }
    snapshot.workload.as_ref().and_then(|workload| workload_query_for(&workload.queries, native))
}

fn evidence(source: ResolvedSnapshot<'_>) -> Option<PolicyEvidence> {
    let snapshot = source.wire();
    let access = EngineAccess::admitted(source.engine());
    let CapturedCompilations { read, source, cases } = captured_compilations(snapshot, access)?;
    let natives = cases.iter().map(|case| case.native).collect::<Vec<_>>();
    let coverage = coverage(&natives, source, cases.iter().any(|row| !row.native.statement.is_available()));
    let recordings = cases
        .into_iter()
        .filter_map(|case| {
            let statement = case.recompile.as_ref()?.statement.to_owned();
            let row = case.native;
            let query = workload_query(snapshot, read, row);
            let stage = |stage: &crate::telemetry::MssqlCompilationStage| CompileStage {
                average_duration_us: stage.average_duration_us,
                last_duration_us: stage.last_duration_us.clone(),
                average_cpu_us: stage.average_cpu_us,
                last_cpu_us: stage.last_cpu_us.clone(),
            };
            Some(RecompileReading {
                key: case.key.to_owned(),
                compilations: row.compilations.clone(),
                first_compile_at: row.first_compile_at().ok()?,
                last_compile_at: row.last_compile_at.clone(),
                average_duration_us: row.average_duration_us,
                timings: CompileTimings {
                    last_duration_us: row.timings.last_duration_us.clone(),
                    binding: stage(&row.timings.binding),
                    optimization: stage(&row.timings.optimization),
                },
                memory: row.memory,
                statement,
                query_id: query.map(|query| query.id.clone()),
                has_comparable_runtime: query
                    .is_some_and(|query| crate::analysis::signals::comparable_planning_time(query).is_some()),
            })
        })
        .collect();
    Some(PolicyEvidence { coverage, readings: recordings })
}

pub(crate) fn bind(source: ResolvedSnapshot<'_>, base: &SnapshotBase) -> CompilationPolicyDiagnosis {
    CompilationPolicyDiagnosis::bind(Contributed::new(
        crate::analysis::portable::scan_origin(source, base),
        evidence(source),
    ))
}

fn run(source: ResolvedSnapshot<'_>, scan: &Scan<'_>) -> crate::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

#[cfg(test)]
mod tests;
