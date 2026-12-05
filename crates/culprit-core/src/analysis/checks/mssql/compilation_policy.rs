//! Project qualified original compilation rows and their exact workload links to SQL Server knowledge.

use crate::analysis::{evidence::Requirement as Evidence, views::compilation};
use crate::{EngineAccess, Finding, ResolvedSnapshot, SnapshotBase, key, source_id, t};
use culprit_check_kit::{Contributed, Scan};
use culprit_model::finding::{Category, CheckInfo};
use culprit_mssql::pressure_checks::compilation_policy::{
    CompilationPolicyDiagnosis, CompileStage, CompileTimings, PolicyEvidence, RecompileReading,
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

fn evidence(source: ResolvedSnapshot<'_>) -> Option<PolicyEvidence> {
    let snapshot = source.wire();
    let access = EngineAccess::admitted(source.engine());
    let compilation::CapturedCompilations { read, source, cases } =
        compilation::CapturedCompilations::from_snapshot(snapshot, access)?;
    let coverage = compilation::coverage(
        &read.observations.iter().collect::<Vec<_>>(),
        source,
        cases.iter().any(|row| !row.native.statement.is_available()),
    );
    let recordings = cases
        .into_iter()
        .filter_map(|case| {
            let statement = case.recompile.as_ref()?.statement.to_owned();
            let row = case.native;
            let query = compilation::workload_query(snapshot, read, row);
            let stage = |stage: &crate::telemetry::MssqlCompilationStage| CompileStage {
                average_duration_us: stage.average_duration_us,
                last_duration_us: stage.last_duration_us.clone(),
                average_cpu_us: stage.average_cpu_us,
                last_cpu_us: stage.last_cpu_us.clone(),
            };
            Some(RecompileReading {
                key: case.observation.key.clone(),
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
