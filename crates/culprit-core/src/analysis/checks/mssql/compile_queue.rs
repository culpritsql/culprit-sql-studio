//! Project qualified original compilation rows from the same acquisition as the observed queue.

use crate::analysis::checks::pressure::{Snapshot, signal_id, t};
use crate::analysis::support::is_monitoring_query_for_check;
use crate::analysis::{evidence::Requirement as Evidence, views::compilation};
use crate::{EngineAccess, Finding, ResolvedSnapshot, SourceState};
use culprit_check_kit::{Contributed, Scan};
use culprit_model::SnapshotBase;
use culprit_model::finding::{Category, CheckInfo};
pub(crate) use culprit_mssql::pressure_checks::compilation_queue::DECLARATION;
use culprit_mssql::pressure_checks::compilation_queue::{CompilationQueueDiagnosis, CompilationReading, Compilers};

const ID: &str = "compile-queue";

pub fn compile_queue_info(_engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.compile_queue.info.title"),
        category: Category::Queries,
        engines: vec![crate::engine_ids::MSSQL],
        requires: vec![],
        description: t!("check.compile_queue.info.description"),
    }
}

check!(
    CompileQueueCheck: compile_queue_info,
    kit = run,
    evidence = &[Evidence::Pressure {
        signal: Some(signal_id::COMPILATION_WAITING), timed_files: false, complete: true
    }],
);

pub(crate) fn bind(source: ResolvedSnapshot<'_>, base: &SnapshotBase) -> CompilationQueueDiagnosis {
    CompilationQueueDiagnosis::bind(Contributed::new(
        crate::analysis::portable::scan_origin(source, base),
        compilation_evidence(source),
    ))
}

fn compilation_evidence(source: ResolvedSnapshot<'_>) -> Option<Compilers> {
    let snapshot = source.wire();
    let access = EngineAccess::admitted(source.engine());
    let plans = crate::CheckEngines::Admitted(source.roster()).plans();
    let compilation::CapturedCompilations { read, source, cases } =
        compilation::CapturedCompilations::from_snapshot(snapshot, access)?;
    if !source.is_some_and(|source| matches!(source.state, SourceState::Collected | SourceState::Partial)) {
        return None;
    }
    // The retained context owns native acquisition clocks. Wrapper times cannot prove a recent compilation.
    let context = read.context.as_ref()?;
    let readings = cases
        .into_iter()
        .filter_map(|case| {
            let query = compilation::workload_query(snapshot, read, case.native)?;
            if is_monitoring_query_for_check(query, plans) {
                return None;
            }
            Some(CompilationReading {
                query_id: query.id.clone(),
                first_compile_at: case.native.first_compile_at().ok(),
                last_compile_at: case.native.last_compile_at.clone(),
                compilations: case.native.compilations.clone(),
                seconds_since_first_compile: case.native.seconds_since_first_compile,
                last_kb: case.native.memory.and_then(|m| m.last_kb),
            })
        })
        .collect();
    Some(Compilers { observed_until: context.observed_until.clone(), readings })
}

fn run(source: ResolvedSnapshot<'_>, scan: &Scan<'_>) -> crate::Result<Vec<Finding>> {
    crate::analysis::checks::findings_from_diagnosis(source, scan, &bind(source, scan.base()))
}

#[cfg(test)]
mod tests;
