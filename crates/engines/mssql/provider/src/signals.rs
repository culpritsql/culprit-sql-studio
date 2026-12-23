//! Scripted scan observations use the same settlement and publication path as production.
use crate::query_store::Reader;
use crate::query_store::costs::Compilation;
use crate::read::NativeRead;
use crate::sources;
use culprit_model::resources::Signal;
use culprit_model::{Coverage, NativeQueryIdentity, WorkloadKind};
use culprit_mssql_knowledge::catalog::projection::ProjectedTable;
use culprit_mssql_knowledge::query_store::compilation::capture::CompilationRead as CompilationInventory;
use culprit_mssql_knowledge::scan::signals::{
    CompilationRead, QueryParticipant, attach_table_metadata, participant_hashes, read_compilations,
};
use culprit_mssql_knowledge::scan_workload::QueryStat;
use culprit_mssql_knowledge::workload_advice::QueryStoreScope;
use std::collections::HashMap;

struct ObservedCompilations {
    signals: Vec<Signal>,
    snapshot: Option<CompilationInventory>,
}

fn observed(read: CompilationRead, coverage: &mut Coverage) -> ObservedCompilations {
    let mut pressure = culprit_model::resources::Pressure::default();
    let snapshot = read.attach(&mut pressure, coverage);
    ObservedCompilations { signals: pressure.signals, snapshot }
}

async fn collect_query_compilations<R: NativeRead>(
    mut reader: Reader<R>,
    window_minutes: u32,
    participants: &mut [QueryParticipant<'_>],
    coverage: &mut Coverage,
) -> ObservedCompilations {
    let pending = read_compilations(&mut reader, participants).await;
    let shutdown = reader.close().await;
    observed(pending.finish(window_minutes, participants, shutdown, None), coverage)
}

use culprit_model::SignalScope;

pub(crate) use culprit_mssql_knowledge::resources::scan_pressure::signals::{
    compile_signals, connection_reuse_signals,
};

#[path = "signals/compilation_tests.rs"]
mod compilation_tests;

pub(crate) mod tests;
