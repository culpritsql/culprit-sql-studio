//! What compiling the statements cost, from Query Store.
use super::explained;
use crate::{
    facts::scan::{self, OwnScan},
    query_store::compilation::report::{CompilationReport, evidence::BoundCompilation},
    snapshot_facts::MssqlSnapshotFacts,
};
use culprit_check_kit::own_reports::{Refused, ReportContext};
use culprit_model::{Error, SourceState, message, t};
use culprit_protocol::own_rows::Lends;

pub fn scanned<Scan: OwnScan>(context: &ReportContext<'_>, scan: &Scan) -> Option<Result<CompilationReport, Refused>> {
    let read = scan::query_compilation(scan)?;
    let mut source = context.source(&read.source).cloned();
    // The source can also expose database-wide totals. The validated point independently establishes its own
    // selected row set, including an empty one; a failed or partial read is never upgraded by that projection.
    if read.observations.is_empty()
        && let Some(source) = source.as_mut().filter(|source| source.state == SourceState::Collected)
    {
        source.state = SourceState::Empty;
    }
    let before = Lends::<MssqlSnapshotFacts>::lend(scan).and_then(|facts| facts.compilations_before.as_ref());
    let report = if read.is_valid_for_database(&context.database()) {
        BoundCompilation::without_definitions(read.context.as_ref(), read.observations.iter(), source.as_ref())
            .and_then(|bound| bound.qualify(context.access))
            .and_then(|current| current.explain(before))
    } else {
        Err(Error::invalid(t!("view.compilation.invalid")))
    };
    explained(&read.source, message!("view.compilation.invalid"), report)
}
