//! Sorts and hashes of finished statements that spilled to tempdb. The scan's list of statements is another read.
use super::explained;
use crate::{
    facts::scan::{self, OwnScan, SourceOf},
    plan_cache::runtime::{
        read::{CachedRuntimeRead, StatementSource},
        spills_report::{CompletedSpillReport, append_namespace_limitation, explain_read, invalid},
    },
    plan_capture::cache::CACHED_RUNTIME_READ_SOURCE,
};
use culprit_check_kit::own_reports::{Refused, ReportContext};
use culprit_model::{DatabaseIdentity, ServerInfo, locate_error, message};
use culprit_protocol::own_scan::RowOf;

type CachedRead<'a, Scan> = &'a CachedRuntimeRead<SourceOf<Scan>, RowOf<Scan>>;

/// The read of this scan, and whether nobody knows if it is about the same database. One that is known to be about another
/// is refused.
fn read_of<'a, Scan: OwnScan>(
    scan: &'a Scan,
    server: &ServerInfo,
    identity: Option<&DatabaseIdentity>,
) -> culprit_model::Result<Option<(CachedRead<'a, Scan>, bool)>> {
    let Some(read) = scan::cached_runtime(scan) else { return Ok(None) };
    let unknown = read.unknown_database(server, identity).ok_or_else(|| locate_error!(invalid()))?;
    Ok(Some((read, unknown)))
}

pub fn explain<Scan: OwnScan<Source: StatementSource>>(
    scan: &Scan,
    server: &ServerInfo,
    identity: Option<&DatabaseIdentity>,
) -> culprit_model::Result<Option<CompletedSpillReport>> {
    let Some((read, unknown)) = read_of(scan, server, identity)? else { return Ok(None) };
    let mut report = explain_read(read)?;
    if unknown {
        append_namespace_limitation(&mut report.limitations);
    }
    Ok(Some(report))
}

pub fn scanned<Scan: OwnScan<Source: StatementSource>>(
    context: &ReportContext<'_>,
    scan: &Scan,
) -> Option<Result<CompletedSpillReport, Refused>> {
    let report = explain(scan, context.server, context.identity);
    explained(CACHED_RUNTIME_READ_SOURCE, message!("view.completed_spills.invalid"), report)?.transpose()
}
