//! YugabyteDB evidence policy and DocDB catalog sharding prerequisites.

use crate::{
    catalog_scan::{DocdbIndex, DocdbTable},
    evidence::{rows::FactIn, scan::OwnScan},
    statement_metrics::DocdbStatementMetrics,
};
use culprit_check_kit::{
    evidence::requirements::{EvidencePolicy, ScanEvidenceSource},
    own_gaps::OwnGaps,
};
use culprit_model::{
    LocalizedText, SourceOutcome,
    catalog::IndexStat,
    coverage::{source_gap, sources},
    message,
};
use culprit_protocol::{
    own_rows::Lends,
    own_scan::{LendsCatalog, RowOf},
};

/// YugabyteDB-owned evidence source declarations.
pub const POLICY: EvidencePolicy = EvidencePolicy {
    declared: crate::scan_sources::ALL,
    settings_sources: &[],
    operational_sources: &[],
    room_for_requests: None,
    per_node_index_usage_source: Some(crate::DocdbRead::IndexUsage.source().name),
    counts_cancelled_runs: false,
    plan_cache_source: None,
};

impl<Scan> OwnGaps<Scan> for FactIn<RowOf<Scan>>
where
    Scan: OwnScan + ScanEvidenceSource<Costs: Lends<DocdbStatementMetrics>> + LendsCatalog<DocdbTable, DocdbIndex>,
{
    /// A read of the settings records nothing that would put them in doubt.
    fn settings_problem(_: &Scan) -> Option<LocalizedText> {
        None
    }

    fn index_catalog_problem(scan: &Scan, judged: &dyn Fn(&str, &str) -> bool) -> Option<LocalizedText> {
        let on_judged = |index: &IndexStat| judged(&index.schema, &index.table);
        let all = ScanEvidenceSource::indexes(scan).into_iter().filter(|index| on_judged(index)).count();
        let sharded =
            LendsCatalog::<DocdbTable, DocdbIndex>::indexes(scan).filter(|(index, _)| on_judged(index)).count();
        sharding_problem(scan.sources(), sharded < all)
    }

    fn counts_retries(scan: &Scan, query_id: &str) -> bool {
        let recorded = || {
            let query = scan.workload()?.query(query_id)?;
            let own: &DocdbStatementMetrics = query.costs.as_ref()?.lend()?;
            own.query_retries(&query.id, query.native_identity.as_ref()?)?.1.total
        };
        recorded().is_some()
    }
}

/// How DocDB spreads an index over its tablets is part of what the index is good for.
fn sharding_problem(outcomes: &[SourceOutcome], missing_sharding: bool) -> Option<LocalizedText> {
    if let Some(reason) = source_gap(outcomes, &[sources::TABLE_STORAGE]) {
        return Some(reason);
    }
    missing_sharding.then(|| message!("evidence.docdb_sharding_missing").into())
}
