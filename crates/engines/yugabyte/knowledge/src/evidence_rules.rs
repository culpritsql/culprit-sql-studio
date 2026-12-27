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
        let indexes = ScanEvidenceSource::indexes(scan);
        let sharded = LendsCatalog::<DocdbTable, DocdbIndex>::indexes(scan).map(|(index, _)| index);
        missing_index_layouts(indexes.into_iter(), sharded, judged).then(|| why_unsharded(scan.sources()))
    }

    fn counts_retries(scan: &Scan, query_id: &str) -> bool {
        let Some(query) = scan.workload().and_then(|workload| workload.query(query_id)) else {
            return false;
        };
        let costs: Option<&DocdbStatementMetrics> = query.costs.as_ref().and_then(Lends::lend);
        costs.zip(query.native_identity.as_ref()).is_some_and(|(own, identity)| own.counts_retries(&query.id, identity))
    }
}

/// A table outside the check's scope cannot take away a verdict on tables with a known layout.
fn missing_index_layouts<'a>(
    indexes: impl Iterator<Item = &'a IndexStat>,
    sharded: impl Iterator<Item = &'a IndexStat>,
    judged: &dyn Fn(&str, &str) -> bool,
) -> bool {
    let in_scope = |index: &&IndexStat| judged(&index.schema, &index.table);
    sharded.filter(in_scope).count() < indexes.filter(in_scope).count()
}

/// How DocDB spreads an index over its tablets is part of what the index is good for. A scan reads that with the storage of
/// the tables, and a saved list of indexes has it itself. So the storage only matters for an index that lacks it.
fn why_unsharded(outcomes: &[SourceOutcome]) -> LocalizedText {
    source_gap(outcomes, &[sources::TABLE_STORAGE])
        .unwrap_or_else(|| message!("evidence.docdb_sharding_missing").into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_check_kit::test_support::ScanFixture;

    #[test]
    fn only_a_judged_table_needs_the_layout_of_every_index() {
        let fixture = ScanFixture::of(&culprit_yugabyte_portable::PROFILE)
            .index("orders", "by_store", &["store_id"], |_| {})
            .index("items", "by_order", &["order_id"], |_| {})
            .admit();
        let indexes = &fixture.base().fields().indexes;
        let known = &indexes[..1];
        assert!(!missing_index_layouts(indexes.iter(), known.iter(), &|_, table| table == "orders"));
        assert!(missing_index_layouts(indexes.iter(), known.iter(), &|_, table| table == "items"));
        assert!(missing_index_layouts(indexes.iter(), known.iter(), &|_, _| true));
        assert!(!missing_index_layouts(indexes.iter(), indexes.iter(), &|_, _| true));
    }
}
