//! The typed output of a database scan before the host attaches its analyzed plans.
use culprit_model::catalog::IndexUsageScope;
use culprit_model::{DatabaseLocation, Result, SnapshotBase, waits::ActivityHistory};
use culprit_protocol::{CollectionStop, saved_scan::ObservedFact};

use crate::{catalog_scan::DocdbStorage, reads::OwnRow};
use culprit_yugabyte_portable::reports::{NodeResources, TerminationHistory};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IndexPopulation {
    LocalMember,
    #[default]
    Unqualified,
    ObservedMembers,
}

impl IndexPopulation {
    /// A current inventory cannot prove complete membership throughout the counter period.
    pub fn usage_scope(self) -> Option<IndexUsageScope> {
        match self {
            Self::LocalMember => Some(IndexUsageScope::ConnectedMember),
            Self::ObservedMembers => Some(IndexUsageScope::ObservedMembers),
            Self::Unqualified => None,
        }
    }
}

pub type YugabyteWorkload = culprit_model::workload::Workload<
    crate::plan_capture::YugabytePlan,
    crate::statement_metrics::DocdbStatementMetrics,
>;
pub type YugabyteStatement = culprit_model::workload::QueryStat<
    crate::plan_capture::YugabytePlan,
    crate::statement_metrics::DocdbStatementMetrics,
>;

#[derive(Default)]
pub struct ScanFacts {
    pub workload: Option<YugabyteWorkload>,
    pub storage: DocdbStorage,
    pub index_population: IndexPopulation,
    pub node_resources: Option<NodeResources>,
    pub activity: Option<ActivityHistory>,
    pub terminations: Option<TerminationHistory>,
    /// The rows that a check looks at as they are, each with its place in the scan.
    pub checked: Vec<ObservedFact<OwnRow>>,
}

pub struct YugabyteAcquisition {
    base: SnapshotBase,
    facts: ScanFacts,
}

impl YugabyteAcquisition {
    /// A database has no identity of its own here. Its OID says nothing, because every cluster counts from the same number.
    pub fn new(base: SnapshotBase, facts: ScanFacts) -> Result<Self> {
        let fields = base.fields();
        let identity = fields.identity.as_ref().ok_or_else(|| CollectionStop::InvalidPage.error())?;
        if fields.server.engine != culprit_yugabyte_portable::ID
            || fields.workload.is_some()
            || !matches!(identity.location, DatabaseLocation::Server { .. })
            || identity.incarnation.is_some()
        {
            return Err(CollectionStop::InvalidPage.error());
        }
        Ok(Self { base, facts })
    }

    pub fn base(&self) -> &SnapshotBase {
        &self.base
    }

    pub fn into_parts(self) -> (SnapshotBase, ScanFacts) {
        (self.base, self.facts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_check_kit::test_support::ScanFixture;
    use culprit_model::DatabaseIdentity;

    #[test]
    fn a_local_oid_cannot_disambiguate_databases_on_different_clusters() {
        for incarnation in [None, Some("42")] {
            let fixture = ScanFixture::of(&culprit_yugabyte_portable::PROFILE)
                .with(|fields| {
                    fields.workload = None;
                    let mut identity = DatabaseIdentity::server(
                        culprit_yugabyte_portable::ID,
                        &fields.server.database,
                        "fixture.invalid",
                        5433,
                        None,
                    );
                    identity.incarnation = incarnation.map(str::to_owned);
                    fields.identity = Some(identity);
                })
                .admit();
            let attempt = YugabyteAcquisition::new(fixture.base().clone(), ScanFacts::default());
            assert_eq!(attempt.is_ok(), incarnation.is_none());
        }
    }
}
