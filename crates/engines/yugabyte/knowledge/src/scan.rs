//! The typed output of a database scan before the host attaches its analyzed plans.
use culprit_model::catalog::IndexUsageScope;
use culprit_model::{DatabaseLocation, Result, SnapshotBase, waits::ActivityHistory};
use culprit_protocol::CollectionStop;

use crate::catalog_scan::DocdbStorage;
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
}

pub struct YugabyteAcquisition {
    base: SnapshotBase,
    facts: ScanFacts,
}

impl YugabyteAcquisition {
    pub fn new(base: SnapshotBase, facts: ScanFacts) -> Result<Self> {
        let fields = base.fields();
        let identity = fields.identity.as_ref().ok_or_else(|| CollectionStop::InvalidPage.error())?;
        if fields.server.engine != culprit_yugabyte_portable::ID
            || fields.workload.is_some()
            || !matches!(identity.location, DatabaseLocation::Server { .. })
            || identity
                .incarnation
                .as_ref()
                .is_none_or(|value| value.parse::<u32>().ok().is_none_or(|oid| oid == 0 || oid.to_string() != *value))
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
