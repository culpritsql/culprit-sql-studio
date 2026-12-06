//! A database or pool history row stays in its native population through the original read.
use super::{database_history, pool::history::PoolResourceSample};

pub enum ResourceHistorySample {
    Database(database_history::Sample),
    Pool(PoolResourceSample),
}

impl ResourceHistorySample {
    pub fn is_valid(&self) -> bool {
        use culprit_model::resources::valid_resource_measurement;
        match self {
            Self::Database(sample) => valid_resource_measurement(&sample.at, None, &sample.metrics()),
            Self::Pool(sample) => valid_resource_measurement(sample.at(), None, sample.metrics()),
        }
    }

    pub fn at(&self) -> &str {
        match self {
            Self::Database(sample) => &sample.at,
            Self::Pool(sample) => sample.at(),
        }
    }
}

pub type ResourceHistoryPage = culprit_protocol::CollectionReadFields<ResourceHistorySample, String>;

pub struct ResourceHistoryHeader {
    pub target: culprit_protocol::CollectionTarget,
    pub inventory: ResourceHistoryInventory,
}

pub enum ResourceHistoryInventory {
    Database(culprit_protocol::SampleHistoryDescription),
    Readable(Box<super::readable_history::MssqlReadableResourceHistory>),
    Pool(culprit_protocol::SampleHistoryDescription),
}
