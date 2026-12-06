//! A database or pool history row stays in its native population through the original read.
use super::{database_history, pool::history::PoolResourceSample};

pub enum ResourceHistorySample {
    Database(database_history::Sample),
    Pool(PoolResourceSample),
}

impl ResourceHistorySample {
    pub fn at(&self) -> &str {
        match self {
            Self::Database(sample) => &sample.at,
            Self::Pool(sample) => sample.at(),
        }
    }
}
