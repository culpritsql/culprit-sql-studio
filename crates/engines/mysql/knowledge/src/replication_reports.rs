//! Interpret a selected replication read against its original scope and population.

use culprit_check_kit::replication::ReplicationReference;
use culprit_model::StateSourceCoverage;
use culprit_protocol::NativeReadContext;

pub mod galera;
pub mod group_replication;

pub struct MemberRead<'a, Metadata, Point> {
    pub context: NativeReadContext,
    pub metadata: &'a Metadata,
    pub sources: &'a [StateSourceCoverage],
    pub native_rows: u32,
    pub observations: &'a [MemberRow<'a, Point>],
    pub read_complete: bool,
}

pub struct MemberRow<'a, Point> {
    pub source: &'a str,
    pub key: &'a str,
    pub point: &'a Point,
}

impl<Point> MemberRow<'_, Point> {
    fn reference(&self) -> ReplicationReference {
        ReplicationReference { source: self.source.into(), observation_key: self.key.into() }
    }
}
