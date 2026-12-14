//! Borrow the original operational point without converting counter payloads
//! or inferring the kind of read from the name of the selected database.
use super::{instance::MssqlInstanceResourceObservation, processor::CpuProfileRow, space::OperationalSpace};
use crate::facts::snapshot::SnapshotSample;
use culprit_model::{
    Result, locate_error,
    native_counters::{NativeCounterSample, NativeCounterSet},
    resources::FileIoCounters,
};
use culprit_protocol::CollectionStop;

pub enum ResourcePoint<'a> {
    Counters(&'a NativeCounterSet),
    Gauge(&'a NativeCounterSample),
    Space(&'a OperationalSpace),
    FileIo(&'a FileIoCounters),
    Instance(&'a MssqlInstanceResourceObservation),
}

pub trait ResourceSample: SnapshotSample {
    fn resource_point(&self) -> Option<ResourcePoint<'_>>;

    fn cpu_profile_row(&self) -> Result<CpuProfileRow<'_>> {
        let original = self.sample_identity();
        match self.resource_point() {
            Some(ResourcePoint::Counters(counters)) => CpuProfileRow::from_counters(original, counters),
            Some(ResourcePoint::Gauge(gauge)) => CpuProfileRow::from_gauge(original, gauge),
            _ => Err(locate_error!(CollectionStop::InvalidPage.error())),
        }
    }

    fn counter_set(&self) -> Option<&NativeCounterSet> {
        match self.resource_point() {
            Some(ResourcePoint::Counters(counters)) => Some(counters),
            _ => None,
        }
    }
}
