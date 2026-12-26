//! Borrow the original operational point without converting counter payloads
//! or inferring the kind of read from the name of the selected database.
use super::{instance::MssqlInstanceResourceObservation, processor::CpuProfileRow, space::OperationalSpace};
use crate::{
    facts::{
        MssqlFact,
        snapshot::{OwnRow, SnapshotSample},
    },
    operations::current::points::CurrentPoint,
};
use culprit_model::{
    Result, locate_error,
    native_counters::{NativeCounterSample, NativeCounterSet},
    resources::FileIoCounters,
};
use culprit_protocol::{
    CollectionStop,
    own_rows::{Lends, SharedBody},
};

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

impl<Row: OwnRow> ResourceSample for Row {
    fn resource_point(&self) -> Option<ResourcePoint<'_>> {
        match self.shared_body() {
            Some(SharedBody::Counters(counters)) => return Some(ResourcePoint::Counters(counters)),
            Some(SharedBody::Gauge(gauge)) => return Some(ResourcePoint::Gauge(gauge)),
            Some(SharedBody::Catalog(_) | SharedBody::RuntimeDistribution(_)) => return None,
            None => {}
        }
        if let Some(space) = Lends::<OperationalSpace>::lend(self) {
            return Some(ResourcePoint::Space(space));
        }
        match self.native_fact()? {
            MssqlFact::FileIo(file) => Some(ResourcePoint::FileIo(file)),
            fact => MssqlInstanceResourceObservation::select(fact).map(ResourcePoint::Instance),
        }
    }
}
