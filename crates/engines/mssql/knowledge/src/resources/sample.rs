//! Borrow the original operational point without converting counter payloads
//! or inferring the kind of read from the name of the selected database.
use super::{instance::MssqlInstanceResourceObservation, processor::CpuProfileRow, space::MssqlOperationalSpace};
use crate::{
    facts::{
        MssqlFact,
        snapshot::{FactIn, OwnRow, SnapshotSample},
    },
    operations::current::points::CurrentPoint,
};
use culprit_model::{
    Result, locate_error,
    native_counters::{NativeCounterSample, NativeCounterSet},
    resources::FileIoCounters,
};
use culprit_protocol::{
    CollectionStop, ObservedSample,
    own_rows::{HostRow, SharedBody},
    saved_report::{ReadBody, ReadRow},
};

pub enum ResourcePoint<'a> {
    Counters(&'a NativeCounterSet),
    Gauge(&'a NativeCounterSample),
    Space(&'a MssqlOperationalSpace),
    FileIo(&'a FileIoCounters),
    Instance(&'a MssqlInstanceResourceObservation),
}

impl<'a> ResourcePoint<'a> {
    /// What a row of a capture says that its host lends.
    pub fn lent<Row: HostRow>(row: &ReadRow<'a, FactIn<Row>>) -> Option<Self> {
        match row.body {
            ReadBody::Shared(body) => Self::shared(body),
            ReadBody::Own(fact) => Self::own(fact),
        }
    }

    fn shared(body: SharedBody<'a>) -> Option<Self> {
        match body {
            SharedBody::Counters(counters) => Some(Self::Counters(counters)),
            SharedBody::Gauge(gauge) => Some(Self::Gauge(gauge)),
            SharedBody::Catalog(_) | SharedBody::RuntimeDistribution(_) | SharedBody::Setting(_) => None,
        }
    }

    fn own<Request, Source, Row>(fact: &'a MssqlFact<Request, Source, Row>) -> Option<Self> {
        match fact {
            MssqlFact::FileIo(file) => Some(Self::FileIo(file)),
            MssqlFact::MssqlOperationalSpace(space) => Some(Self::Space(space)),
            fact => MssqlInstanceResourceObservation::select(fact).map(Self::Instance),
        }
    }
}

/// The part of a processor read that one row holds.
pub fn cpu_profile_row<'a>(
    original: ObservedSample<'a>,
    point: Option<ResourcePoint<'a>>,
) -> Result<CpuProfileRow<'a>> {
    match point {
        Some(ResourcePoint::Counters(counters)) => CpuProfileRow::from_counters(original, counters),
        Some(ResourcePoint::Gauge(gauge)) => CpuProfileRow::from_gauge(original, gauge),
        _ => Err(locate_error!(CollectionStop::InvalidPage.error())),
    }
}

pub trait ResourceSample: SnapshotSample {
    fn resource_point(&self) -> Option<ResourcePoint<'_>>;

    fn cpu_profile_row(&self) -> Result<CpuProfileRow<'_>> {
        cpu_profile_row(self.sample_identity(), self.resource_point())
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
        if let Some(body) = self.shared_body() {
            return ResourcePoint::shared(body);
        }
        self.native_fact().and_then(ResourcePoint::own)
    }
}
