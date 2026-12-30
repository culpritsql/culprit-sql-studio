use super::*;
use crate::incident_limit::LimitedIncident;
use culprit_model::{MeasurementScope, message};
use culprit_protocol::{
    CollectionTarget, SourcePartition,
    diagnostic_revision::{AfterRestart, NativeIncident},
    own_incidents::IncidentFamily,
};
use std::convert::Infallible;

crate::own_incidents! {
    #[derive(PartialEq)]
    pub enum TankIncident in TankReads, explained by Infallible, dated by Infallible {
        Level { tank: Box<Tank> },
    }
}

/// A tank holds 10 litres.
#[derive(PartialEq)]
pub struct Tank {
    litres: u64,
}

#[derive(Clone, Copy, PartialEq)]
pub struct TankReads;

impl IncidentFamily for TankReads {
    fn measurement(self, _: &CollectionTarget, _: &SourcePartition, _: &str) -> Option<MeasurementScope> {
        None
    }
}

const GAUGE: &[Opener] = &[Opener::Nothing { reason: "nobody reads the gauge" }];

const fn level(over: AfterRestart, shown_by: fn(&Tank) -> Option<Extent>) -> CaseKind<Tank> {
    CaseKind {
        opened_by: GAUGE,
        asks: Asks::OwnReport,
        limit: IncidentLimit::Decided("the tank is empty or runs over"),
        responsible: Responsibility::ItsSubject,
        over: IncidentRecovery::Listed(over),
        shown_by,
        words: CaseWords {
            title: |_| message!("collection.invalid_source"),
            next_step: |_| message!("collection.invalid_source"),
            verify: |_| message!("collection.invalid_source"),
        },
    }
}

impl DeclaredCase for Tank {
    const KINDS: &'static [CaseKind<Self>] = &[
        level(AfterRestart::Over, |tank| (tank.litres == 0).then(Extent::default)),
        level(AfterRestart::GoesOn, |tank| tank.litres.checked_sub(11).map(|over| Extent::times(over + 1))),
    ];
}

impl IncidentCase for Tank {
    type Incident = TankIncident;

    fn family(&self) -> TankReads {
        TankReads
    }

    fn accepts_identity(&self, _: &NativeRecordIdentity) -> bool {
        false
    }

    fn can_open_from(&self, _: &NativeRecordIdentity) -> bool {
        false
    }

    fn happens_to(&self) -> Option<Vec<&str>> {
        None
    }
}

#[test]
fn a_case_is_of_the_first_kind_that_its_record_shows_and_invalid_if_it_shows_none() {
    let case = |litres| TankIncident::Level { tank: Box::new(Tank { litres }) };
    let empty = case(0);
    assert!(empty.is_valid());
    let reads = CaseReads { opened_by: GAUGE, asks: Asks::OwnReport };
    assert_eq!(TankIncident::CASES, &[(empty.trigger().name(), reads)]);
    assert_eq!(empty.recovery_policy(), IncidentRecovery::Listed(AfterRestart::Over));

    let runs_over = case(12);
    assert!(runs_over.is_valid());
    assert_eq!(runs_over.recovery_policy(), IncidentRecovery::Listed(AfterRestart::GoesOn));
    assert_eq!(runs_over.incident_extent().count, Some(2));

    let half_full = case(5);
    assert!(!half_full.is_valid());
    assert_eq!(half_full.incident_extent().count, None);
}
