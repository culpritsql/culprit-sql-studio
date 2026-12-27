use super::*;
use crate::{DatasetFields, StateSnapshotDescription, capture_history::OperationalReceipt};
use culprit_model::{CaptureIdentity, CaptureRevision};

#[derive(Clone, Debug, PartialEq)]
struct Sample(CaptureIdentity, u32);

impl OperationalReceipt for Sample {
    type NativeDataset = ();

    fn capture_identity(&self) -> &CaptureIdentity {
        &self.0
    }

    fn is_valid(&self) -> bool {
        self.1 != 0
    }

    fn snapshot(&self) -> Option<&StateSnapshotDescription<DatasetFields<()>>> {
        None
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Fact {
    Saved(RecordedRead<Sample>),
    Other,
}

/// The facts of a scan with the source that each one was added under.
#[derive(Clone, Default)]
struct Scan(Vec<(String, Fact)>);

impl ScanFacts<Fact> for Scan {
    fn facts<'a>(&'a self) -> impl Iterator<Item = &'a Fact>
    where
        Fact: 'a,
    {
        self.0.iter().map(|(_, fact)| fact)
    }

    fn place(&self, _: Place<'_, Fact>) -> Result<Option<&Fact>> {
        unreachable!("a scan can have several saved reads")
    }

    fn place_mut(&mut self, _: Place<'_, Fact>) -> Result<Option<&mut Fact>> {
        unreachable!("a scan can have several saved reads")
    }

    fn fill(&mut self, _: Place<'_, Fact>, _: Option<Fact>) -> Result<()> {
        unreachable!("a scan can have several saved reads")
    }

    fn add(&mut self, source: &str, _: MeasurementScope, fact: Fact) {
        self.0.push((source.to_owned(), fact));
    }

    fn remove(&mut self, unwanted: &dyn Fn(&Fact) -> bool) {
        self.0.retain(|(_, fact)| !unwanted(fact));
    }
}

const SAVED: SavedReads<Fact, Sample> = SavedReads {
    source: "saved-reads",
    scope: MeasurementScope::Database,
    lend: |fact| match fact {
        Fact::Saved(read) => Some(read),
        Fact::Other => None,
    },
    hold: Fact::Saved,
};

fn original(sequence: &str, value: u32) -> Box<Sample> {
    let revision =
        CaptureRevision { outbox_id: "outbox".into(), owner_epoch: "epoch".into(), sequence: sequence.into() };
    Box::new(Sample(CaptureIdentity { observation_id: "observation".into(), revision: Some(revision) }, value))
}

#[test]
fn a_saved_read_is_added_once_after_everything_that_the_scan_already_has() {
    let mut scan = Scan(vec![("first".into(), Fact::Other)]);
    SAVED.append(&mut scan, original("1", 7)).unwrap();
    SAVED.append(&mut scan, original("2", 8)).unwrap();
    let both = scan.0.clone();
    assert_eq!(both[0], ("first".into(), Fact::Other));
    assert_eq!(both[1..].iter().map(|(source, _)| source.as_str()).collect::<Vec<_>>(), ["saved-reads"; 2]);
    SAVED.append(&mut scan, original("1", 7)).unwrap();
    assert_eq!(scan.0, both, "the same original again changes nothing");
    let values: Vec<_> = SAVED
        .iter(&scan)
        .map(|read| match read {
            RecordedRead::Captured { read } => read.1,
            RecordedRead::Unavailable { .. } => 0,
        })
        .collect();
    assert_eq!(values, [7, 8]);
}

#[test]
fn a_refused_read_leaves_the_scan_as_it_was() {
    let mut scan = Scan::default();
    SAVED.append(&mut scan, original("1", 7)).unwrap();
    let before = scan.0.clone();
    assert!(SAVED.append(&mut scan, original("1", 9)).is_err(), "another original under the same revision");
    assert!(SAVED.append(&mut scan, original("2", 0)).is_err(), "an original that isn't valid");
    assert_eq!(scan.0, before);
}

/// An engine that has one place for its settings, and keeps its log in the place that every engine's failures share.
mod named {
    use super::*;

    #[derive(Clone, Debug, PartialEq)]
    #[expect(clippy::box_collection, reason = "an engine boxes its facts, and what is lent is inside of the box")]
    pub enum Own {
        Settings(Box<u32>),
        Log(Box<String>),
        OtherLog,
    }

    #[derive(Debug, Default, PartialEq)]
    struct Host(Vec<Own>);

    fn belongs(place: &Place<'_, Own>, fact: &Own) -> bool {
        match place {
            Place::Jobs => false,
            Place::Failures => matches!(fact, Own::Log(_) | Own::OtherLog),
            Place::Own(rule) => rule(fact),
        }
    }

    impl ScanFacts<Own> for Host {
        fn facts<'a>(&'a self) -> impl Iterator<Item = &'a Own>
        where
            Own: 'a,
        {
            self.0.iter()
        }

        fn place(&self, place: Place<'_, Own>) -> Result<Option<&Own>> {
            Ok(self.0.iter().find(|fact| belongs(&place, fact)))
        }

        fn place_mut(&mut self, place: Place<'_, Own>) -> Result<Option<&mut Own>> {
            Ok(self.0.iter_mut().find(|fact| belongs(&place, fact)))
        }

        fn fill(&mut self, place: Place<'_, Own>, fact: Option<Own>) -> Result<()> {
            self.0.retain(|other| !belongs(&place, other));
            self.0.extend(fact);
            Ok(())
        }

        fn add(&mut self, _: &str, _: MeasurementScope, fact: Own) {
            self.0.push(fact);
        }

        fn remove(&mut self, unwanted: &dyn Fn(&Own) -> bool) {
            self.0.retain(|fact| !unwanted(fact));
        }
    }

    pub trait Seen: ScanFacts<Own> {}

    impl<Scan: ScanFacts<Own>> Seen for Scan {}

    crate::scan_places! {
        Own in Seen;
        Settings(u32) => settings, edit settings_mut, set set_settings(u32);
        Log(String) at Place::Failures => log, set set_log(Box<String>);
    }

    #[test]
    fn each_name_reaches_only_the_place_of_its_own_fact() {
        let mut scan = Host::default();
        assert_eq!(settings(&scan), None);
        set_settings(&mut scan, Some(1)).unwrap();
        set_log(&mut scan, Some(Box::new("full".into()))).unwrap();
        *settings_mut(&mut scan).unwrap() += 1;
        assert_eq!((settings(&scan), log(&scan).map(String::as_str)), (Some(&2), Some("full")));
        set_settings(&mut scan, Some(3)).unwrap();
        assert_eq!(scan.0, [Own::Log(Box::new("full".into())), Own::Settings(Box::new(3))], "one fact for each place");
        set_settings(&mut scan, None).unwrap();
        assert_eq!((settings(&scan), log(&scan).is_some()), (None, true));
    }

    #[test]
    fn another_fact_in_a_shared_place_is_not_read_under_this_name_but_makes_room_for_it() {
        let mut scan = Host(vec![Own::OtherLog]);
        assert_eq!(log(&scan), None);
        set_log(&mut scan, Some(Box::new("full".into()))).unwrap();
        assert_eq!(scan.0, [Own::Log(Box::new("full".into()))]);
    }
}
