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
