use super::*;
use crate::{
    CollectionBudget, RetainedPointFamily, TelemetryStream,
    activity::{
        AskedChain, ChainMember,
        focused_requests::{Point, named_request},
    },
    source_read::tests::episode::{Asked, Never},
};

/// This engine has no data of its own to ask for.
impl NativeDatasetRules for Never {
    fn validate_plain_subject(self, _: &CollectionSubject) -> Result<()> {
        match self {}
    }
    fn streams(self) -> &'static [TelemetryStream] {
        match self {}
    }
    fn permits_plain_capture(self) -> bool {
        match self {}
    }
    fn retained_point_family(self) -> Option<RetainedPointFamily> {
        match self {}
    }
    fn repeats_every(self) -> Option<u32> {
        match self {}
    }
}
impl SnapshotAdmission<Point> for Never {
    fn permits_settings_source(_: &str, _: &CollectionSubject) -> bool {
        false
    }
    fn validate_focus(
        _: DatasetFields<Self>,
        _: &SnapshotSelectionFocus<Point>,
        _: Option<&SourcePartition>,
        _: &CollectionSubject,
    ) -> Result<()> {
        Err(invalid_page())
    }
}
impl SelectionTarget<Never, Point> for Never {
    type Recipe = ();
    fn selection_recipe_kind(&self, _: DatasetFields<Never>) -> Option<()> {
        match *self {}
    }
    fn is_valid_snapshot_selection(&self, _: &CollectionSubject, _: DatasetFields<Never>) -> bool {
        match *self {}
    }
    fn selection_activity_focus(&self) -> Option<&ActivityRequestFocus<Point>> {
        match *self {}
    }
    fn selection_requires_authenticated_parent(&self) -> bool {
        match *self {}
    }
}

/// Otherwise the server is asked who blocks a request that waits for nobody, or about more sessions than one read may ask.
#[test]
fn the_question_who_waits_for_whom_needs_a_waiting_request_and_a_chain_that_fits_it() {
    let accepts = |waits, chain| {
        let request = named_request(waits);
        let selection = CollectionSelection::<Never, Point, Never, Asked, SourceReadExecutionScope>::Activity {
            focus: Some(Box::new(request)),
            chain,
        };
        let budget = CollectionBudget::default();
        CollectionRequestFields { subject: CollectionSubject::Database, selection, budget }.validate().is_ok()
    };
    let itself = AskedChain { members: vec![ChainMember::of(&named_request(true).original)], ..AskedChain::default() };
    assert!(accepts(true, AskedChain::default()));
    assert!(!accepts(false, AskedChain::default()), "it waits for nobody");
    assert!(!accepts(true, itself), "it can't block itself");
}
