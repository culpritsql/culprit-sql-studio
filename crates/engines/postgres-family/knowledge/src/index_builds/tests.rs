use super::{INCOMPLETE, IndexBuild, LEFT, RUNNING};
use culprit_model::IndexState;

/// Only what the read saw to be left behind may be dropped. A word that nobody knows proves nothing.
#[test]
fn an_index_is_a_leftover_only_if_somebody_looked_for_its_build() {
    let told = |usable, answer| {
        let build = IndexBuild::of(usable, answer);
        (build.is_disabled(), build.state(), build.counts_reads())
    };
    assert_eq!(told(true, None), (false, None, true));
    assert_eq!(told(false, Some(RUNNING)), (false, Some(IndexState::Building), false));
    assert_eq!(told(false, Some(LEFT)), (true, None, true));
    assert_eq!(told(false, Some(INCOMPLETE)), (true, Some(IndexState::Incomplete), false), "it has parts to come");
    for unknown in [None, Some(""), Some("LEFT")] {
        assert_eq!(told(false, unknown), (true, Some(IndexState::MaybeBuilding), false), "{unknown:?}");
    }
}
