//! Which capture a grant may come from.
use super::StatementGrantSnapshot;
use crate::{
    authority::fixture,
    plan_cache::reads::grants::{decode, fixture::layout, fixture::row},
    reads::DeclaredRead,
    test_support::saved::{Fact, Source, capture},
};

#[test]
fn grants_come_only_from_a_plain_capture_of_their_read_and_from_its_source() {
    let read = DeclaredRead::StatementGrants;
    let is_valid = |change: fn(&mut Source)| {
        let mut description = Source::snapshot(fixture::local().0, read.dataset(), read.source(), 1, false);
        description.name = read.capture().into();
        change(&mut description);
        let observations = vec![decode(&row(), &layout()).unwrap()];
        StatementGrantSnapshot { capture: capture("grants").capture, description, observations }.is_valid()
    };
    assert!(is_valid(|_| {}));
    assert!(!is_valid(|source| source.name = "another-capture".into()));
    assert!(!is_valid(|source| source.snapshot.sources[0].source = "another-source".into()));
    assert!(!is_valid(|source| source.scope = Some(Box::new(Fact::ReadableSecondaryRecoveryScope))));
}
