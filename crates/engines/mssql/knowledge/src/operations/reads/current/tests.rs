use super::{OperationalFrame, OperationalRequest, Populations, point, pool, reads::*};
use crate::{
    activity::reads::held::database_context::fixture::epoch_fields,
    capture_recipes::CaptureRead,
    reads::OwnRead,
    resources::log_rates::CONFIGURED_LOG_RATES_SOURCE,
    row::Val,
    sources::{CONFIGURED_LOG_RATES, DATABASE_PROPERTIES, SUSPECT_PAGES},
    test_support::{
        played::{Says, Session, opening_of, take},
        recorded::Recorded,
    },
};
use culprit_model::coverage::WhyPartial;
use culprit_protocol::{CollectionBudget, SourcePartition};
use std::collections::BTreeSet;

#[test]
fn a_read_declares_the_sources_of_its_families_and_no_others() {
    fn named(families: Vec<point::Family>, others: &[&'static str]) -> BTreeSet<&'static str> {
        families.into_iter().map(|family| family.source().name).chain(others.iter().copied()).collect()
    }
    // Both come with the proof of the database.
    let of_the_proof = [DATABASE_PROPERTIES.name, CONFIGURED_LOG_RATES.name];
    for (declared, read) in [
        (DatabaseOperational::SOURCES, named(point::families(), &of_the_proof)),
        (InstanceOperational::SOURCES, named(point::shared_families(), &[])),
        (PoolOperational::SOURCES, named(pool::FAMILIES.into(), &[])),
    ] {
        assert_eq!(declared.iter().copied().collect::<BTreeSet<_>>(), read);
        assert_eq!(declared.len(), read.len(), "a source stands twice in {declared:?}");
    }
}

#[test]
fn unselected_operational_families_never_collect_suspect_page_history() {
    let local = point::families().into_iter().find(|family| family.source().name == SUSPECT_PAGES.name).unwrap();
    assert!(matches!(local.availability(true), point::Availability::NotApplicable));
    assert!(point::shared_families().iter().all(|family| family.source().name != SUSPECT_PAGES.name));
}

/// The last question is whether one server gave all the answers. If it gets no time, no row counts.
#[test]
fn another_source_is_asked_only_if_the_last_question_still_gets_its_time() {
    let has_time = |too_slow, total_timeout_ms| {
        let budget = CollectionBudget { statement_timeout_ms: 1_000, total_timeout_ms, ..CollectionBudget::default() };
        Populations { too_slow, ..Populations::new(&budget, None) }.has_time()
    };
    assert!(has_time(false, 60_000));
    assert!(!has_time(true, 60_000), "a second statement that is too slow would end the session");
    assert!(!has_time(true, 0));
}

/// The limits of the log belong to one server. A login in Azure that sees neither when it started nor everybody's sessions
/// knows only the database, and the answer says that nobody knows whose limits they are.
#[tokio::test]
async fn the_limits_of_the_log_say_if_nobody_knows_whose_they_are() {
    let read = CaptureRead::own::<DatabaseOperational>();
    let mut seen = [0, 0];
    let hidden = || {
        let fields = epoch_fields(false).into_iter().chain([("database_wide", Val::Int(0))]);
        fields.map(|(column, value)| Says(0..usize::MAX, column, value))
    };
    for server in Recorded::of(&read) {
        for says in [vec![], hidden().collect()] {
            let mut io = Session::saying(&server, says);
            let taken = take(OperationalRequest, opening_of(read.limit, &server), &mut io).await;
            let OperationalFrame { context, sources, .. } = taken.unwrap().frame;
            let limits = sources.iter().find(|source| source.source == CONFIGURED_LOG_RATES_SOURCE).unwrap();
            if limits.records == 0 {
                continue;
            }
            let is_unknown = context.partition == SourcePartition::Target;
            let why = is_unknown.then_some(WhyPartial::UnknownServer);
            assert_eq!((limits.why_partial, limits.complete_scope), (why, !is_unknown), "{limits:?}");
            seen[usize::from(is_unknown)] += 1;
        }
    }
    assert!(seen.iter().all(|servers| *servers > 0), "{seen:?}");
}

/// Two databases of a pool wait in the same queues. Their incidents become one only if both reads name the same process.
#[tokio::test]
async fn a_database_in_a_pool_names_the_process_that_it_shares() {
    let read = CaptureRead::own::<DatabaseOperational>();
    let mut shared = 0;
    for server in Recorded::of(&read).iter().filter(|server| server.is_a_database_in_a_pool()) {
        let ask = async |says: Vec<Says>| {
            let mut io = Session::saying(server, says);
            take(OperationalRequest, opening_of(read.limit, server), &mut io).await.unwrap().frame.shared_with
        };
        let process = ask(vec![]).await;
        assert!(process.is_some_and(|process| process.is_qualified()), "{:?}", server.product);
        let hidden = epoch_fields(false).into_iter().map(|(column, value)| Says(0..usize::MAX, column, value));
        assert_eq!(ask(hidden.collect()).await, None, "{:?}", server.product);
        shared += 1;
    }
    assert!(shared > 0);
}
