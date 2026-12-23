use super::{ActivityEvidence, ActivityObservation, ActivityWait, BTreeSet};
use culprit_protocol::ActivityWaitOwner;
use culprit_protocol::{
    MAX_BLOCKING_LOOKUPS, MAX_BLOCKING_PARTICIPANTS,
    activity::{BlockingClosureStatus, MAX_BLOCKING_DEPTH},
};

fn chain(length: usize) -> Vec<ActivityObservation> {
    (0..length)
        .map(|index| {
            let mut row = super::tests::request(&(index + 1).to_string());
            if index + 1 < length {
                row.wait = Some(ActivityWait {
                    class: None,
                    native_type: Some("LCK_M_X".into()),
                    elapsed_ms: Some(culprit_model::Counter::new(1)),
                    owners: vec![ActivityWaitOwner::Session {
                        id: (index + 2).to_string(),
                        generation: Some(row.key.session.generation.clone()),
                    }],
                    resources: None,
                    identified_resources: vec![],
                });
            }
            row
        })
        .collect()
}
#[test]
fn ordinary_and_bounded_context_share_generation_matching_and_preserve_complete_short_closures() {
    let rows = chain(3);
    let roots = BTreeSet::from([rows[0].key.clone()]);
    let ordinary =
        ActivityEvidence::context_for_engine(&rows, &roots, &culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let bounded = ActivityEvidence::bounded_context_for_engine(
        &rows,
        &roots,
        MAX_BLOCKING_PARTICIPANTS,
        &culprit_portable_roster::engine_ids::MSSQL,
    )
    .unwrap();
    assert_eq!(bounded.keys, ordinary);
    assert_eq!(bounded.closure.status, BlockingClosureStatus::Observed);
    let mut recycled = rows.clone();
    recycled[1].key.session.generation = "2020-01-01T07:05:00.1533333".into();
    let ordinary =
        ActivityEvidence::context_for_engine(&recycled, &roots, &culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let bounded = ActivityEvidence::bounded_context_for_engine(
        &recycled,
        &roots,
        MAX_BLOCKING_PARTICIPANTS,
        &culprit_portable_roster::engine_ids::MSSQL,
    )
    .unwrap();
    assert_eq!(bounded.keys, ordinary);
    assert_eq!(bounded.keys, roots, "a reused session number cannot supply an old owner");
}
#[test]
fn depth_and_participant_limits_remain_explicit_without_changing_ordinary_context() {
    let rows = chain(MAX_BLOCKING_DEPTH as usize + 2);
    let roots = BTreeSet::from([rows[0].key.clone()]);
    assert_eq!(
        ActivityEvidence::context_for_engine(&rows, &roots, &culprit_portable_roster::engine_ids::MSSQL).unwrap().len(),
        rows.len()
    );
    let bounded = ActivityEvidence::bounded_context_for_engine(
        &rows,
        &roots,
        MAX_BLOCKING_PARTICIPANTS,
        &culprit_portable_roster::engine_ids::MSSQL,
    )
    .unwrap();
    assert_eq!(bounded.keys.len(), MAX_BLOCKING_DEPTH as usize + 1);
    assert_eq!(bounded.closure.status, BlockingClosureStatus::DepthLimit);
    let bounded =
        ActivityEvidence::bounded_context_for_engine(&rows, &roots, 1, &culprit_portable_roster::engine_ids::MSSQL)
            .unwrap();
    assert_eq!(bounded.keys, roots);
    assert_eq!(bounded.closure.status, BlockingClosureStatus::ParticipantLimit);
}
#[test]
fn distinct_owner_lookups_are_bounded_and_cycles_do_not_duplicate_the_original() {
    let mut rows = chain(MAX_BLOCKING_LOOKUPS as usize + 2);
    let root = rows[0].key.clone();
    let owners = rows
        .iter()
        .skip(1)
        .take(MAX_BLOCKING_LOOKUPS as usize)
        .map(|row| ActivityWaitOwner::Session {
            id: row.key.session.id.clone(),
            generation: Some(row.key.session.generation.clone()),
        })
        .collect();
    rows[0].wait.as_mut().unwrap().owners = owners;
    for row in rows.iter_mut().skip(1) {
        row.wait = None;
    }
    let mut next_wait = rows[0].wait.as_ref().unwrap().clone();
    let extra_owner = &rows.last().unwrap().key.session;
    next_wait.owners = vec![ActivityWaitOwner::Session {
        id: extra_owner.id.clone(),
        generation: Some(extra_owner.generation.clone()),
    }];
    rows[1].wait = Some(next_wait);
    let roots = BTreeSet::from([root]);
    let selected = ActivityEvidence::bounded_context_for_engine(
        &rows,
        &roots,
        MAX_BLOCKING_PARTICIPANTS,
        &culprit_portable_roster::engine_ids::MSSQL,
    )
    .unwrap();
    assert_eq!(selected.keys.len(), MAX_BLOCKING_PARTICIPANTS as usize);
    assert_eq!(selected.closure.status, BlockingClosureStatus::LookupLimit);
    assert_eq!(
        ActivityEvidence::context_for_engine(&rows, &roots, &culprit_portable_roster::engine_ids::MSSQL).unwrap().len(),
        rows.len()
    );
    let mut cycle = chain(2);
    cycle[1].wait = cycle[0].wait.clone();
    cycle[1].wait.as_mut().unwrap().owners = vec![ActivityWaitOwner::Session {
        id: cycle[0].key.session.id.clone(),
        generation: Some(cycle[0].key.session.generation.clone()),
    }];
    let roots = BTreeSet::from([cycle[0].key.clone()]);
    let selected = ActivityEvidence::bounded_context_for_engine(
        &cycle,
        &roots,
        MAX_BLOCKING_PARTICIPANTS,
        &culprit_portable_roster::engine_ids::MSSQL,
    )
    .unwrap();
    assert_eq!(selected.keys.len(), 2);
    assert_eq!(selected.closure.status, BlockingClosureStatus::Observed);
}
#[test]
fn ambiguous_native_generations_and_invalid_bounds_are_refused_by_the_same_index_owner() {
    let mut rows = chain(2);
    let roots = BTreeSet::from([rows[0].key.clone()]);
    let mut recycled = rows[1].clone();
    recycled.key.session.generation = "2020-01-01T07:05:00.1533333".into();
    rows.push(recycled);
    assert!(ActivityEvidence::context_for_engine(&rows, &roots, &culprit_portable_roster::engine_ids::MSSQL).is_err());
    assert!(
        ActivityEvidence::bounded_context_for_engine(
            &rows,
            &roots,
            MAX_BLOCKING_PARTICIPANTS,
            &culprit_portable_roster::engine_ids::MSSQL
        )
        .is_err()
    );
    for cap in [0, MAX_BLOCKING_PARTICIPANTS + 1] {
        assert!(
            ActivityEvidence::bounded_context_for_engine(
                &[],
                &BTreeSet::new(),
                cap,
                &culprit_portable_roster::engine_ids::MSSQL
            )
            .is_err()
        );
    }
}
