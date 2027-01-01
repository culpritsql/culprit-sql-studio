//! A member of a MySQL group fails, and the group takes it off its list. Nobody can read of it any more that it's back.
use super::*;
use crate::capture_fixtures::group_replication::{group_members_evidence, group_read_at};
use culprit_checks::following::left_open;
use culprit_protocol::diagnostic_revision::ReadLacks;

/// The list is read every five minutes.
fn listed(index: u32, members: &[(&str, &str)]) -> Frame {
    let times = [0, 1].map(|second| format!("2020-01-01T12:{:02}:0{second}Z", index * 5));
    let (source, records) = group_read_at(group_members_evidence(members), times);
    Frame { source, records }
}

/// What becomes of the incident about the third member, after each of these lists.
fn after(state: &str, lists: &[&[(&str, &str)]]) -> DiagnosticEpisode {
    let first = listed(0, &[("a", "ONLINE"), ("b", "ONLINE"), ("c", state)]);
    let mut seen = observe(&first.source, &first.records, None, "opened");
    assert_eq!(seen.checkpoint.episodes.len(), 1);
    let id = seen.checkpoint.episodes[0].id.clone();
    for (index, members) in lists.iter().enumerate() {
        let next = listed(index as u32 + 1, members);
        seen = observe(&next.source, &next.records, Some(&seen.checkpoint), &format!("read-{index}"));
    }
    seen.revisions
        .iter()
        .map(|revision| &revision.episode)
        .chain(&seen.checkpoint.episodes)
        .find(|episode| episode.id == id)
        .expect("the incident is still the same one")
        .clone()
}

const TWO: &[(&str, &str)] = &[("a", "ONLINE"), ("b", "ONLINE")];

#[test]
fn a_member_that_the_group_took_out_is_not_back_and_the_incident_says_what_that_means() {
    for state in ["UNREACHABLE", "ERROR"] {
        let gone = after(state, &[TWO]);
        assert_eq!(gone.lifecycle, DiagnosticLifecycle::Uncertain, "{state}");
        assert_eq!(gone.unseen_end.as_ref().map(|unseen| &unseen.why), Some(&ReadLacks::Row));
        let said = left_open(&gone).iter().map(|said| said.render()).collect::<Vec<_>>();
        assert!(
            said[0].starts_with("This server no longer lists c.example:3306 as a member of its group."),
            "{said:?}"
        );
        assert_eq!(said[1], "The incident is over as soon as the group has 3 members online again.");
        assert!(said[2].starts_with("The trouble was last seen at"), "{said:?}");
    }
}

#[test]
fn the_same_member_or_another_one_in_its_place_ends_the_incident() {
    let back: &[(&str, &str)] = &[("a", "ONLINE"), ("b", "ONLINE"), ("c", "ONLINE")];
    let replaced: &[(&str, &str)] = &[("a", "ONLINE"), ("b", "ONLINE"), ("d", "ONLINE")];
    for whole in [back, replaced] {
        assert_eq!(after("UNREACHABLE", &[TWO, whole]).lifecycle, DiagnosticLifecycle::Resolved, "{whole:?}");
    }
    // The new one still copies the data.
    let copying: &[(&str, &str)] = &[("a", "ONLINE"), ("b", "ONLINE"), ("d", "RECOVERING")];
    assert_eq!(after("UNREACHABLE", &[TWO, copying]).lifecycle, DiagnosticLifecycle::Uncertain);
    assert_eq!(after("UNREACHABLE", &[TWO, copying, replaced]).lifecycle, DiagnosticLifecycle::Resolved);
}

/// The number of members is what the first read had. The incident stays the same one when the list gets shorter.
#[test]
fn a_shorter_list_that_still_has_the_member_belongs_to_the_same_incident() {
    let shorter: &[(&str, &str)] = &[("a", "ONLINE"), ("c", "UNREACHABLE")];
    let still = after("UNREACHABLE", &[shorter]);
    assert_eq!(still.lifecycle, DiagnosticLifecycle::Active);
    let two: &[(&str, &str)] = &[("a", "ONLINE"), ("d", "ONLINE")];
    assert_eq!(after("UNREACHABLE", &[shorter, two]).lifecycle, DiagnosticLifecycle::Uncertain, "there were three");
}

/// A server that left its group lists only itself, so its list says nothing about the size of the group.
#[test]
fn a_server_that_only_lists_itself_does_not_know_how_many_there_were() {
    let alone = listed(0, &[("a", "ERROR")]);
    let opened = observe(&alone.source, &alone.records, None, "opened");
    let [episode] = opened.checkpoint.episodes.as_slice() else { panic!("one incident") };
    let joined = listed(1, &[("a", "RECOVERING"), ("b", "ONLINE"), ("c", "ONLINE")]);
    let next = observe(&joined.source, &joined.records, Some(&opened.checkpoint), "joining");
    let still = next.checkpoint.episodes.iter().find(|open| open.id == episode.id).unwrap();
    assert_eq!(still.lifecycle, DiagnosticLifecycle::Uncertain, "the others being online doesn't bring it back");
}

/// The server that makes the lists.
const OWN: &str = "bbbbbbbb-0000-4000-8000-000000000002";
const ALL: &[(&str, &str)] = &[(OWN, "ONLINE"), ("b", "ONLINE"), ("c", "ONLINE")];
const WITHOUT_B: &[(&str, &str)] = &[(OWN, "ONLINE"), ("c", "ONLINE")];
const WITHOUT_C: &[(&str, &str)] = &[(OWN, "ONLINE"), ("b", "ONLINE")];

/// What the collector says after each of these lists, and what the archive reads again.
async fn incidents_after(lists: &[&[(&str, &str)]]) -> Vec<Vec<DiagnosticEpisode>> {
    let mut history = sealed_history::SealedHistory::new().await;
    let mut said = Vec::new();
    for (index, members) in lists.iter().enumerate() {
        let capture = history.capture(listed(index as u32, members)).await;
        let revisions = history.analyze_and_replay(&capture).await;
        for revision in &revisions {
            let rows = revision.episode.signal.counter_interval().unwrap().evidence();
            assert!(rows.prerequisites().all(|row| revision.inputs.contains(row)), "the archive keeps all three lists");
        }
        said.push(revisions.into_iter().map(|revision| revision.episode).collect());
    }
    said
}

/// Most reads come too late to see that a member failed. They only see that the group doesn't list it any more.
#[tokio::test]
async fn a_member_that_two_lists_in_a_row_lack_opens_one_incident_that_ends_when_it_is_back() {
    let [first, second, opened, still, back] =
        incidents_after(&[ALL, WITHOUT_C, WITHOUT_C, WITHOUT_C, ALL]).await.try_into().unwrap();
    assert!(first.is_empty() && second.is_empty(), "one list without it is not enough");

    let [opened] = opened.as_slice() else { panic!("one incident, not {opened:?}") };
    assert_eq!(opened.lifecycle, DiagnosticLifecycle::Active);
    let DiagnosticSignal::OriginalObservation { condition, native_key } = &opened.signal else { panic!() };
    let evidence = opened.signal.counter_interval().unwrap().evidence();
    assert_eq!(native_key, &evidence.baseline().unwrap().native_key, "it's about the member, not about who looked");
    assert_ne!(native_key, &opened.first.native_key);
    let title = condition.investigation_label().render();
    assert!(title.starts_with("Member c.example:3306 has been missing from its group since a time between"), "{title}");

    let [still] = still.as_slice() else { panic!("the same incident, not {still:?}") };
    assert_eq!((&still.id, still.lifecycle), (&opened.id, DiagnosticLifecycle::Uncertain));
    let said = left_open(still).iter().map(|said| said.render()).collect::<Vec<_>>();
    assert!(said[0].starts_with("Its group still runs without c.example:3306."), "{said:?}");

    let [back] = back.as_slice() else { panic!("the same incident, not {back:?}") };
    assert_eq!((&back.id, back.lifecycle), (&opened.id, DiagnosticLifecycle::Resolved));
}

/// During an upgrade the servers restart one after the other.
#[tokio::test]
async fn a_rolling_restart_opens_nothing() {
    let copies: &[(&str, &str)] = &[(OWN, "ONLINE"), ("b", "ONLINE"), ("c", "RECOVERING")];
    for said in incidents_after(&[ALL, WITHOUT_B, WITHOUT_C, copies, ALL]).await {
        assert!(said.is_empty(), "{said:?}");
    }
}

/// A new member has another ID. The incident is over when the group is whole again.
#[tokio::test]
async fn another_member_in_its_place_ends_the_incident() {
    let replaced: &[(&str, &str)] = &[(OWN, "ONLINE"), ("b", "ONLINE"), ("d", "ONLINE")];
    let said = incidents_after(&[ALL, WITHOUT_C, WITHOUT_C, replaced]).await;
    assert_eq!(said[3][0].lifecycle, DiagnosticLifecycle::Resolved);
}
