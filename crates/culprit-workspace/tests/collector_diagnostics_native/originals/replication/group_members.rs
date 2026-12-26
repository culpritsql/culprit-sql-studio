//! A member of a MySQL group fails, and the group takes it off its list. Nobody can read of it any more that it's back.
use super::*;
use crate::capture_fixtures::group_replication::group_members_evidence;
use culprit_checks::following::open_end;
use culprit_protocol::diagnostic_revision::ReadLacks;

fn listed(index: u32, members: &[(&str, &str)]) -> Frame {
    let (source, records) = group_members_evidence(members);
    pressure_providers::group_at(index, source, records, None)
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
        let said = open_end(&gone).iter().map(|said| said.render()).collect::<Vec<_>>();
        assert!(said[0].starts_with("This server no longer lists c as a member of its group."), "{said:?}");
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
