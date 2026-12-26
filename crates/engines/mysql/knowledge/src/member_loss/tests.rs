use super::*;
use crate::diagnostic_incident::MysqlDiagnosticIncident;
use culprit_model::{CaptureIdentity, CaptureRevision, plan::digest};
use culprit_protocol::{REPRESENTATION_VERSION, TelemetryStream, batch_id, diagnostic_revision::NativeIncident};

const CHANNEL: &str = "group_replication_applier";

fn row(read: u32, group: &str, member: &str, state: &str, is_own: bool, members: Option<u32>) -> ListedMember {
    let revision =
        CaptureRevision { outbox_id: "box".into(), owner_epoch: "1".into(), sequence: (read + 1).to_string() };
    let capture = CaptureIdentity { observation_id: format!("read-{read}"), revision: Some(revision) };
    let stream = TelemetryStream::OperationalSamples;
    let key = mysql_group_point_key(MYSQL_GROUP_MEMBERS_SOURCE, group, CHANNEL, member).unwrap();
    ListedMember {
        reference: DiagnosticEvidenceRef {
            origin: Default::default(),
            batch_id: batch_id(&capture.observation_id, stream).unwrap(),
            capture,
            manifest_sha256: digest(b"manifest").into(),
            source_scope_id: digest(b"scope"),
            stream,
            native_key: NativeRecordIdentity::Operational { source: MYSQL_GROUP_MEMBERS_SOURCE.into(), key },
            record_id: digest(format!("{read} {member}").as_bytes()).into(),
            payload_sha256: digest(b"payload").into(),
            representation_version: REPRESENTATION_VERSION,
            row_ordinal: 0,
        },
        member: MysqlGroupMember {
            group_id: group.into(),
            member_id: member.into(),
            address: Some(format!("{member}.example:3306")),
            channel: CHANNEL.into(),
            observed_at: format!("2026-12-26T07:{:02}:00Z", read * 5),
            state: state.into(),
            role: None,
            version: None,
        },
        is_own,
        members,
    }
}

#[test]
fn the_rows_of_these_tests_have_references_like_those_of_a_capture() {
    assert!(row(0, "group", "a", "ONLINE", true, Some(1)).read().is_valid());
}

/// The list of the server `a` in a read that comes five minutes after the one before.
fn list(read: u32, members: &[(&str, &str)]) -> Option<GroupList> {
    let count = (members.len() > 1).then_some(members.len() as u32);
    GroupList::of(members.iter().map(|(id, state)| row(read, "group", id, state, *id == "a", count)).collect())
}

/// Who is missing after three lists.
fn gone(lists: [&[(&str, &str)]; 3]) -> Vec<String> {
    let [had, first, second] = [0, 1, 2].map(|read| list(read, lists[read as usize]).unwrap());
    second.losses(&had, &first).into_iter().map(|loss| loss.member.id).collect()
}

const NOBODY: [&str; 0] = [];
const ALL: &[(&str, &str)] = &[("a", "ONLINE"), ("b", "ONLINE"), ("c", "ONLINE")];
const WITHOUT_B: &[(&str, &str)] = &[("a", "ONLINE"), ("c", "ONLINE")];
const WITHOUT_C: &[(&str, &str)] = &[("a", "ONLINE"), ("b", "ONLINE")];

#[test]
fn a_member_that_two_lists_in_a_row_lack_is_gone() {
    assert_eq!(gone([ALL, WITHOUT_C, WITHOUT_C]), ["c"]);
    let copies: &[(&str, &str)] = &[("a", "ONLINE"), ("b", "ONLINE"), ("c", "RECOVERING")];
    assert_eq!(gone([copies, WITHOUT_C, WITHOUT_C]), ["c"], "it was in the group, although it still copied the data");
}

/// Somebody updates the servers one after the other. Each is away for a short time.
#[test]
fn members_that_are_missing_one_after_the_other_are_a_rolling_restart() {
    assert_eq!(gone([ALL, WITHOUT_B, WITHOUT_C]), NOBODY);
    assert_eq!(gone([ALL, WITHOUT_C, ALL]), NOBODY, "one list without it is not enough");
    assert_eq!(gone([ALL, ALL, WITHOUT_C]), NOBODY);
    let back: &[(&str, &str)] = &[("a", "ONLINE"), ("b", "ONLINE"), ("c", "RECOVERING")];
    assert_eq!(gone([ALL, WITHOUT_C, back]), NOBODY);
}

#[test]
fn another_member_in_its_place_leaves_no_trouble() {
    let replaced: &[(&str, &str)] = &[("a", "ONLINE"), ("b", "ONLINE"), ("d", "ONLINE")];
    assert_eq!(gone([ALL, WITHOUT_C, replaced]), NOBODY);
    let copies: &[(&str, &str)] = &[("a", "ONLINE"), ("b", "ONLINE"), ("d", "RECOVERING")];
    assert_eq!(gone([ALL, WITHOUT_C, copies]), ["c"], "the new one can't help yet");
}

/// The incident about a member that failed already goes on when the group takes it out.
#[test]
fn a_member_that_failed_before_has_its_incident_already() {
    for state in ["UNREACHABLE", "ERROR", "OFFLINE"] {
        let failed: &[(&str, &str)] = &[("a", "ONLINE"), ("b", "ONLINE"), ("c", state)];
        assert_eq!(gone([failed, WITHOUT_C, WITHOUT_C]), NOBODY, "{state}");
    }
}

#[test]
fn a_server_that_is_not_online_in_the_group_knows_nothing_about_the_others() {
    for state in ["OFFLINE", "ERROR", "RECOVERING", "UNREACHABLE"] {
        assert!(list(1, &[("a", state)]).is_none(), "{state}");
        assert!(list(1, &[("a", state), ("b", "ONLINE")]).is_none(), "{state}");
    }
    assert!(list(1, &[("b", "ONLINE"), ("c", "ONLINE")]).is_none(), "it isn't in its own list");
    let alone: &[(&str, &str)] = &[("a", "ONLINE")];
    assert_eq!(gone([ALL, alone, alone]), NOBODY, "a list of only itself says nothing about the others");
}

#[test]
fn a_part_of_a_list_lacks_nobody() {
    let part = |read| {
        let rows = WITHOUT_C.iter().map(|(id, state)| row(read, "group", id, state, *id == "a", Some(3)));
        GroupList::of(rows.collect()).unwrap()
    };
    let whole = |read, members| list(read, members).unwrap();
    assert!(whole(2, WITHOUT_C).losses(&whole(0, ALL), &part(1)).is_empty());
    assert!(part(2).losses(&whole(0, ALL), &whole(1, WITHOUT_C)).is_empty());
    let unknown = GroupList::of(ALL.iter().map(|(id, state)| row(0, "group", id, state, *id == "a", None)).collect());
    assert!(whole(2, WITHOUT_C).losses(&unknown.unwrap(), &whole(1, WITHOUT_C)).is_empty());
}

#[test]
fn lists_of_another_group_or_another_server_are_not_compared() {
    let of = |read, group: &str, own: &str, members: &[&str]| {
        let count = Some(members.len() as u32);
        GroupList::of(members.iter().map(|id| row(read, group, id, "ONLINE", *id == own, count)).collect()).unwrap()
    };
    let had = of(0, "group", "a", &["a", "b", "c"]);
    let losses = |group, own| of(2, group, own, &["a", "b"]).losses(&had, &of(1, group, own, &["a", "b"])).len();
    assert_eq!((losses("group", "a"), losses("another", "a"), losses("group", "b")), (1, 0, 0));
}

#[test]
fn a_loss_says_between_which_reads_it_was_and_that_nobody_knows_why() {
    let [had, first, second] = [(0, ALL), (1, WITHOUT_C), (2, WITHOUT_C)].map(|(at, of)| list(at, of).unwrap());
    let [loss] = second.losses(&had, &first).try_into().unwrap();
    assert_eq!((loss.members, loss.online), (3, 2));
    let title = loss.title().render();
    assert!(title.starts_with("Member c.example:3306 has been missing from its group since a time between"), "{title}");
    let details: Vec<_> = loss.recorded_details().iter().map(Message::render).collect();
    assert_eq!(details[0], "The group had 3 members with this one. Online in the last list: 2.");
    assert!(details[1].contains("don't show whether it crashed, lost its connection or was stopped"), "{details:?}");

    let evidence = loss.evidence();
    assert_eq!(evidence.subject(), &had.others[1].reference, "a later list can have the member again");
    assert_eq!((evidence.before, evidence.after), (&first.own.reference, &second.own.reference));
    assert!(second.ends(&loss) && !first.ends(&loss));
}

/// The row of the server that made the lists only shows that the member is gone.
#[test]
fn the_incident_is_about_the_row_of_the_member_and_no_other() {
    let [had, first, second] = [(0, ALL), (1, WITHOUT_C), (2, WITHOUT_C)].map(|(at, of)| list(at, of).unwrap());
    let [loss] = second.losses(&had, &first).try_into().unwrap();
    let subject = loss.evidence().subject().native_key.clone();
    let gone = MysqlDiagnosticIncident::GroupMemberGone { loss: Box::new(loss) };
    let judged = |row| (gone.can_open_from(row), gone.accepts_identity(row));
    assert_eq!(judged(&subject), (true, true));
    assert_eq!(judged(&second.own.reference.native_key), (false, true));
}

/// Whoever reads a saved loss can't look at the lists again.
#[test]
fn a_saved_loss_holds_together() {
    let [had, first, second] = [(0, ALL), (1, WITHOUT_C), (2, WITHOUT_C)].map(|(at, of)| list(at, of).unwrap());
    let [loss] = second.losses(&had, &first).try_into().unwrap();
    assert!(loss.is_valid());
    let broken = |change: fn(&mut GroupMemberLoss)| {
        let mut changed = loss.clone();
        change(&mut changed);
        !changed.is_valid()
    };
    assert!(broken(|loss| loss.online = loss.members), "nobody is missing");
    assert!(broken(|loss| loss.online = 0), "somebody made the lists");
    assert!(broken(|loss| loss.member.id = "b".into()), "the row is about another member");
    assert!(broken(|loss| loss.missing = loss.listed.clone()), "both from one read");
    assert!(broken(|loss| std::mem::swap(&mut loss.missing, &mut loss.still_missing)), "in the wrong order");
    assert!(broken(|loss| loss.missing.observed_at = "2026-12-26T07:06:01Z".into()), "a restart takes that long");
    assert!(!broken(|loss| loss.missing.observed_at = "2026-12-26T07:06:00Z".into()));
    assert!(broken(|loss| loss.still_missing.reference = loss.listed.reference.clone()), "the member is there again");
    assert!(broken(|loss| loss.still_missing.observed_at = "2026-12-26T08:05:01Z".into()), "more than an hour later");
}
