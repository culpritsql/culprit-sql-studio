//! The lists of a small group, as its server `a` makes them.
use super::*;
use culprit_model::{CaptureIdentity, CaptureRevision, plan::digest};
use culprit_protocol::{REPRESENTATION_VERSION, TelemetryStream, batch_id};

pub(super) const ALL: &[(&str, &str)] = &[("a", "ONLINE"), ("b", "ONLINE"), ("c", "ONLINE")];
pub(super) const WITHOUT_C: &[(&str, &str)] = &[("a", "ONLINE"), ("b", "ONLINE")];

const CHANNEL: &str = "group_replication_applier";

pub(super) fn row(
    read: u32,
    group: &str,
    member: &str,
    state: &str,
    is_own: bool,
    members: Option<u32>,
) -> ListedMember {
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

/// The list of the server `a` in a read that comes five minutes after the one before.
pub(super) fn list(read: u32, members: &[(&str, &str)]) -> Option<GroupList> {
    let count = (members.len() > 1).then_some(members.len() as u32);
    GroupList::of(members.iter().map(|(id, state)| row(read, "group", id, state, *id == "a", count)).collect())
}

/// The third member was in the first list, and the two after it lack it.
pub fn lost_member() -> GroupMemberLoss {
    let [had, first, second] = [(0, ALL), (1, WITHOUT_C), (2, WITHOUT_C)].map(|(at, of)| list(at, of).unwrap());
    second.losses(&had, &first).remove(0)
}
