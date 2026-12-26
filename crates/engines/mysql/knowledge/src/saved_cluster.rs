//! What two saved captures in a row say about a Galera node or a replication group. One alone can show a moment that is
//! already over.

use culprit_model::{LocalizedText, message, parse_utc_instant};

use crate::{
    galera::{ClusterHealth, GroupMember, MariadbGaleraPoint, RecentPause},
    group_replication::MysqlGroupMember,
    incidents::group_recovered,
};

/// A share of a shorter time says little: a single flow-control pause can fill it.
const PAUSE_MIN_SECONDS: f64 = 300.0;

/// What the captures show together.
pub struct Lasting {
    pub health: Option<ClusterHealth>,
    /// Something can't be judged yet: this capture alone shows it, or there is none before it to compare with.
    pub unconfirmed: bool,
}

pub fn missing_confirmation() -> LocalizedText {
    message!("check.cluster_health.unconfirmed").into()
}

pub fn of_node(now: &MariadbGaleraPoint, before: Option<&MariadbGaleraPoint>) -> Lasting {
    let mut health = now.health();
    let earlier = before.map(MariadbGaleraPoint::health);
    if health.out_of_service() && !earlier.is_some_and(|earlier| earlier.out_of_service()) {
        return Lasting { health: None, unconfirmed: true };
    }
    // The node's own share counts since its start, so it can't show whether the cluster waits now.
    health.flow_control_paused = None;
    health.recent_pause = before.and_then(|before| recent_pause(now, before));
    Lasting { unconfirmed: health.recent_pause.is_none(), health: Some(health) }
}

/// `None` if the captures are too close together, or the counter started again between them.
fn recent_pause(now: &MariadbGaleraPoint, before: &MariadbGaleraPoint) -> Option<RecentPause> {
    let (from, until) = (parse_utc_instant(&before.observed_until), parse_utc_instant(&now.observed_from));
    let seconds = (until.ok()? - from.ok()?).num_milliseconds() as f64 / 1000.0;
    if seconds < PAUSE_MIN_SECONDS {
        return None;
    }
    let paused = now.paused_nanoseconds?.get().checked_sub(before.paused_nanoseconds?.get())?;
    Some(RecentPause { share: (paused as f64 / 1e9 / seconds).min(1.0), seconds })
}

/// `before` is `None` if there is no complete list from the capture before.
pub fn of_group(now: &[&MysqlGroupMember], before: Option<&[&MysqlGroupMember]>) -> Lasting {
    let absent: Vec<_> = now.iter().filter(|member| !group_recovered(member)).collect();
    let was_absent = |member: &MysqlGroupMember| {
        let same = |earlier: &&&MysqlGroupMember| earlier.member_id == member.member_id;
        before.and_then(|before| before.iter().find(same)).is_some_and(|earlier| !group_recovered(earlier))
    };
    let lasting: Vec<_> = absent
        .iter()
        .filter(|member| was_absent(member))
        .map(|member| GroupMember { id: member.member_id.clone(), state: member.state.clone() })
        .collect();
    let unconfirmed = lasting.len() < absent.len();
    let health = ClusterHealth { absent_members: Some(lasting), ..Default::default() };
    Lasting { health: Some(health), unconfirmed }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::Counter;

    fn node(at: &str, paused_seconds: u64, primary: bool) -> MariadbGaleraPoint {
        MariadbGaleraPoint {
            observed_from: format!("2026-10-11T{at}:00Z"),
            observed_until: format!("2026-10-11T{at}:01Z"),
            available_variables: Vec::new(),
            ready: Some(primary),
            connected: Some(true),
            component_status: Some(if primary { "Primary" } else { "Non-Primary" }.into()),
            local_state: Some("4".into()),
            local_state_comment: Some("Synced".into()),
            cluster_size: Some(Counter::new(3)),
            cluster_state_uuid: None,
            local_state_uuid: None,
            node_uuid: None,
            receive_queue: Some(Counter::new(0)),
            send_queue: Some(Counter::new(0)),
            certification_failures: None,
            applier_aborts: None,
            replays: None,
            local_commits: None,
            paused_fraction: Some("0.5".into()),
            paused_nanoseconds: Some(Counter::new(paused_seconds * 1_000_000_000)),
        }
    }

    #[test]
    fn a_node_is_out_of_service_only_when_two_captures_say_so() {
        let (down, up) = (|at| node(at, 0, false), |at| node(at, 0, true));
        for before in [None, Some(up("11:45"))] {
            let found = of_node(&down("12:00"), before.as_ref());
            assert!(found.health.is_none() && found.unconfirmed);
        }
        let lasting = of_node(&down("12:00"), Some(&down("11:45")));
        assert_eq!(lasting.health.unwrap().ready, Some(false));
        // It started again in between, so its counters did too. It still can't serve.
        let restarted = of_node(&down("12:00"), Some(&node("11:45", 5_000, false)));
        assert!(restarted.unconfirmed && restarted.health.unwrap().is_known());
        let back = of_node(&up("12:00"), Some(&down("11:45")));
        assert!(!back.health.unwrap().out_of_service() && !back.unconfirmed);
    }

    #[test]
    fn a_pause_is_measured_between_two_captures_that_are_far_enough_apart() {
        let pause = |before: MariadbGaleraPoint| {
            let found = of_node(&node("12:00", 1_000, true), Some(&before));
            let health = found.health.unwrap();
            // The share since the start of the node never comes through.
            assert_eq!(health.flow_control_paused, None);
            assert_eq!(found.unconfirmed, health.recent_pause.is_none());
            health.recent_pause.map(|pause| (pause.share * 899.0).round())
        };
        assert_eq!(pause(node("11:45", 910, true)), Some(90.0));
        assert_eq!(pause(node("11:45", 1_000, true)), Some(0.0));
        assert_eq!(pause(node("11:56", 910, true)), None);
        // The node started again, so its counter did too.
        assert_eq!(pause(node("11:45", 5_000, true)), None);
        assert!(of_node(&node("12:00", 1_000, true), None).health.unwrap().recent_pause.is_none());
    }

    fn member(id: &str, state: &str) -> MysqlGroupMember {
        MysqlGroupMember {
            group_id: "group".into(),
            member_id: id.into(),
            channel: "group_replication_applier".into(),
            observed_at: "2026-10-11T12:00:00Z".into(),
            state: state.into(),
            role: None,
            version: None,
        }
    }

    #[test]
    fn a_member_counts_as_absent_only_when_the_capture_before_shows_it_too() {
        let judge = |now: &[(&str, &str)], before: Option<&[(&str, &str)]>| {
            let members = |list: &[(&str, &str)]| list.iter().map(|(id, state)| member(id, state)).collect::<Vec<_>>();
            let (now, before) = (members(now), before.map(members));
            let before: Option<Vec<_>> = before.as_ref().map(|before| before.iter().collect());
            let found = of_group(&now.iter().collect::<Vec<_>>(), before.as_deref());
            let absent = found.health.unwrap().absent_members.unwrap();
            (
                absent.into_iter().map(|member| format!("{} {}", member.id, member.state)).collect::<Vec<_>>(),
                found.unconfirmed,
            )
        };
        let nothing = Vec::<String>::new();
        assert_eq!(judge(&[("a", "ONLINE"), ("b", "ERROR")], None), (nothing.clone(), true));
        assert_eq!(judge(&[("b", "ERROR")], Some(&[("b", "ONLINE")])), (nothing.clone(), true));
        assert_eq!(judge(&[("b", "ERROR")], Some(&[("a", "ERROR")])), (nothing.clone(), true));
        assert_eq!(judge(&[("b", "ONLINE")], Some(&[("b", "ERROR")])), (nothing.clone(), false));
        assert_eq!(judge(&[("b", "ONLINE")], None), (nothing, false));
        // It counts from the first state that isn't online, and the finding names the present one.
        assert_eq!(judge(&[("b", "ERROR")], Some(&[("b", "UNREACHABLE")])), (vec!["b ERROR".to_owned()], false));
    }
}
