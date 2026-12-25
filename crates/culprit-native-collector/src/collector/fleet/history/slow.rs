//! Query texts and plans that the server didn't deliver although each was asked for alone. Such a body rests before it is
//! asked for again: an hour, then twice as long each time, at most a day. One of an interval's costliest queries starts
//! with a quarter of an hour. A changed one is asked for at once.
//! When several in a row don't arrive, the server is slow and not they. Then it is asked for none for a quarter of an
//! hour, for half an hour and then for an hour each time. After the two short rests one interval tries again by itself.
//! After a long one the first capture that is due anyway does, and the other intervals follow once a body arrives. So a
//! server that stays slow never has to deliver counters only because bodies are missing.
use chrono::{DateTime, TimeDelta, Utc};
use culprit_model::plan::PayloadUnavailable;
use culprit_protocol::query_definitions::hydration::{BodyVersion, MissingBody};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const FIRST_REST: TimeDelta = TimeDelta::hours(1);
/// The costliest queries are what a person looks for first.
const FIRST_PRIORITY_REST: TimeDelta = TimeDelta::minutes(15);
const LONGEST_REST: TimeDelta = TimeDelta::days(1);
const FIRST_SERVER_REST: TimeDelta = TimeDelta::minutes(15);
const LONGEST_SERVER_REST: TimeDelta = TimeDelta::hours(1);
/// So long after a long rest a capture tries again that is due anyway. Without new intervals there is none.
const SERVER_UNASKED: TimeDelta = TimeDelta::hours(1);
/// Nothing has asked for a body for so long after its rest, so nothing needs it any more.
const KEPT_UNASKED: TimeDelta = TimeDelta::days(1);
/// The saved progress has a limit of its own.
const MAX_BODIES: usize = 256;

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SlowBodies {
    bodies: Vec<SlowBody>,
    /// Stays until a body arrives.
    server: Option<SlowServer>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SlowServer {
    tries: u32,
    rests_until: DateTime<Utc>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SlowBody {
    /// What stays when its content changes.
    identity: String,
    digest: String,
    reason: PayloadUnavailable,
    /// It belonged to one of the costliest queries of an interval.
    priority: bool,
    tries: u32,
    rests_until: DateTime<Utc>,
}

/// What a read in vain means for the body that it asked for.
pub(super) struct Tried {
    pub rests_until: DateTime<Utc>,
    /// It was missing before, and for the same reason.
    pub was_known: bool,
}

/// Twice as long each time.
fn rest(first: TimeDelta, tries_before: u32, longest: TimeDelta) -> TimeDelta {
    (first * (1 << tries_before.min(7))).min(longest)
}

impl SlowBodies {
    /// It was asked for alone, and in vain.
    pub(super) fn failed(&mut self, missing: &MissingBody, reason: PayloadUnavailable, now: DateTime<Utc>) -> Tried {
        let version = &missing.version;
        let known = self.bodies.iter().find(|body| body.identity == version.identity);
        let priority = missing.priority || known.is_some_and(|body| body.priority);
        let known = known.filter(|body| body.digest == version.digest);
        let was_known = known.is_some_and(|body| body.reason == reason);
        let before = known.map_or(0, |body| body.tries);
        self.forget(version);
        let rests_until = now + rest(if priority { FIRST_PRIORITY_REST } else { FIRST_REST }, before, LONGEST_REST);
        self.bodies.push(SlowBody {
            identity: version.identity.clone(),
            digest: version.digest.clone(),
            reason,
            priority,
            tries: before.saturating_add(1),
            rests_until,
        });
        if self.bodies.len() > MAX_BODIES
            && let Some(soonest) = (0..self.bodies.len()).min_by_key(|index| self.bodies[*index].rests_until)
        {
            self.bodies.remove(soonest);
        }
        Tried { rests_until, was_known }
    }

    pub(super) fn was_read(&mut self, version: &BodyVersion) {
        self.forget(version);
        self.server = None;
    }

    fn forget(&mut self, version: &BodyVersion) {
        self.bodies.retain(|body| body.identity != version.identity);
    }

    pub(super) fn server_is_slow(&mut self, now: DateTime<Utc>) {
        let before = self.server.as_ref().map_or(0, |server| server.tries);
        let rests_until = now + rest(FIRST_SERVER_REST, before, LONGEST_SERVER_REST);
        self.server = Some(SlowServer { tries: before.saturating_add(1), rests_until });
    }

    pub(super) fn server_rests(&self, now: DateTime<Utc>) -> bool {
        self.server.as_ref().is_some_and(|server| now < server.rests_until)
    }

    /// Whether an interval that waits for the server may be read again because of its bodies.
    pub(super) fn wakes_waiting(&self, now: DateTime<Utc>) -> bool {
        self.server.as_ref().is_none_or(|server| {
            let was_short = rest(FIRST_SERVER_REST, server.tries.saturating_sub(1), LONGEST_SERVER_REST);
            let unasked = if was_short < LONGEST_SERVER_REST { TimeDelta::zero() } else { SERVER_UNASKED };
            server.rests_until + unasked <= now
        })
    }

    /// Takes out what rests now. Returns how long it is until the first of them may be asked for again.
    pub(super) fn leave_out(&mut self, missing: &mut Vec<MissingBody>, now: DateTime<Utc>) -> Option<TimeDelta> {
        self.bodies.retain(|body| now < body.rests_until + KEPT_UNASKED);
        let mut again: Option<TimeDelta> = None;
        missing.retain(|entry| {
            let known = self.bodies.iter().find(|body| body.digest == entry.version.digest);
            let Some(rest) = known.map(|body| body.rests_until - now).filter(|rest| *rest > TimeDelta::zero()) else {
                return true;
            };
            again = Some(again.map_or(rest, |sooner| sooner.min(rest)));
            false
        });
        again
    }

    /// Puts what was slow before behind the others, also when its content has changed since. Returns how many those are.
    pub(super) fn put_last(&mut self, missing: &mut [MissingBody]) -> usize {
        // Behind the others, its place no longer says that it belongs to one of the costliest queries.
        for entry in missing.iter().filter(|entry| entry.priority) {
            let known = self.bodies.iter_mut().find(|body| body.identity == entry.version.identity);
            known.into_iter().for_each(|body| body.priority = true);
        }
        let was_slow = |entry: &MissingBody| self.bodies.iter().any(|body| body.identity == entry.version.identity);
        missing.sort_by_key(was_slow);
        missing.iter().filter(|entry| was_slow(entry)).count()
    }

    /// Why each of them is missing, by its version.
    pub(super) fn reasons(&self) -> BTreeMap<String, PayloadUnavailable> {
        self.bodies.iter().map(|body| (body.digest.clone(), body.reason)).collect()
    }

    pub(super) fn resting(&self, now: DateTime<Utc>) -> u32 {
        let resting = self.bodies.iter().filter(|body| now < body.rests_until).count();
        u32::try_from(resting).unwrap_or(u32::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::plan::digest;
    use culprit_protocol::query_definitions::hydration::BodyKind;

    fn at(hours: i64) -> DateTime<Utc> {
        super::super::parse_time("2026-12-01T10:00:00Z").unwrap() + TimeDelta::hours(hours)
    }

    fn plan(id: u32, content: &str) -> BodyVersion {
        BodyVersion {
            kind: BodyKind::Plan,
            native_id: id.to_string(),
            identity: digest(&id.to_be_bytes()),
            digest: digest(format!("{id} {content}").as_bytes()),
            source_bytes: 1024,
        }
    }

    fn missing(versions: &[&BodyVersion]) -> Vec<MissingBody> {
        versions.iter().map(|version| usual(version)).collect()
    }

    fn usual(version: &BodyVersion) -> MissingBody {
        MissingBody { version: version.clone(), priority: false }
    }

    fn costliest(version: &BodyVersion) -> MissingBody {
        MissingBody { version: version.clone(), priority: true }
    }

    /// As a restart would find it.
    fn reopened(slow: &SlowBodies) -> SlowBodies {
        serde_json::from_slice(&serde_json::to_vec(slow).unwrap()).unwrap()
    }

    #[test]
    fn a_slow_body_rests_twice_as_long_each_time_and_at_most_a_day() {
        let slow_plan = plan(7, "one");
        let mut slow = SlowBodies::default();
        let mut now = at(0);
        for hours in [1, 2, 4, 8, 16, 24, 24] {
            slow.failed(&usual(&slow_plan), PayloadUnavailable::NotInTime, now);
            slow = reopened(&slow);
            let rest = TimeDelta::hours(hours);
            for (passed, left) in [(TimeDelta::zero(), rest), (rest - TimeDelta::seconds(1), TimeDelta::seconds(1))] {
                let mut queue = missing(&[&slow_plan, &plan(8, "one")]);
                assert_eq!(slow.leave_out(&mut queue, now + passed), Some(left));
                assert_eq!(queue, missing(&[&plan(8, "one")]), "the other one doesn't wait");
                assert_eq!(slow.resting(now + passed), 1);
            }
            now += rest;
            let mut queue = missing(&[&slow_plan]);
            assert_eq!(slow.leave_out(&mut queue, now), None);
            assert_eq!((queue.len(), slow.resting(now)), (1, 0), "it is asked for again");
            // Until it arrives, a capture says why it's missing.
            assert_eq!(slow.reasons(), [(slow_plan.digest.clone(), PayloadUnavailable::NotInTime)].into());
        }
        slow.was_read(&slow_plan);
        assert!(slow.reasons().is_empty());
        slow.failed(&usual(&slow_plan), PayloadUnavailable::NotInTime, now);
        assert_eq!(slow.leave_out(&mut missing(&[&slow_plan]), now), Some(TimeDelta::hours(1)));
    }

    #[test]
    fn only_a_new_reason_is_something_that_no_capture_says_yet() {
        use PayloadUnavailable::{NotInTime, Oversized};
        let (before, after) = (plan(7, "one"), plan(7, "two"));
        let mut slow = SlowBodies::default();
        for (version, reason, was_known, hours) in [
            (&before, NotInTime, false, 1),
            (&before, NotInTime, true, 2),
            (&before, Oversized, false, 4),
            (&before, Oversized, true, 8),
            (&after, Oversized, false, 1),
        ] {
            slow = reopened(&slow);
            let tried = slow.failed(&usual(version), reason, at(0));
            assert_eq!((tried.was_known, tried.rests_until), (was_known, at(hours)), "{reason:?}");
        }
        slow.was_read(&after);
        assert!(!slow.failed(&usual(&after), Oversized, at(0)).was_known);
    }

    #[test]
    fn a_body_of_a_costly_query_starts_with_a_quarter_of_an_hour() {
        let (one, changed) = (plan(7, "one"), plan(7, "two"));
        let mut slow = SlowBodies::default();
        let mut now = at(0);
        // From the second try on it's asked for behind the others, and nothing else says that it's a costly one.
        for (missing_body, minutes) in
            [costliest(&one), usual(&one), usual(&one), usual(&one)].into_iter().zip([15, 30, 60, 120])
        {
            slow.failed(&missing_body, PayloadUnavailable::NotInTime, now);
            slow = reopened(&slow);
            let rest = TimeDelta::minutes(minutes);
            assert_eq!(slow.leave_out(&mut missing(&[&one]), now), Some(rest));
            now += rest;
        }
        for minutes in [240, 480, 960, 1_440, 1_440] {
            slow.failed(&usual(&one), PayloadUnavailable::NotInTime, now);
            assert_eq!(slow.leave_out(&mut missing(&[&one]), now), Some(TimeDelta::minutes(minutes)));
        }
        // A changed one takes over that it's costly, and its rests begin anew.
        slow.failed(&usual(&changed), PayloadUnavailable::NotInTime, now);
        assert_eq!(slow.leave_out(&mut missing(&[&changed]), now), Some(TimeDelta::minutes(15)));
    }

    #[test]
    fn a_body_that_becomes_a_costly_one_later_rests_shorter_from_then_on() {
        let slow_plan = plan(7, "one");
        let mut slow = SlowBodies::default();
        slow.failed(&usual(&slow_plan), PayloadUnavailable::NotInTime, at(0));
        assert_eq!(slow.put_last(&mut [usual(&slow_plan)]), 1);
        slow.failed(&usual(&slow_plan), PayloadUnavailable::NotInTime, at(1));
        assert_eq!(slow.leave_out(&mut missing(&[&slow_plan]), at(1)), Some(TimeDelta::hours(2)));
        // Another one being costly says nothing about it.
        slow.put_last(&mut [costliest(&plan(8, "one")), usual(&slow_plan)]);
        slow.failed(&usual(&slow_plan), PayloadUnavailable::NotInTime, at(3));
        assert_eq!(slow.leave_out(&mut missing(&[&slow_plan]), at(3)), Some(TimeDelta::hours(4)));
        assert_eq!(slow.put_last(&mut [costliest(&slow_plan)]), 1);
        slow.failed(&usual(&slow_plan), PayloadUnavailable::NotInTime, at(7));
        assert_eq!(slow.leave_out(&mut missing(&[&slow_plan]), at(7)), Some(TimeDelta::hours(2)));
    }

    #[test]
    fn a_changed_body_is_asked_for_at_once_but_behind_the_others() {
        let (before, after) = (plan(7, "one"), plan(7, "two"));
        let mut slow = SlowBodies::default();
        slow.failed(&usual(&before), PayloadUnavailable::NotInTime, at(0));
        slow.failed(&usual(&before), PayloadUnavailable::NotInTime, at(1));
        let mut queue = missing(&[&after, &plan(8, "one"), &plan(9, "one")]);
        assert_eq!(slow.leave_out(&mut queue, at(1)), None);
        assert_eq!(slow.put_last(&mut queue), 1);
        assert_eq!(queue, missing(&[&plan(8, "one"), &plan(9, "one"), &after]));
        // It takes the place of the old one, and its rests begin anew.
        slow.failed(&usual(&after), PayloadUnavailable::Oversized, at(1));
        assert_eq!(slow.reasons(), [(after.digest.clone(), PayloadUnavailable::Oversized)].into());
        assert_eq!(slow.leave_out(&mut missing(&[&after]), at(1)), Some(TimeDelta::hours(1)));
    }

    #[test]
    fn the_first_rest_that_ends_brings_the_interval_back() {
        let (one, two) = (plan(1, "one"), plan(2, "one"));
        let mut slow = SlowBodies::default();
        slow.failed(&usual(&one), PayloadUnavailable::NotInTime, at(0));
        slow.failed(&usual(&one), PayloadUnavailable::NotInTime, at(1));
        slow.failed(&usual(&two), PayloadUnavailable::NotInTime, at(1));
        for versions in [[&one, &two], [&two, &one]] {
            assert_eq!(slow.leave_out(&mut missing(&versions), at(1)), Some(TimeDelta::hours(1)));
        }
        assert_eq!(slow.resting(at(1)), 2);
        assert_eq!(slow.resting(at(2)), 1);
    }

    #[test]
    fn a_slow_server_rests_longer_each_time_and_wakes_what_waits_once_a_body_arrives() {
        let slow_plan = plan(7, "one");
        let mut slow = SlowBodies::default();
        assert!(!slow.server_rests(at(0)) && slow.wakes_waiting(at(0)));
        slow.failed(&usual(&slow_plan), PayloadUnavailable::NotInTime, at(0));
        assert!(!slow.server_rests(at(0)), "one slow plan says nothing about the server");
        let second = TimeDelta::seconds(1);
        // After the short rests a waiting interval tries by itself, so a server that was slow for a moment costs little.
        for minutes in [15, 30] {
            slow.server_is_slow(at(0));
            slow = reopened(&slow);
            let end = at(0) + TimeDelta::minutes(minutes);
            assert!(slow.server_rests(end - second) && !slow.server_rests(end), "{minutes}");
            assert!(!slow.wakes_waiting(end - second) && slow.wakes_waiting(end), "{minutes}");
        }
        for _ in 0..2 {
            slow.server_is_slow(at(0));
            slow = reopened(&slow);
            assert!(slow.server_rests(at(1) - second) && !slow.server_rests(at(1)));
            // Without another capture meanwhile the waiting ones try by themselves.
            assert!(!slow.wakes_waiting(at(1)) && !slow.wakes_waiting(at(2) - second) && slow.wakes_waiting(at(2)));
        }
        slow.failed(&usual(&plan(8, "one")), PayloadUnavailable::NotInTime, at(1));
        assert!(!slow.wakes_waiting(at(1)), "nothing arrived");
        slow.was_read(&plan(9, "one"));
        assert!(slow.wakes_waiting(at(1)) && !slow.server_rests(at(0)));
        assert_eq!(slow.resting(at(1)), 1, "the slow plan of this hour goes on resting");
        slow.server_is_slow(at(1));
        assert!(!slow.server_rests(at(1) + TimeDelta::minutes(15)), "and the next time it's short again");
    }

    #[test]
    fn what_nobody_needs_is_forgotten_a_day_after_its_rest() {
        let slow_plan = plan(7, "one");
        let mut slow = SlowBodies::default();
        slow.failed(&usual(&slow_plan), PayloadUnavailable::NotInTime, at(0));
        slow.leave_out(&mut missing(&[&slow_plan]), at(25) - TimeDelta::seconds(1));
        assert_eq!(slow.reasons().len(), 1);
        slow.leave_out(&mut Vec::new(), at(25));
        assert!(slow.reasons().is_empty());
    }

    #[test]
    fn a_full_memory_gives_up_the_rest_that_ends_first() {
        let mut slow = SlowBodies::default();
        for id in 0..256 {
            slow.failed(
                &usual(&plan(id, "one")),
                PayloadUnavailable::NotInTime,
                at(0) + TimeDelta::minutes(i64::from(id)),
            );
        }
        assert_eq!(slow.reasons().len(), 256);
        slow.failed(&usual(&plan(256, "one")), PayloadUnavailable::NotInTime, at(5));
        assert_eq!(slow.reasons().len(), 256);
        assert!(!slow.reasons().contains_key(&plan(0, "one").digest));
        assert!(slow.reasons().contains_key(&plan(256, "one").digest));
        let saved = serde_json::to_vec(&slow).unwrap().len();
        assert!(saved < 80 * 1024, "{saved} bytes. All progress of a schedule may have 256 KiB");
    }
}
