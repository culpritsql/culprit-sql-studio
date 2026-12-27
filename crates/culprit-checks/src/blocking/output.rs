//! A recorded dependency can establish a same-point output wait only with one matching native request.
use culprit_model::{
    ActivityKey, Counter, Digest, Result,
    blocking::{OutputBlockingIssue, OutputBlockingStatus},
    error_detail::CollectionStop,
    waits::WaitMechanism,
};
use culprit_protocol::{
    activity::{ActivityPoint, ActivitySession, ActivityWaitOwner},
    blocking::{
        BlockingFrame,
        output::{OutputBlockingCase, OutputBlockingDependency, OutputBlockingEvidence, OutputLock, OutputPoint},
    },
    wait_semantics::WaitRules,
};
use std::collections::BTreeSet;

/// Whether `waiter` waits for a session that is still sending results to its client.
pub fn output_blocking<S: ActivitySession, L: OutputLock>(
    frame: &BlockingFrame<'_, ActivityPoint<S, L>>,
    waiter: &ActivityKey,
    rules: &WaitRules,
) -> Result<OutputBlockingEvidence<L::Relation>> {
    let mut issues = BTreeSet::new();
    let mut cases = Vec::new();
    if !frame.qualified {
        issues.insert(OutputBlockingIssue::UnqualifiedOriginal);
    }
    if !frame.read_complete {
        issues.insert(OutputBlockingIssue::IncompleteRead);
    }
    if issues.is_empty() {
        let Some(row) = frame.index.by_key().get(waiter).filter(|row| row.waiting_on_lock == Some(true)) else {
            return Ok(OutputBlockingEvidence {
                status: OutputBlockingStatus::Unavailable,
                cases,
                issues: vec![OutputBlockingIssue::PointChanged],
            });
        };
        for edge in frame
            .index
            .blocking_observations()
            .iter()
            .filter(|edge| edge.waiter == *waiter && !edge.reports_waiter_session_id())
        {
            if !edge.owner_observed || edge.owner.session().is_none() {
                issues.insert(OutputBlockingIssue::OwnerContextMissing);
                continue;
            }
            let Some(point) = dependency(row, &edge.owner, &mut issues) else { continue };
            if let Some(case) = qualify(frame, rules, waiter, point, &mut issues)? {
                cases.push(case);
            }
        }
    }
    let status = if !cases.is_empty() {
        OutputBlockingStatus::Observed
    } else if issues.is_empty() {
        OutputBlockingStatus::NotEstablished
    } else {
        OutputBlockingStatus::Unavailable
    };
    Ok(OutputBlockingEvidence { status, cases, issues: issues.into_iter().collect() })
}

fn qualify<S: ActivitySession, L: OutputLock>(
    frame: &BlockingFrame<'_, ActivityPoint<S, L>>,
    rules: &WaitRules,
    waiter: &ActivityKey,
    point: Dependency<'_, L::Relation>,
    issues: &mut BTreeSet<OutputBlockingIssue>,
) -> Result<Option<OutputBlockingCase<L::Relation>>> {
    let Dependency { point, label } = point;
    let owner = point.owner;
    if !owner.complete_request_population || owner.current_requests.is_none() {
        issues.insert(OutputBlockingIssue::UnknownRequestPopulation);
        return Ok(None);
    }
    if owner.current_requests != Some(Counter::new(1)) {
        if owner.current_requests != Some(Counter::new(0)) {
            issues.insert(OutputBlockingIssue::MultipleCurrentRequests);
        }
        return Ok(None);
    }
    if !owner.has_single_current_request() || owner.statement.is_none() {
        issues.insert(OutputBlockingIssue::UnqualifiedStatement);
        return Ok(None);
    }
    let actor = owner.actor.as_ref().ok_or_else(invalid_output)?;
    // A session-only or idle participant cannot confirm the active point from the wait edge.
    if !frame.index.sole_session_member(&actor.session).is_some_and(|row| owner.matches_row(row, frame.index)) {
        issues.insert(OutputBlockingIssue::PointChanged);
        return Ok(None);
    }
    let Some(native) = owner.native_wait.as_deref() else {
        issues.insert(OutputBlockingIssue::UnknownNativeWait);
        return Ok(None);
    };
    if rules.mechanism(native) != Some(WaitMechanism::ClientResultOutput) {
        return Ok(None);
    }
    let key = Digest::json(&("native-output-blocking-v1", frame.scope_id, point.observed_at, waiter, owner))
        .map_err(|_| invalid_output())?;
    Ok(Some(OutputBlockingCase {
        key: key.into_string(),
        observed_at: point.observed_at.into(),
        waiter: waiter.clone(),
        owner: owner.clone(),
        dependency: point.kind,
        object_label: label,
    }))
}

struct Dependency<'a, R> {
    point: OutputPoint<'a, R>,
    label: Option<String>,
}

fn dependency<'a, S, L: OutputLock>(
    waiter: &'a ActivityPoint<S, L>,
    owner: &ActivityWaitOwner,
    issues: &mut BTreeSet<OutputBlockingIssue>,
) -> Option<Dependency<'a, L::Relation>> {
    let mut found = None;
    let mut ambiguous = false;
    for lock in waiter.wait.iter().flat_map(|wait| wait.resources.iter().flatten()) {
        let Some(native) = lock.native.as_deref() else { continue };
        match native.output_for(owner) {
            Ok(Some(point)) => {
                if found.is_some() {
                    ambiguous = true;
                    continue;
                }
                let label = match &point.kind {
                    OutputBlockingDependency::GrantedRelation { .. } => lock.object.clone(),
                    OutputBlockingDependency::NativeSession => None,
                };
                found = Some(Dependency { point, label });
            }
            Ok(None) => {}
            Err(issue) => {
                issues.insert(issue);
            }
        }
    }
    if ambiguous {
        issues.insert(OutputBlockingIssue::PointChanged);
        return None;
    }
    if found.is_none() {
        issues.insert(OutputBlockingIssue::NativeDetailsNotRecorded);
    }
    found
}

fn invalid_output() -> culprit_model::Error {
    CollectionStop::InvalidPage.error()
}

#[cfg(test)]
mod tests {
    use super::output_blocking;
    use crate::blocking::made_up_engine::{Point, index, request, session_owner, waits_on};
    use culprit_model::{
        ActivityKey, Counter, NativeIdentity,
        blocking::{OutputBlockingIssue as Issue, OutputBlockingStatus as Status},
    };
    use culprit_protocol::{
        ActivityWaitOwner,
        activity::{ActivityIndex, ActivityLock, LockWait, NativeBlockingOwnerContext},
        blocking::{
            BlockingFrame,
            output::{OutputBlockingDependency, OutputBlockingEvidence, OutputLock, OutputPoint},
        },
        wait_semantics::WaitRules,
    };

    /// What this engine recorded about the session that holds the lock.
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Recorded {
        Session(NativeBlockingOwnerContext),
        Relation(NativeBlockingOwnerContext),
        Nothing,
        Refused,
    }

    impl ActivityLock for Recorded {
        fn is_valid_for_lock<Native>(&self, _: &ActivityKey, _: &LockWait<Native>) -> bool {
            true
        }
    }

    impl OutputLock for Recorded {
        type Relation = &'static str;
        fn output_for(&self, _: &ActivityWaitOwner) -> Result<Option<OutputPoint<'_, &'static str>>, Issue> {
            let observed_at = "2026-11-13T11:00:00.1Z";
            let (owner, kind) = match self {
                Self::Session(owner) => (owner, OutputBlockingDependency::NativeSession),
                Self::Relation(owner) => {
                    let requested_mode = "CUSTOM_WRITE".into();
                    (
                        owner,
                        OutputBlockingDependency::GrantedRelation {
                            resource: "orders",
                            requested_mode,
                            granted_modes: vec![],
                        },
                    )
                }
                Self::Nothing => return Ok(None),
                Self::Refused => return Err(Issue::UnknownRequestPopulation),
            };
            Ok(Some(OutputPoint { observed_at, owner, kind }))
        }
    }

    const RULES: WaitRules = WaitRules { client_output: Some("SENDING_RESULTS"), ..WaitRules::NONE };

    /// Request 42 waits for session 43, which is sending results to its client.
    fn sending() -> ([Point<Recorded>; 2], NativeBlockingOwnerContext) {
        let owner = request("43");
        let context = NativeBlockingOwnerContext {
            owner: session_owner(&owner),
            actor: Some(owner.key.clone()),
            statement: owner.statement_identity.clone(),
            native_wait: Some("SENDING_RESULTS".into()),
            wait_ms: None,
            current_requests: Some(Counter::new(1)),
            complete_request_population: true,
        };
        let mut waiter = request("42");
        waits_on(&mut waiter, vec![session_owner(&owner)]);
        ([waiter, owner], context)
    }

    fn record(rows: &mut [Point<Recorded>], locks: Vec<Recorded>) {
        let lock = |native| LockWait {
            session: "42".into(),
            object: Some("shop.orders".into()),
            native: Some(Box::new(native)),
            ..Default::default()
        };
        rows[0].wait.as_mut().unwrap().resources = Some(locks.into_iter().map(lock).collect());
    }

    fn found(index: &ActivityIndex<'_, Point<Recorded>>) -> OutputBlockingEvidence<&'static str> {
        found_in(index, true, true)
    }

    fn found_in(
        index: &ActivityIndex<'_, Point<Recorded>>,
        qualified: bool,
        read_complete: bool,
    ) -> OutputBlockingEvidence<&'static str> {
        let waiter = index.by_key().keys().find(|key| key.session.id == "42").unwrap();
        let frame = BlockingFrame { index, scope_id: "scope", qualified, read_complete };
        output_blocking(&frame, waiter, &RULES).unwrap()
    }

    fn assert_refused(evidence: OutputBlockingEvidence<&'static str>, issues: &[Issue], case: &str) {
        assert!(evidence.cases.is_empty(), "{case}");
        assert_eq!(evidence.issues, issues, "{case}");
        let status = if issues.is_empty() { Status::NotEstablished } else { Status::Unavailable };
        assert_eq!(evidence.status, status, "{case}");
    }

    #[test]
    fn a_holder_that_is_sending_results_is_reported_with_the_dependency_the_lock_recorded() {
        let (mut rows, owner) = sending();
        record(&mut rows, vec![Recorded::Nothing, Recorded::Session(owner.clone())]);
        let evidence = found(&index(&rows));
        assert_eq!((evidence.status, evidence.issues.as_slice()), (Status::Observed, [].as_slice()));
        let [case] = evidence.cases.as_slice() else { panic!("one case") };
        assert_eq!((&case.waiter, &case.owner), (&rows[0].key, &owner));
        assert_eq!(case.dependency, OutputBlockingDependency::NativeSession);
        assert_eq!(case.object_label, None, "a session wait doesn't say which object the holder has");
        assert_eq!(
            case.key, "a12fbcc72339231f74b419ba71918329ab96d9b8eaf33cc7998a1c37e790ba43",
            "a saved case keeps its key"
        );

        record(&mut rows, vec![Recorded::Relation(owner)]);
        let evidence = found(&index(&rows));
        assert_eq!(evidence.cases[0].object_label.as_deref(), Some("shop.orders"));
    }

    #[test]
    fn a_frame_that_cannot_support_a_conclusion_says_why() {
        let (mut rows, owner) = sending();
        record(&mut rows, vec![Recorded::Session(owner)]);
        assert_refused(found_in(&index(&rows), false, true), &[Issue::UnqualifiedOriginal], "unqualified");
        assert_refused(found_in(&index(&rows), true, false), &[Issue::IncompleteRead], "incomplete");
        let unproven = ActivityIndex::with_authority(&rows, |row| row.key.session.id != "43").unwrap();
        assert_refused(found(&unproven), &[Issue::OwnerContextMissing], "owner not observed");
        for waiting in [None, Some(false)] {
            rows[0].waiting_on_lock = waiting;
            assert_refused(found(&index(&rows)), &[Issue::PointChanged], "no longer waiting");
        }
    }

    #[test]
    fn a_lock_must_record_exactly_one_dependency() {
        let (mut rows, owner) = sending();
        for (locks, issues) in [
            (vec![], vec![Issue::NativeDetailsNotRecorded]),
            (vec![Recorded::Nothing], vec![Issue::NativeDetailsNotRecorded]),
            (vec![Recorded::Session(owner.clone()), Recorded::Session(owner)], vec![Issue::PointChanged]),
            (vec![Recorded::Refused], vec![Issue::NativeDetailsNotRecorded, Issue::UnknownRequestPopulation]),
        ] {
            let case = format!("{locks:?}");
            record(&mut rows, locks);
            assert_refused(found(&index(&rows)), &issues, &case);
        }
    }

    #[test]
    fn only_one_identified_request_that_is_sending_results_is_blamed() {
        type Change = fn(&mut NativeBlockingOwnerContext);
        let cases: [(&str, Change, &[Issue]); 8] = [
            ("population not complete", |o| o.complete_request_population = false, &[Issue::UnknownRequestPopulation]),
            ("requests not counted", |o| o.current_requests = None, &[Issue::UnknownRequestPopulation]),
            ("no request", |o| o.current_requests = Some(Counter::new(0)), &[]),
            ("two requests", |o| o.current_requests = Some(Counter::new(2)), &[Issue::MultipleCurrentRequests]),
            ("no statement", |o| o.statement = None, &[Issue::UnqualifiedStatement]),
            ("another statement", |o| o.statement = Some(NativeIdentity::new("later")), &[Issue::PointChanged]),
            ("unknown wait", |o| o.native_wait = None, &[Issue::UnknownNativeWait]),
            ("another wait", |o| o.native_wait = Some("READING".into()), &[]),
        ];
        for (case, change, issues) in cases {
            let (mut rows, mut owner) = sending();
            change(&mut owner);
            record(&mut rows, vec![Recorded::Session(owner)]);
            assert_refused(found(&index(&rows)), issues, case);
        }
    }

    #[test]
    fn a_wait_on_the_waiters_own_session_names_nobody() {
        let (mut rows, owner) = sending();
        let own = session_owner(&rows[0]);
        rows[0].wait.as_mut().unwrap().owners = vec![own];
        record(&mut rows, vec![Recorded::Session(owner)]);
        assert_refused(found(&index(&rows)), &[], "own session");
    }
}
