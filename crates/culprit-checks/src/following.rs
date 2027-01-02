//! When nobody can follow an incident to its end: its steps keep breaking a rule of Culprit itself, nobody reads its
//! database any more, or no read can show whether the trouble is over.
use crate::views::incident_history::ReportedEpisode;
use culprit_model::{
    UnplacedAnswer, UtcInstant,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    DiagnosisRefusal, DiagnosticLifecycle,
    diagnostic_revision::{EarlierIncident, NotFollowed, ReadLacks, RunGap, UnseenEnd},
};
use std::time::Duration;

/// Nobody has seen a trouble for so long, although nobody saw either that it's over. Then its incident ends without a
/// proof, so that it doesn't stand among the open ones for ever. It holds for a database that nobody reads any more,
/// and for one whose reads look for the trouble in vain.
pub const UNSEEN_FOR: Duration = Duration::from_secs(60 * 60);

/// `since` is the first read that looked for a trouble in vain, and `now` another one that did.
pub fn is_unseen_for_long(since: &UtcInstant, now: &UtcInstant) -> bool {
    (now.datetime() - since.datetime()).to_std().is_ok_and(|unseen| unseen >= UNSEEN_FOR)
}

/// What one sample or two of them show can be an exception.
pub const REFUSED_SAMPLES: u32 = 3;

/// `refused` is how many samples in a row couldn't change the incident although they had something to say about it.
///
/// If its trouble goes on, that opens a new incident. When this one is already such a new one, it stays open and each
/// sample names it. Otherwise one cause would open and end an incident every few samples.
pub fn stops(refused: u32, earlier: Option<&EarlierIncident>, now: &UtcInstant) -> bool {
    let ended_so =
        |earlier: &EarlierIncident| earlier.lifecycle == DiagnosticLifecycle::NotFollowed && earlier.is_recent(now);
    refused >= REFUSED_SAMPLES && !earlier.is_some_and(ended_so)
}

/// What the reads of the incident leave open: whether the server was started again while it went on, whether the trouble is
/// over, and what becomes of the incident then. Empty if the reads show all of it.
pub fn left_open<Episode: ReportedEpisode>(episode: &Episode) -> Vec<Message> {
    let history = episode.history();
    let restart = history.hidden_run.as_ref().and_then(|run| may_have_restarted(&run.answer, run.gap.as_ref()?));
    restart.into_iter().chain(open_end(episode)).collect()
}

/// The incident went on because the same thing was waited for, and nothing proved that it was the same run of the server.
fn may_have_restarted(answer: &UnplacedAnswer, gap: &RunGap) -> Option<Message> {
    let (from, until) = (time(&gap.from), time(&gap.until));
    let right = answer.right.as_deref()?;
    Some(message!("view.incident_history.may_have_restarted", from = from, until = until, right = right))
}

fn open_end<Episode: ReportedEpisode>(episode: &Episode) -> Vec<Message> {
    let history = episode.history();
    let last = &history.last_seen_at;
    if let Some(ended) = &history.not_followed {
        return vec![not_followed(ended, last)];
    }
    match (&history.unseen_end, history.lifecycle) {
        (Some(unseen), _) => {
            let mut said = if unseen.why == ReadLacks::Row { episode.unlisted() } else { vec![] };
            if said.is_empty() {
                said.push(end_is_unseen(&unseen.why));
            }
            said.push(what_follows(unseen, last));
            said
        }
        (None, DiagnosticLifecycle::NoLongerObserved) => {
            vec![message!("view.incident_history.no_longer_observed", last = time(last))]
        }
        (None, _) => vec![],
    }
}

/// Nobody can use the later samples, so nobody can say that the trouble is over.
fn not_followed(ended: &NotFollowed, last_seen_at: &UtcInstant) -> Message {
    message!("view.incident_history.not_followed", rule = named(ended.rule.as_deref()), last = time(last_seen_at))
}

/// The last read didn't show the trouble, and it can't show either that it's over.
fn end_is_unseen(why: &ReadLacks) -> Message {
    let rights = match why {
        ReadLacks::Limit { taken } => {
            return message!("view.incident_history.end_unseen.limit", taken = MessageValue::Count((*taken).into()));
        }
        ReadLacks::Row => return message!("view.incident_history.end_unseen.row"),
        ReadLacks::Comparison => return message!("view.incident_history.end_unseen.comparison"),
        ReadLacks::OtherServer => return message!("view.incident_history.end_unseen.other_server"),
        ReadLacks::Right { right } => right.names(),
        ReadLacks::Part => None,
    };
    match rights {
        Some(rights) => message!("view.incident_history.end_unseen.right", rights = rights),
        None => message!("view.incident_history.end_unseen.part"),
    }
}

fn what_follows(UnseenEnd { since, until, .. }: &UnseenEnd, last_seen_at: &UtcInstant) -> Message {
    let last = time(last_seen_at);
    match until {
        None => {
            let wait = MessageValue::Duration(UNSEEN_FOR.as_millis() as f64);
            message!("view.incident_history.end_unseen.open", last = last, wait = wait)
        }
        Some(until) => {
            message!("view.incident_history.end_unseen.ended", last = last, since = time(since), until = time(until))
        }
    }
}

/// What the new incident says about the one before it.
pub fn goes_on_from(earlier: &EarlierIncident) -> Message {
    let (first, since) = (time(&earlier.first_seen_at), time(&earlier.ended_at));
    if earlier.lifecycle == DiagnosticLifecycle::NotFollowed {
        return message!("view.incident_history.earlier_not_followed", first = first, since = since);
    }
    message!("view.incident_history.earlier_unseen", first = first, since = since)
}

/// What a sample says about an incident that didn't take its step. `None` if it lacks something else.
pub fn missing_step(refusal: &DiagnosisRefusal) -> Option<Message> {
    refusal.missed_incident()?;
    let kind = refusal.opened_by()?;
    Some(if refusal.is_unfollowed() {
        message!("view.incident_history.missing_step", kind = kind, rule = named(refusal.rule()))
    } else {
        message!("view.incident_history.no_room", kind = kind)
    })
}

fn named(rule: Option<&str>) -> &str {
    rule.unwrap_or("unknown")
}

fn time(at: &UtcInstant) -> MessageValue {
    MessageValue::Timestamp(at.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(hour: u32) -> UtcInstant {
        UtcInstant::parse(&format!("2026-12-{:02}T{:02}:00:00Z", 26 + hour / 24, hour % 24)).unwrap()
    }

    #[test]
    fn an_incident_ends_with_the_third_refused_sample() {
        assert!(!stops(0, None, &at(1)) && !stops(2, None, &at(1)));
        assert!(stops(3, None, &at(1)) && stops(4, None, &at(1)));
    }

    #[test]
    fn the_next_one_about_the_same_trouble_ends_so_only_after_a_day() {
        let earlier = EarlierIncident {
            id: "a".repeat(64),
            first_seen_at: at(0),
            lifecycle: DiagnosticLifecycle::NotFollowed,
            ended_at: at(1),
        };
        assert!(!stops(3, Some(&earlier), &at(1)) && !stops(500, Some(&earlier), &at(25)));
        assert!(stops(3, Some(&earlier), &at(26)));
        assert!(!stops(2, Some(&earlier), &at(26)), "three samples are needed in any case");
        let unseen = EarlierIncident { lifecycle: DiagnosticLifecycle::NoLongerObserved, ..earlier };
        assert!(stops(3, Some(&unseen), &at(1)), "no rule ended that one");
    }

    /// Whoever looks for the cause has to know whether the trouble went away or Culprit lost it.
    #[test]
    fn a_new_incident_says_why_the_one_before_it_ended() {
        let ended = |lifecycle| {
            let earlier = EarlierIncident { id: "a".repeat(64), first_seen_at: at(0), lifecycle, ended_at: at(1) };
            goes_on_from(&earlier).render()
        };
        assert!(ended(DiagnosticLifecycle::NotFollowed).contains("broke a rule of Culprit"));
        let unseen = ended(DiagnosticLifecycle::NoLongerObserved);
        assert!(unseen.contains("no read had shown the trouble") && !unseen.contains("broke a rule"), "{unseen}");
    }

    #[test]
    fn a_trouble_is_unseen_for_long_after_an_hour() {
        let minute =
            |minute| UtcInstant::parse(&format!("2026-12-26T1{}:{:02}:00Z", minute / 60, minute % 60)).unwrap();
        assert!(!is_unseen_for_long(&minute(0), &minute(59)));
        assert!(is_unseen_for_long(&minute(0), &minute(60)) && is_unseen_for_long(&minute(0), &minute(300)));
        assert!(!is_unseen_for_long(&minute(300), &minute(0)), "the server's clock went back");
    }

    #[test]
    fn whoever_reads_of_a_possible_restart_learns_when_it_was_and_which_right_shows_it() {
        let gap = RunGap { from: at(1), until: at(2) };
        let hidden = UnplacedAnswer::new("started_at", None);
        assert!(may_have_restarted(&hidden, &gap).is_none(), "a poll without the name of a right follows nothing");
        let said = may_have_restarted(&hidden.needs("SEE THE START"), &gap).unwrap().render();
        for part in ["SEE THE START", "01:00", "02:00", "restarted"] {
            assert!(said.contains(part), "{part}: {said}");
        }
    }

    #[test]
    fn whoever_reads_of_it_learns_the_rule_and_that_nobody_knows_the_end() {
        let stopped = NotFollowed { rule: Some("diagnostic.history.groups".into()), since: at(2) };
        let said = not_followed(&stopped, &at(1)).render();
        assert!(
            said.contains("diagnostic.history.groups") && said.contains("nobody knows whether the trouble is over")
        );
        assert!(not_followed(&NotFollowed { rule: None, ..stopped }, &at(1)).render().contains("(rule unknown)"));
        let refusal =
            DiagnosisRefusal::Unfollowed { incident: "a".repeat(64), opened_by: "LockWait".into(), rule: None };
        assert!(missing_step(&refusal).unwrap().render().contains("LockWait"));
        assert!(missing_step(&DiagnosisRefusal::ClockWentBack).is_none());
        let no_room = DiagnosisRefusal::NoRoom { incident: "a".repeat(64), opened_by: "PageWait".into() };
        let said = missing_step(&no_room).unwrap().render();
        assert!(said.contains("PageWait") && said.contains("no room") && !said.contains("rule"), "{said}");
        let forgotten = DiagnosisRefusal::Forgotten { incident: "a".repeat(64), opened_by: "PageWait".into() };
        assert!(missing_step(&forgotten).is_none(), "it broke no rule, and its last state is in the archive");
        assert!(missing_step(&DiagnosisRefusal::ServerForgotten).is_none(), "this is no incident");
    }
}
