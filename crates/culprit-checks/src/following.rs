//! When nobody can follow an incident to its end: its steps keep breaking a rule of Culprit itself, or the last poll
//! can't show whether the trouble is over.
use culprit_model::{
    UtcInstant,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    DiagnosisRefusal,
    diagnostic_revision::{EarlierIncident, NotFollowed, UnseenEnd},
};

/// What one sample or two of them show can be an exception.
pub const REFUSED_SAMPLES: u32 = 3;

/// `refused` is how many samples in a row couldn't change the incident although they had something to say about it.
///
/// If its trouble goes on, that opens a new incident. When this one is already such a new one, it stays open and each
/// sample names it. Otherwise one cause would open and end an incident every few samples.
pub fn stops(refused: u32, earlier: Option<&EarlierIncident>, now: &UtcInstant) -> bool {
    refused >= REFUSED_SAMPLES && earlier.is_none_or(|earlier| !earlier.is_recent(now))
}

/// Nobody can use the later samples, so nobody can say that the trouble is over.
pub fn ended(ended: &NotFollowed, last_seen_at: &UtcInstant) -> Message {
    message!("view.incident_history.not_followed", rule = named(ended.rule.as_deref()), last = time(last_seen_at))
}

/// The last poll didn't show the trouble, and it can't show either that it's over.
pub fn end_is_unseen(why: &UnseenEnd) -> Message {
    let rights = match why {
        UnseenEnd::Limit { taken } => {
            return message!("view.incident_history.end_unseen.limit", taken = MessageValue::Count((*taken).into()));
        }
        UnseenEnd::Right { right } => right.names(),
        UnseenEnd::Part => None,
    };
    match rights {
        Some(rights) => message!("view.incident_history.end_unseen.right", rights = rights),
        None => message!("view.incident_history.end_unseen.part"),
    }
}

/// What the new incident says about the one before it.
pub fn goes_on_from(earlier: &EarlierIncident) -> Message {
    let (first, since) = (time(&earlier.first_seen_at), time(&earlier.not_followed_since));
    message!("view.incident_history.earlier_not_followed", first = first, since = since)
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
        let earlier = EarlierIncident { id: "a".repeat(64), first_seen_at: at(0), not_followed_since: at(1) };
        assert!(!stops(3, Some(&earlier), &at(1)) && !stops(500, Some(&earlier), &at(25)));
        assert!(stops(3, Some(&earlier), &at(26)));
        assert!(!stops(2, Some(&earlier), &at(26)), "three samples are needed in any case");
    }

    #[test]
    fn whoever_reads_of_it_learns_the_rule_and_that_nobody_knows_the_end() {
        let stopped = NotFollowed { rule: Some("diagnostic.history.groups".into()), since: at(2) };
        let said = ended(&stopped, &at(1)).render();
        assert!(
            said.contains("diagnostic.history.groups") && said.contains("nobody knows whether the trouble is over")
        );
        assert!(ended(&NotFollowed { rule: None, ..stopped }, &at(1)).render().contains("(rule unknown)"));
        let refusal =
            DiagnosisRefusal::Unfollowed { incident: "a".repeat(64), opened_by: "LockWait".into(), rule: None };
        assert!(missing_step(&refusal).unwrap().render().contains("LockWait"));
        assert!(missing_step(&DiagnosisRefusal::ClockWentBack).is_none());
        let no_room = DiagnosisRefusal::NoRoom { incident: "a".repeat(64), opened_by: "PageWait".into() };
        let said = missing_step(&no_room).unwrap().render();
        assert!(said.contains("PageWait") && said.contains("no room") && !said.contains("rule"), "{said}");
        let forgotten = DiagnosisRefusal::Forgotten { incident: "a".repeat(64), opened_by: "PageWait".into() };
        assert!(missing_step(&forgotten).is_none(), "it broke no rule, and its last state is in the archive");
    }
}
