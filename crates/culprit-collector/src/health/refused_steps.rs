//! Incidents that didn't take a sample, because this would break a rule of Culprit or because there was no room for it,
//! and those that had to go while the server was being asked about them.
use super::readiness::{Reason, ReasonCode};
use super::*;
use culprit_model::t;

/// What didn't come again for so long needs nobody's attention. The metric still counts it.
const NAMED_FOR: Duration = Duration::from_secs(60 * 60);
/// So many lines tell what is wrong.
const MAX_LINES: usize = 5;

/// The last time of each cause.
#[derive(Clone, Default)]
pub(super) struct RefusedSteps(BTreeMap<(String, RefusalCause), (Instant, Reason)>);

impl RefusedSteps {
    /// One more sample of this connection has such an incident. Anything else that a sample lacks isn't said here.
    pub fn note(&mut self, connection: &str, refusal: &DiagnosisRefusal, now: Instant) {
        let (code, text) = match refusal {
            DiagnosisRefusal::Unfollowed { opened_by: kind, .. } => {
                let rule = refusal.rule().unwrap_or("unknown");
                let text =
                    t!("collector.ready.incident_not_followed", connection = connection, kind = kind, rule = rule);
                (ReasonCode::IncidentNotFollowed, text)
            }
            DiagnosisRefusal::NoRoom { opened_by: kind, .. } => (
                ReasonCode::IncidentWithoutRoom,
                t!("collector.ready.incident_without_room", connection = connection, kind = kind),
            ),
            DiagnosisRefusal::Forgotten { opened_by: kind, .. } => (
                ReasonCode::IncidentForgotten,
                t!("collector.ready.incident_forgotten", connection = connection, kind = kind),
            ),
            DiagnosisRefusal::ServerForgotten => {
                (ReasonCode::ServerForgotten, t!("collector.server_forgotten", connection = connection))
            }
            DiagnosisRefusal::ClockWentBack
            | DiagnosisRefusal::HistoryMissing
            | DiagnosisRefusal::Content { .. }
            | DiagnosisRefusal::Answer { .. }
            | DiagnosisRefusal::Quarantined { .. }
            | DiagnosisRefusal::Question { .. }
            | DiagnosisRefusal::Incident { .. } => return,
        };
        let reason = Reason::new(code, text);
        self.0.insert((connection.to_owned(), refusal.cause()), (now, reason));
    }

    /// The newest first.
    pub fn reasons(&self, now: Instant) -> Vec<Reason> {
        let recent = self.0.values().filter(|(at, _)| now.saturating_duration_since(*at) < NAMED_FOR);
        let mut recent = recent.collect::<Vec<_>>();
        recent.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
        recent.into_iter().take(MAX_LINES).map(|(_, reason)| reason.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal(kind: &str) -> DiagnosisRefusal {
        let (incident, opened_by) = ("a".repeat(64), kind.to_owned());
        DiagnosisRefusal::Unfollowed { incident, opened_by, rule: Some("diagnostic.commit.size".into()) }
    }

    #[test]
    fn a_refused_incident_is_named_with_its_kind_and_rule_for_an_hour() {
        let (mut steps, start) = (RefusedSteps::default(), Instant::now());
        steps.note("orders", &DiagnosisRefusal::ClockWentBack, start);
        assert!(steps.reasons(start).is_empty(), "this is no incident");
        steps.note("orders", &refusal("LockWait"), start);
        let after = |minutes: u64| start + Duration::from_secs(minutes * 60);
        let said = steps.reasons(after(59));
        assert_eq!((said.len(), said[0].code.blocks()), (1, false));
        let text = t!(
            "collector.ready.incident_not_followed",
            connection = "orders",
            kind = "LockWait",
            rule = "diagnostic.commit.size"
        );
        assert_eq!(said[0], Reason::new(ReasonCode::IncidentNotFollowed, text));
        assert!(steps.reasons(after(60)).is_empty());
        steps.note("orders", &refusal("LockWait"), after(60));
        assert_eq!(steps.reasons(after(61)).len(), 1);
    }

    #[test]
    fn an_incident_that_had_to_go_is_named_with_its_kind_and_blames_no_rule() {
        let (mut steps, start) = (RefusedSteps::default(), Instant::now());
        let forgotten = DiagnosisRefusal::Forgotten { incident: "a".repeat(64), opened_by: "PageWait".into() };
        steps.note("orders", &forgotten, start);
        steps.note("orders", &refusal("PageWait"), start + Duration::from_secs(1));
        let said = steps.reasons(start + Duration::from_secs(2));
        let codes = said.iter().map(|reason| reason.code).collect::<Vec<_>>();
        assert_eq!(codes, [ReasonCode::IncidentNotFollowed, ReasonCode::IncidentForgotten]);
        assert!(!said[1].code.blocks());
        let text = t!("collector.ready.incident_forgotten", connection = "orders", kind = "PageWait");
        assert_eq!(said[1], Reason::new(ReasonCode::IncidentForgotten, text));
    }

    #[test]
    fn an_incident_without_room_is_named_with_its_kind_and_blames_no_rule() {
        let (mut steps, now) = (RefusedSteps::default(), Instant::now());
        steps.note("orders", &DiagnosisRefusal::NoRoom { incident: "a".repeat(64), opened_by: "PageWait".into() }, now);
        let text = t!("collector.ready.incident_without_room", connection = "orders", kind = "PageWait");
        let said = steps.reasons(now);
        assert_eq!(said, [Reason::new(ReasonCode::IncidentWithoutRoom, text)]);
        assert!(!said[0].code.blocks());
    }

    #[test]
    fn a_server_whose_last_polls_are_forgotten_is_named_with_its_connection() {
        let (mut steps, now) = (RefusedSteps::default(), Instant::now());
        steps.note("orders", &DiagnosisRefusal::ServerForgotten, now);
        let text = t!("collector.server_forgotten", connection = "orders");
        let said = steps.reasons(now);
        assert_eq!(said, [Reason::new(ReasonCode::ServerForgotten, text)]);
        assert!(!said[0].code.blocks());
    }

    #[test]
    fn the_newest_causes_come_first_and_not_too_many() {
        let (mut steps, start) = (RefusedSteps::default(), Instant::now());
        for second in 0..8 {
            steps.note("orders", &refusal(&format!("Kind{second}")), start + Duration::from_secs(second));
        }
        let said = steps.reasons(start + Duration::from_secs(9));
        assert_eq!(said.len(), MAX_LINES);
        let newest = t!(
            "collector.ready.incident_not_followed",
            connection = "orders",
            kind = "Kind7",
            rule = "diagnostic.commit.size"
        );
        assert_eq!(said[0], Reason::new(ReasonCode::IncidentNotFollowed, newest));
    }
}
