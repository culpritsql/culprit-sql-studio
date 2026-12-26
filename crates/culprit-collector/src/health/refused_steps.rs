//! Incidents that didn't take a sample, because this would break a rule of Culprit.
use super::readiness::{Reason, ReasonCode};
use super::*;
use culprit_model::t;

/// What didn't come again for so long needs nobody's attention. The metric still counts it.
const NAMED_FOR: Duration = Duration::from_secs(60 * 60);
/// So many lines tell what is wrong.
const MAX_LINES: usize = 5;

/// The last time of each cause.
#[derive(Clone, Default)]
pub(super) struct RefusedSteps(BTreeMap<(String, RefusalCause), (Instant, String)>);

impl RefusedSteps {
    /// One more sample of this connection has such an incident. Anything else that a sample lacks isn't said here.
    pub fn note(&mut self, connection: &str, refusal: &DiagnosisRefusal, now: Instant) {
        let Some(kind) = refusal.opened_by() else { return };
        let rule = refusal.rule().unwrap_or("unknown");
        let text = t!("collector.ready.incident_not_followed", connection = connection, kind = kind, rule = rule);
        self.0.insert((connection.to_owned(), refusal.cause()), (now, text));
    }

    /// The newest first.
    pub fn reasons(&self, now: Instant) -> Vec<Reason> {
        let recent = self.0.values().filter(|(at, _)| now.saturating_duration_since(*at) < NAMED_FOR);
        let mut recent = recent.collect::<Vec<_>>();
        recent.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
        let texts = recent.into_iter().take(MAX_LINES).map(|(_, text)| text.clone());
        texts.map(|text| Reason::new(ReasonCode::IncidentNotFollowed, text)).collect()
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
