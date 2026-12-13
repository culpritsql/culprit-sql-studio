//! Pure wording and limitation rules for client-output-wait memory-grant retention.
use culprit_model::i18n::ReportText;
use culprit_model::{i18n::MessageValue, message};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetentionOutcome {
    Observed,
    NotEstablished,
    ContextUnavailable,
}

pub struct RetentionPresentation {
    pub summary: ReportText,
    pub investigation: ReportText,
    pub verify: ReportText,
    pub limitations: Vec<ReportText>,
}

pub fn render(
    outcome: RetentionOutcome,
    observed_words: Option<(&ReportText, &ReportText, &ReportText)>,
    mut limitations: Vec<ReportText>,
    read_complete: bool,
    original_wait_ms: Option<&str>,
    observed_output_wait_ms: Option<&str>,
) -> RetentionPresentation {
    let (summary, investigation, verify) = match (outcome, observed_words) {
        (RetentionOutcome::Observed, Some((explanation, investigation, verify))) => {
            (explanation.to_owned(), investigation.to_owned(), verify.to_owned())
        }
        _ => (
            ReportText::from(message!("view.output_grant_retention.not_established")),
            ReportText::from(message!("view.output_grant_retention.action")),
            ReportText::from(message!("view.output_grant_retention.verify")),
        ),
    };
    limitations.extend([
        ReportText::from(message!("view.output_grant_retention.limit.cause")),
        ReportText::from(message!("view.output_grant_retention.limit.points")),
        ReportText::from(message!("view.output_grant_retention.limit.locks")),
    ]);
    if !read_complete {
        limitations.push(ReportText::from(message!("view.output_grant_retention.limit.read")));
    }
    if outcome != RetentionOutcome::Observed {
        limitations.push(ReportText::from(message!("view.output_grant_retention.limit.absence")));
    }
    if let Some(value) = original_wait_ms {
        limitations.push(ReportText::from(message!(
            "view.output_grant_retention.original_wait",
            value = MessageValue::Digits(value.to_owned())
        )));
    }
    if let Some(value) = observed_output_wait_ms {
        limitations.push(ReportText::from(message!(
            "view.output_grant_retention.observed_wait",
            value = MessageValue::Digits(value.to_owned())
        )));
    }
    if original_wait_ms.is_none() || observed_output_wait_ms.is_none() {
        limitations.push(ReportText::from(message!("view.output_grant_retention.limit.duration")));
    }
    RetentionPresentation { summary, investigation, verify, limitations }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::t;

    #[test]
    fn includes_absence_and_missing_duration_limitations_when_not_observed() {
        let out = render(RetentionOutcome::NotEstablished, None, vec![], false, Some("150"), None);
        assert_eq!(out.summary, t!("view.output_grant_retention.not_established"));
        assert!(out.limitations.iter().any(|text| text == &t!("view.output_grant_retention.limit.read")));
        assert!(out.limitations.iter().any(|text| text == &t!("view.output_grant_retention.limit.absence")));
        assert!(out.limitations.iter().any(|text| text == &t!("view.output_grant_retention.limit.duration")));
    }
}
