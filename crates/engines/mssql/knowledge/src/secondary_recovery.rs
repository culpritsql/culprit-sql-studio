//! Investigation wording for a qualified secondary recovery episode.

use culprit_model::{i18n::ReportText, message};
pub fn summary() -> ReportText {
    ReportText::from(message!("view.secondary_recovery.mssql.summary"))
}

pub fn investigation() -> ReportText {
    ReportText::from(message!("view.secondary_recovery.mssql.action"))
}

/// Bounded recovery-episode guidance applies only when both endpoints were observed.
pub fn episode_guidance(has_before: bool, has_after: bool) -> Option<(ReportText, ReportText)> {
    (has_before && has_after).then(|| (summary(), investigation()))
}

impl<Request, Source, Row, Session> crate::facts::MssqlFact<Request, Source, Row, Session>
where
    culprit_protocol::activity::ActivityRequestFocus<Request>: culprit_protocol::secondary_recovery::RecoveryFocus,
{
    pub fn secondary_recovery_context<Change>(
        &self,
        report: &mut culprit_protocol::secondary_recovery::ReadableSecondaryRecoveryReport<Change>,
    ) -> culprit_model::Result<culprit_model::identity::BlockingRequestState> {
        let Self::ReadableSecondaryRecovery(point) = self else {
            return Err(culprit_protocol::CollectionStop::InvalidPage.error());
        };
        report.readers = point.native_blocking_readers();
        if let Some((summary, investigation)) = episode_guidance(point.before.is_some(), point.after.is_some()) {
            report.summary = summary;
            report.investigation = investigation;
        }
        Ok(point.request_end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn episode_guidance_requires_both_before_and_after_endpoints() {
        assert_eq!(episode_guidance(true, true), Some((summary(), investigation())));
        assert_eq!(episode_guidance(true, false), None);
        assert_eq!(episode_guidance(false, true), None);
        assert_eq!(episode_guidance(false, false), None);
    }
}
