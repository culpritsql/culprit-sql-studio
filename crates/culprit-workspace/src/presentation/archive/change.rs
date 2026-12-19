use super::CollectedEvidenceContext;
use super::{CaptureView, EvidencePresenter, Result, native, resources, wire};
use crate::presentation::change_capture::ChangeCaptureHistory;

impl<P: EvidencePresenter> CaptureView<'_, P> {
    pub(super) fn change_feed(&mut self) -> Result<()> {
        let analysis = resources::change_feed_in(self.capture, self.roster)?;
        self.change_capture(&analysis.context, analysis.report.as_ref(), || native::change_feed(&analysis.report))
    }

    pub(super) fn cdc(&mut self) -> Result<()> {
        let analysis = resources::cdc_in(self.capture, self.roster)?;
        self.change_capture(&analysis.context, analysis.report.as_ref(), || native::cdc(&analysis.report))
    }

    fn change_capture<'a>(
        &mut self,
        context: &CollectedEvidenceContext,
        history: impl Into<ChangeCaptureHistory<'a>>,
        human: impl FnOnce() -> String,
    ) -> Result<()> {
        self.redacted_section(context, |policy| wire::change_capture::value(history.into(), policy), human)
    }
}
