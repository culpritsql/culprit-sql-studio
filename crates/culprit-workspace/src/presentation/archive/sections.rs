//! The sections of labels and values. Their engine says which of them are shown with their original rows.
use super::{CaptureView, DeliveryProblem, EvidencePresenter, Result, resources};
use crate::{
    evidence::{ArchivedSection, archived_section},
    presentation::sections::projected,
};
use culprit_check_kit::presentation::section::{brief_json, brief_text};
use culprit_core::analysis::labelled::labelled;
use culprit_protocol::saved_report::Archive;

impl<P: EvidencePresenter> CaptureView<'_, P> {
    pub(super) fn section(&mut self, asked: ArchivedSection) -> Result<()> {
        let section = archived_section(asked).ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
        let analysis = resources::labelled_section_in(self.capture, self.roster, section)?;
        let words = || brief_text(&analysis.report);
        match labelled(section).archive {
            Archive::Original(_) => self.output.emit(&analysis, words),
            Archive::Masked(_) | Archive::NoRoute => self.redacted_section(
                &analysis.context,
                |policy| brief_json(&projected(&analysis.report, Some(policy))),
                words,
            ),
        }
    }
}
