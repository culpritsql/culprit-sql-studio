//! Settings that an engine reads from a source of their own, beside those of a server: whose they are, and which rows a
//! read of them may hold.
use crate::{CollectionSubject, settings::SettingObservation};
use culprit_model::Result;

/// `Source` is what the host's capture says about itself.
pub trait OwnSettingsSources<Source> {
    /// A setting of any other engine may not name such a source.
    fn claims_settings_source(source: &str) -> bool;

    /// Whether a request may ask this source about the subject.
    fn permits_settings_source(source: &str, subject: &CollectionSubject) -> bool;

    /// Whether a capture of this engine may hold the setting. It answers for the settings of a server too.
    fn accepts_setting(source: &Source, row: &SettingObservation) -> bool;

    /// Checks all rows of a capture together. An error for a read of any other source.
    fn admit_settings(source: &Source, rows: &[&SettingObservation], complete: bool) -> Result<()>;
}
