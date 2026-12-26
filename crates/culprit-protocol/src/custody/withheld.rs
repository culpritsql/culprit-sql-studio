//! A reader without the originals gets no digest of a row, nor of the capture that has it ([`OriginalDigest`]). Such a
//! reader can still open the row: a reference names it without them.
use super::{DiagnosticCaptureRef, DiagnosticEvidenceRef, EvidenceOrigin};
use culprit_model::OriginalDigest;

impl DiagnosticCaptureRef {
    /// The same capture, as a reader without the originals knows it.
    pub fn without_digests(&self) -> Self {
        Self { manifest_sha256: OriginalDigest::withheld(), ..self.clone() }
    }

    /// Whether a reader can ask for this capture. Its digest can be withheld: the archive has it in its own manifest.
    pub fn can_be_opened(&self) -> bool {
        self.is_valid() || (self.manifest_sha256.is_withheld() && self.has_its_names())
    }

    /// Whether a reader who sent this reference means `original`. A digest that was sent has to be the right one.
    pub fn means(&self, original: &Self) -> bool {
        self == original || *self == original.without_digests()
    }
}

impl DiagnosticEvidenceRef {
    /// The same row, as a reader without the originals knows it. The rows of a scan and of a live view have no digests.
    pub fn without_digests(&self) -> Self {
        match self.origin {
            EvidenceOrigin::Capture => Self {
                manifest_sha256: OriginalDigest::withheld(),
                payload_sha256: OriginalDigest::withheld(),
                ..self.clone()
            },
            EvidenceOrigin::Scan | EvidenceOrigin::LiveView => self.clone(),
        }
    }

    /// Whether a reader can ask for this row. Both of its digests can be withheld, never only one.
    pub fn can_be_opened(&self) -> bool {
        self.is_valid() || (self.are_digests_withheld() && self.has_its_names())
    }

    pub fn are_digests_withheld(&self) -> bool {
        self.origin == EvidenceOrigin::Capture
            && self.manifest_sha256.is_withheld()
            && self.payload_sha256.is_withheld()
    }

    /// Whether a reader who sent this reference means `original`. Digests that were sent have to be the right ones.
    pub fn means(&self, original: &Self) -> bool {
        self == original || *self == original.without_digests()
    }
}

#[cfg(test)]
mod tests;
