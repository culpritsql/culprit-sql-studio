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
    /// The same row, as a reader without the originals knows it. The rows of a scan and of a live view have neither a
    /// digest of their own nor one of their capture, so there is nothing to withhold.
    pub fn without_digests(&self) -> Self {
        let withheld = |digest: &OriginalDigest| match self.origin {
            EvidenceOrigin::Capture => OriginalDigest::withheld(),
            EvidenceOrigin::Scan | EvidenceOrigin::LiveView => digest.clone(),
        };
        Self {
            manifest_sha256: withheld(&self.manifest_sha256),
            payload_sha256: withheld(&self.payload_sha256),
            record_id: OriginalDigest::withheld(),
            ..self.clone()
        }
    }

    /// Whether a reader can ask for this row. All of its digests can be withheld, never only some.
    pub fn can_be_opened(&self) -> bool {
        self.is_valid() || (self.are_digests_withheld() && self.has_its_names())
    }

    pub fn are_digests_withheld(&self) -> bool {
        let is_gone = match self.origin {
            EvidenceOrigin::Capture => OriginalDigest::is_withheld,
            EvidenceOrigin::Scan | EvidenceOrigin::LiveView => OriginalDigest::is_empty,
        };
        self.record_id.is_withheld() && is_gone(&self.manifest_sha256) && is_gone(&self.payload_sha256)
    }

    /// Whether a reader who sent this reference means `original`. Digests that were sent have to be the right ones.
    pub fn means(&self, original: &Self) -> bool {
        self == original || *self == original.without_digests()
    }
}

#[cfg(test)]
mod guess_tests;
#[cfg(test)]
mod tests;
