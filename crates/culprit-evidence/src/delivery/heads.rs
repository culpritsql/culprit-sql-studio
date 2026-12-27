use super::range::{RangeDomain, RangeManifest};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::plan::digest;
use culprit_model::valid_digest;
use culprit_protocol::{CollectionTarget, DiagnosticCaptureRef, MAX_DIAGNOSTIC_EPISODES};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticHead {
    pub controller_key: String,
    pub controller_version: u32,
    pub target: CollectionTarget,
    pub parent: DiagnosticCaptureRef,
    pub capture: DiagnosticCaptureRef,
    pub range_id: String,
    pub manifest_digest: String,
}
impl DiagnosticHead {
    pub fn validate(&self) -> Result<()> {
        let expected = checkpoint_key(self.controller_version, &self.target, &self.parent)?;
        if expected != self.controller_key
            || !self.capture.is_valid()
            || !valid_digest(&self.range_id)
            || !valid_digest(&self.manifest_digest)
        {
            return Err(locate_error!(invalid(), "evidence.diagnostic_head.identity"));
        }
        Ok(())
    }
    fn rank(&self) -> Result<(u64, u64)> {
        let revision = self
            .capture
            .capture
            .revision
            .as_ref()
            .ok_or_else(|| locate_error!(invalid(), "evidence.diagnostic_head.revision"))?;
        Ok((
            revision
                .owner_epoch
                .parse()
                .map_err(|_| locate_error!(invalid(), "evidence.diagnostic_head.owner_epoch"))?,
            revision.sequence.parse().map_err(|_| locate_error!(invalid(), "evidence.diagnostic_head.sequence"))?,
        ))
    }
}
#[derive(Clone)]
pub struct DiagnosticHeadPage {
    pub heads: Vec<DiagnosticHead>,
    pub next_cursor: Option<String>,
    /// The last sequence of the whole archive. Every page has it.
    pub high_sequence: u64,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DiagnosticHeads(BTreeMap<String, DiagnosticHead>);
impl DiagnosticHeads {
    pub fn validate(&self) -> Result<()> {
        if self.0.len() > MAX_DIAGNOSTIC_EPISODES {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        for (key, head) in &self.0 {
            head.validate()?;
            if key != &head.controller_key {
                return Err(locate_error!(invalid(), "evidence.diagnostic_heads.controller_key"));
            }
        }
        Ok(())
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn observe<D: RangeDomain>(
        &mut self,
        manifest: &RangeManifest<D>,
        manifest_digest: &str,
        completion: Option<DiagnosticCompletion<'_>>,
    ) -> Result<()> {
        let Some(completion) = completion else { return Ok(()) };
        let key = checkpoint_key(completion.controller_version, &completion.target, completion.parent)?;
        let candidate = DiagnosticHead {
            controller_key: key.clone(),
            controller_version: completion.controller_version,
            target: completion.target,
            parent: completion.parent.clone(),
            capture: capture_reference(manifest)?,
            range_id: manifest.range_id.clone(),
            manifest_digest: manifest_digest.into(),
        };
        candidate.validate()?;
        if let Some(previous) = self.0.get(&key) {
            if previous.capture.capture.revision.as_ref().map(|revision| &revision.outbox_id)
                != candidate.capture.capture.revision.as_ref().map(|revision| &revision.outbox_id)
            {
                return Err(locate_error!(DeliveryProblem::Conflict.error()));
            }
            if previous.rank()? > candidate.rank()? {
                return Ok(());
            }
            if previous.rank()? == candidate.rank()? && previous != &candidate {
                return Err(locate_error!(invalid(), "evidence.diagnostic_heads.rank_collision"));
            }
        } else if self.0.len() == MAX_DIAGNOSTIC_EPISODES {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        self.0.insert(key, candidate);
        Ok(())
    }
    pub fn page(&self, cursor: Option<&str>, limit: u32, high_sequence: u64) -> Result<DiagnosticHeadPage> {
        self.validate()?;
        if !(1..=128).contains(&limit) {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        let snapshot = digest(&serde_json::to_vec(self).map_err(|_| locate_error!(invalid()))?);
        let after = match cursor {
            Some(text) if text.len() <= 512 => {
                let (prior, after): (String, String) =
                    serde_json::from_str(text).map_err(|_| locate_error!(invalid()))?;
                if prior != snapshot || !valid_digest(&after) {
                    return Err(locate_error!(DeliveryProblem::Conflict.error()));
                }
                after
            }
            Some(_) => return Err(locate_error!(invalid())),
            None => String::new(),
        };
        let mut heads = self
            .0
            .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
            .take(limit as usize + 1)
            .map(|(_, head)| head.clone())
            .collect::<Vec<_>>();
        let next_cursor = if heads.len() > limit as usize {
            heads.pop();
            Some(
                serde_json::to_string(&(
                    snapshot,
                    &heads.last().ok_or_else(|| locate_error!(invalid()))?.controller_key,
                ))
                .map_err(|_| locate_error!(invalid()))?,
            )
        } else {
            None
        };
        Ok(DiagnosticHeadPage { heads, next_cursor, high_sequence })
    }
}

pub fn capture_reference<D: RangeDomain>(manifest: &RangeManifest<D>) -> Result<DiagnosticCaptureRef> {
    let reference = DiagnosticCaptureRef {
        capture: manifest.capture.clone(),
        manifest_sha256: manifest.capture_manifest_sha256.clone().into(),
        source_scope_id: D::captured_range(&manifest.source)?.scope_id,
    };
    if !reference.is_valid() {
        return Err(locate_error!(invalid(), "evidence.diagnostic_capture.reference"));
    }
    Ok(reference)
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

pub struct DiagnosticCompletion<'a> {
    pub controller_version: u32,
    pub target: CollectionTarget,
    pub parent: &'a DiagnosticCaptureRef,
}

fn checkpoint_key(version: u32, target: &CollectionTarget, parent: &DiagnosticCaptureRef) -> Result<String> {
    use culprit_model::error_detail::CollectionStop;
    if version == 0 || !target.is_valid() || !parent.is_valid() {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    serde_json::to_vec(&("diagnostic-checkpoint-v1", target.telemetry_id()?, version))
        .map(|bytes| digest(&bytes))
        .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))
}
