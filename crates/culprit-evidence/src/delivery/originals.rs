use super::range::{RangeDomain, RangeManifest};
use culprit_model::Result;
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::plan::digest;
use culprit_model::valid_digest;
use culprit_protocol::{
    DiagnosticEvidenceRef, ExportedRecord, MAX_DIAGNOSTIC_EPISODES, OriginalHistoryRow, TelemetryStream,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
pub const MAX_ORIGINAL_HISTORY_LOOKUP_GROUPS: usize = MAX_DIAGNOSTIC_EPISODES;
pub const MAX_POINTER_BYTES: usize = 16 * 1024;
pub const MAX_ORIGINAL_INDEX_BYTES: usize = 8 * 1024 * 1024;

pub fn validate_original_group_keys(keys: &[String]) -> Result<()> {
    if keys.len() > MAX_ORIGINAL_HISTORY_LOOKUP_GROUPS {
        return Err(locate_error!(DeliveryProblem::Capacity.error()));
    }
    let mut unique = BTreeSet::new();
    if keys.iter().any(|key| !valid_digest(key) || !unique.insert(key)) {
        return Err(locate_error!(invalid(), "evidence.original_group_keys.unique_digests"));
    }
    Ok(())
}

/// Exact selected membership from one committed root. Missing entries cannot masquerade as proven absence.
pub struct OriginalHistoryLookup {
    entries: BTreeMap<String, Option<OriginalHistoryPointer>>,
    lost: BTreeSet<String>,
}
impl OriginalHistoryLookup {
    /// `lost` groups are in the root, but the object that names their evidence is gone or damaged.
    pub fn new(
        keys: &[String],
        entries: BTreeMap<String, Option<OriginalHistoryPointer>>,
        lost: BTreeSet<String>,
    ) -> Result<Self> {
        let lookup = Self { entries, lost };
        lookup.validate_for(keys)?;
        for (key, pointer) in &lookup.entries {
            if let Some(pointer) = pointer {
                let _ = pointer.bytes()?;
                if pointer.group_key != *key {
                    return Err(locate_error!(invalid(), "evidence.original_lookup.pointer_group"));
                }
            }
        }
        Ok(lookup)
    }
    pub fn validate_for(&self, keys: &[String]) -> Result<()> {
        validate_original_group_keys(keys)?;
        if self.entries.len() + self.lost.len() != keys.len()
            || keys.iter().any(|key| !self.entries.contains_key(key) && !self.lost.contains(key))
        {
            return Err(locate_error!(invalid(), "evidence.original_lookup.group_roster"));
        }
        Ok(())
    }
    pub fn into_one(mut self, key: &str) -> Result<Option<OriginalHistoryPointer>> {
        if self.entries.len() != 1 {
            return Err(locate_error!(invalid()));
        }
        self.entries.remove(key).ok_or_else(|| locate_error!(invalid()))
    }
    pub fn lost(&self) -> &BTreeSet<String> {
        &self.lost
    }
    pub fn entries(&self) -> &BTreeMap<String, Option<OriginalHistoryPointer>> {
        &self.entries
    }
    /// A capture is read sequentially once. Conflicting expected manifests for the same range refuse before I/O.
    pub fn captures(&self) -> Result<Vec<Vec<&OriginalHistoryPointer>>> {
        let mut captures = BTreeMap::<&str, Vec<&OriginalHistoryPointer>>::new();
        for pointer in self.entries.values().flatten() {
            let group = captures.entry(&pointer.range_id).or_default();
            if group.first().is_some_and(|first| {
                first.manifest_digest != pointer.manifest_digest
                    || first.reference.capture_ref() != pointer.reference.capture_ref()
            }) {
                return Err(locate_error!(invalid(), "evidence.original_lookup.capture_consistency"));
            }
            group.push(pointer);
        }
        Ok(captures.into_values().collect())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OriginalHistoryPointer {
    pub group_key: String,
    pub range_id: String,
    pub manifest_digest: String,
    pub reference: DiagnosticEvidenceRef,
}
impl OriginalHistoryPointer {
    pub fn from_record<D: RangeDomain, Row: OriginalHistoryRow<Source = D::Source>>(
        manifest: &RangeManifest<D>,
        row: &ExportedRecord<Row>,
        ordinal: u32,
        owner: culprit_model::Engine,
    ) -> Result<Option<Self>> {
        let Some(group_key) = row.record.original_group_key()? else { return Ok(None) };
        if ExportedRecord::new_in(&manifest.source, &manifest.capture, row.record.clone(), owner)? != *row {
            return Err(locate_error!(invalid(), "evidence.original_pointer.canonical_row"));
        }
        let pointer = Self {
            group_key,
            range_id: manifest.range_id.clone(),
            manifest_digest: manifest.digest()?,
            reference: DiagnosticEvidenceRef::from_export(
                &manifest.source,
                &manifest.capture_manifest_sha256,
                row,
                ordinal,
            )?,
        };
        pointer.validate()?;
        Ok(Some(pointer))
    }
    pub fn validate(&self) -> Result<()> {
        if !valid_digest(&self.group_key)
            || !valid_digest(&self.range_id)
            || !valid_digest(&self.manifest_digest)
            || !self.reference.is_valid()
            || self.reference.stream != TelemetryStream::OperationalSamples
        {
            return Err(locate_error!(invalid(), "evidence.original_pointer.shape"));
        }
        Ok(())
    }
    pub fn bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let bytes =
            serde_json::to_vec(self).map_err(|_| locate_error!(invalid(), "evidence.original_pointer.serialize"))?;
        if bytes.len() > MAX_POINTER_BYTES {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        Ok(bytes)
    }
    pub fn from_bytes(bytes: &[u8], expected: &str) -> Result<Self> {
        if bytes.len() > MAX_POINTER_BYTES || !valid_digest(expected) || digest(bytes) != expected {
            return Err(locate_error!(invalid(), "evidence.original_pointer.serialized_binding"));
        }
        let pointer: Self =
            serde_json::from_slice(bytes).map_err(|_| locate_error!(invalid(), "evidence.original_pointer.json"))?;
        pointer.validate()?;
        Ok(pointer)
    }
}

/// The existing committed checkpoint owns the complete key roster. Object digests are hints; callers reopen
/// their original manifests and verify EOF/receipts before using any first identity or completed answer.
#[derive(Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OriginalGroupHeads(BTreeMap<String, String>);
impl OriginalGroupHeads {
    pub fn validate(&self) -> Result<()> {
        if self.0.iter().any(|(key, pointer)| !valid_digest(key) || !valid_digest(pointer)) {
            return Err(locate_error!(invalid(), "evidence.original_group_heads.mapping"));
        }
        Ok(())
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn selected(&self, keys: &[String]) -> Result<BTreeMap<String, Option<String>>> {
        self.validate()?;
        validate_original_group_keys(keys)?;
        Ok(keys.iter().map(|key| (key.clone(), self.0.get(key).cloned())).collect())
    }
    pub fn observe(&mut self, pointer: &OriginalHistoryPointer) -> Result<String> {
        let hash = digest(&pointer.bytes()?);
        self.0.insert(pointer.group_key.clone(), hash.clone());
        Ok(hash)
    }
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
