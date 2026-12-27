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
/// About 60,000 groups. All lists together have room for 16 million.
pub const MAX_LIST_BYTES: usize = 8 * 1024 * 1024;
/// 256 lists.
const LIST_DIGITS: usize = 2;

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

/// Which object holds the list of each group, by the first two digits of the group's key. The root has only these names,
/// so it stays small however many incidents the archive has seen. An object is never changed: a list with one more
/// group is another object, and it counts from the moment that the root names it.
#[derive(Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OriginalGroupLists(BTreeMap<String, String>);
impl OriginalGroupLists {
    pub fn validate(&self) -> Result<()> {
        let is_name = |digits: &str| {
            digits.len() == LIST_DIGITS && digits.bytes().all(|digit| b"0123456789abcdef".contains(&digit))
        };
        if self.0.iter().any(|(digits, list)| !is_name(digits) || !valid_digest(list)) {
            return Err(locate_error!(invalid(), "evidence.original_group_lists.names"));
        }
        Ok(())
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// The lists that these groups belong to. Where `saved` is `None`, the archive has seen none of them.
    pub fn of(&self, keys: &[String]) -> Result<Vec<SelectedList>> {
        validate_original_group_keys(keys)?;
        let mut selected = BTreeMap::<&str, Vec<String>>::new();
        for key in keys {
            selected.entry(&key[..LIST_DIGITS]).or_default().push(key.clone());
        }
        let list = |(digits, keys): (&str, _)| SelectedList {
            digits: digits.into(),
            saved: self.0.get(digits).cloned(),
            keys,
        };
        Ok(selected.into_iter().map(list).collect())
    }
    /// Refused as a whole if another commit has replaced one of the lists that the new ones were made from.
    pub fn replace(&mut self, changed: &[ChangedList]) -> Result<()> {
        if changed.iter().any(|list| self.0.get(&list.digits) != list.before.as_ref()) {
            return Err(locate_error!(DeliveryProblem::Conflict.error()));
        }
        self.0.extend(changed.iter().map(|list| (list.digits.clone(), list.after.clone())));
        Ok(())
    }
}

pub struct SelectedList {
    digits: String,
    pub saved: Option<String>,
    pub keys: Vec<String>,
}
impl SelectedList {
    /// `list` has to be the saved one with the new groups added.
    pub fn changed(self, list: &OriginalGroupList) -> Result<(ChangedList, Vec<u8>)> {
        let bytes = list.bytes()?;
        Ok((ChangedList { digits: self.digits, before: self.saved, after: digest(&bytes) }, bytes))
    }
}

pub struct ChangedList {
    digits: String,
    before: Option<String>,
    pub after: String,
}

/// The pointer object of each group in one list. The digests are hints: callers reopen the original manifests and
/// verify EOF and receipts before they use a first identity or a completed answer.
#[derive(Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct OriginalGroupList(BTreeMap<String, String>);
impl OriginalGroupList {
    pub fn from_bytes(bytes: &[u8], expected: &str) -> Result<Self> {
        if !valid_digest(expected) || digest(bytes) != expected {
            return Err(locate_error!(invalid(), "evidence.original_group_list.serialized_binding"));
        }
        let list: Self =
            serde_json::from_slice(bytes).map_err(|_| locate_error!(invalid(), "evidence.original_group_list.json"))?;
        if list.0.iter().any(|(key, pointer)| !valid_digest(key) || !valid_digest(pointer)) {
            return Err(locate_error!(invalid(), "evidence.original_group_list.mapping"));
        }
        Ok(list)
    }
    pub fn pointer(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }
    pub fn observe(&mut self, pointer: &OriginalHistoryPointer) -> Result<()> {
        self.0.insert(pointer.group_key.clone(), digest(&pointer.bytes()?));
        Ok(())
    }
    fn bytes(&self) -> Result<Vec<u8>> {
        let bytes =
            serde_json::to_vec(self).map_err(|_| locate_error!(invalid(), "evidence.original_group_list.serialize"))?;
        if bytes.len() > MAX_LIST_BYTES {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        Ok(bytes)
    }
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_group_list_checks_the_object_and_each_end_of_its_mapping() {
        let key = digest(b"group");
        let pointer = digest(b"pointer");
        let encoded = |k: &str, p: &str| serde_json::to_vec(&BTreeMap::from([(k, p)])).unwrap();
        let bytes = encoded(&key, &pointer);
        let list = OriginalGroupList::from_bytes(&bytes, &digest(&bytes)).unwrap();
        assert_eq!(list.pointer(&key), Some(pointer.as_str()));
        assert!(OriginalGroupList::from_bytes(&bytes, &digest(b"another object")).is_err());
        for malformed in [encoded("damaged", &pointer), encoded(&key, "damaged")] {
            assert!(OriginalGroupList::from_bytes(&malformed, &digest(&malformed)).is_err());
        }
    }

    #[test]
    fn the_last_group_that_fits_cannot_grow_the_serialized_list_past_eight_mib() {
        let pointer = digest(b"one pointer");
        let mut list = OriginalGroupList::default();
        let entry = |n: usize| format!("{n:064x}");
        let limit = 8 * 1024 * 1024;
        list.0.insert(entry(0), pointer.clone());
        // Every further mapping adds the same two digests, punctuation and one comma.
        let bytes_per_entry = list.bytes().unwrap().len() - 1;
        let capacity = (limit - 1) / bytes_per_entry;
        for n in 1..capacity {
            list.0.insert(entry(n), pointer.clone());
        }
        let bytes = list.bytes().unwrap().len();
        assert!(bytes <= limit && bytes + bytes_per_entry > limit);
        list.0.insert(entry(capacity), pointer);
        assert_eq!(list.bytes().unwrap_err().detail, DeliveryProblem::Capacity.error().detail);
    }

    #[test]
    fn a_hundred_thousand_groups_leave_the_root_small_and_each_is_found_in_the_one_list_that_it_belongs_to() {
        let keys = (0..100_000u32).map(|group| digest(&group.to_le_bytes())).collect::<Vec<_>>();
        let mut full = BTreeMap::<&str, OriginalGroupList>::new();
        for key in &keys {
            full.entry(&key[..LIST_DIGITS]).or_default().0.insert(key.clone(), digest(key.as_bytes()));
        }
        let (mut lists, mut objects) = (OriginalGroupLists::default(), BTreeMap::new());
        // One key names each list, so all of them are changed at once.
        let one_of_each = full.values().map(|list| list.0.keys().next().unwrap().clone()).collect::<Vec<_>>();
        for selected in lists.of(&one_of_each).unwrap() {
            let list = &full[&selected.keys[0][..LIST_DIGITS]];
            let (changed, bytes) = selected.changed(list).unwrap();
            objects.insert(changed.after.clone(), bytes);
            lists.replace(&[changed]).unwrap();
        }
        lists.validate().unwrap();
        assert!(serde_json::to_vec(&lists).unwrap().len() < 20 * 1024);
        assert!(
            objects.values().map(Vec::len).max().unwrap() < 80 * 1024,
            "a commit reads and writes only one of them"
        );
        for asked in keys.chunks(MAX_ORIGINAL_HISTORY_LOOKUP_GROUPS) {
            for selected in lists.of(asked).unwrap() {
                let saved = selected.saved.unwrap();
                let list = OriginalGroupList::from_bytes(&objects[&saved], &saved).unwrap();
                assert!(selected.keys.iter().all(|key| list.pointer(key) == Some(&digest(key.as_bytes()))));
            }
        }
        let unseen = OriginalGroupList::from_bytes(b"{}", &digest(b"{}")).unwrap();
        assert_eq!(unseen.pointer(&keys[0]), None);
    }

    #[test]
    fn of_two_commits_that_change_the_same_list_only_the_first_counts() {
        let key = |digits: &str, group: u8| format!("{digits}{}", &digest(&[group])[LIST_DIGITS..]);
        let changed = |lists: &OriginalGroupLists, keys: &[String]| -> Vec<ChangedList> {
            let change = |selected: SelectedList| {
                let pointers = selected.keys.iter().map(|key| (key.clone(), digest(key.as_bytes()))).collect();
                selected.changed(&OriginalGroupList(pointers)).unwrap().0
            };
            lists.of(keys).unwrap().into_iter().map(change).collect()
        };
        let mut lists = OriginalGroupLists::default();
        let first = changed(&lists, &[key("00", 1)]);
        let second = changed(&lists, &[key("00", 2), key("ff", 2)]);
        lists.replace(&first).unwrap();
        let before = serde_json::to_string(&lists).unwrap();
        let refused = lists.replace(&second).err().unwrap();
        assert_eq!(refused.detail, Some(culprit_model::ErrorDetail::Delivery(DeliveryProblem::Conflict)));
        assert_eq!(serde_json::to_string(&lists).unwrap(), before, "not half of the second");
        lists.replace(&changed(&lists, &[key("ff", 2)])).unwrap();
        assert_eq!(lists.of(&[key("00", 9), key("ff", 9), key("0f", 9)]).unwrap().len(), 3);
        for damaged in [r#"{"0":"#, r#"{"0F":"#, r#"{"000":"#] {
            let text = format!("{damaged}\"{}\"}}", digest(b"list"));
            assert!(serde_json::from_str::<OriginalGroupLists>(&text).unwrap().validate().is_err(), "{text}");
        }
    }
}
