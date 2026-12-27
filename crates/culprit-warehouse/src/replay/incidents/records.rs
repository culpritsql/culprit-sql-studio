//! Whole captures and exact selected rows retain their DISTINCT proof owners. Only immutable receipts add rows.
use super::{
    Arc, ArchiveDomain, Assembly, BTreeMap, DiagnosticEvidenceRef, EvidenceCapture, EvidenceCaptureMetadata,
    EvidenceGap, IncidentEvidenceAvailability, IncidentReadGap, MAX_DIAGNOSTIC_ANCESTRY_LINKS, Result,
    SelectedEvidenceRecords, VerifiedEvidenceRecord, ancestry, capacity, invalid, range_id_for, references,
};

type RecordKey = (String, String, u32);
fn key(reference: &DiagnosticEvidenceRef) -> Result<RecordKey> {
    Ok((reference.capture_ref().key()?, reference.batch_id.clone(), reference.row_ordinal))
}

pub(super) struct RecordSelections<D: ArchiveDomain> {
    rows: BTreeMap<RecordKey, Arc<SelectedEvidenceRecords<D>>>,
}
impl<D: ArchiveDomain> RecordSelections<D> {
    pub(super) fn new() -> Self {
        Self { rows: BTreeMap::new() }
    }
    pub(super) fn all(&self) -> impl Iterator<Item = &SelectedEvidenceRecords<D>> {
        self.rows.values().map(Arc::as_ref)
    }
    fn known(&self, reference: &DiagnosticEvidenceRef) -> Result<Option<OriginalRows<D>>> {
        let Some(selected) = self.rows.get(&key(reference)?) else { return Ok(None) };
        if !selected.contains_reference(reference)? {
            return Err(invalid());
        }
        Ok(Some(OriginalRows::Selected(selected.clone())))
    }
    fn remember(&mut self, selected: Arc<SelectedEvidenceRecords<D>>) -> Result<()> {
        for reference in selected.references() {
            let key = key(reference)?;
            if let Some(known) = self.rows.get(&key) {
                if !known.contains_reference(reference)? {
                    return Err(invalid());
                }
            } else {
                if self.rows.len() >= MAX_DIAGNOSTIC_ANCESTRY_LINKS {
                    return Err(capacity());
                }
                self.rows.insert(key, selected.clone());
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
enum OriginalRows<D: ArchiveDomain> {
    Capture(Arc<EvidenceCapture<D>>),
    Selected(Arc<SelectedEvidenceRecords<D>>),
}
impl<D: ArchiveDomain> OriginalRows<D> {
    fn selected(&self, reference: &DiagnosticEvidenceRef) -> Result<Option<&VerifiedEvidenceRecord<D::Row>>> {
        match self {
            Self::Capture(capture) => references::selected_record(capture, reference),
            Self::Selected(selected) => selected.selected(reference),
        }
    }
    fn copy(&self, reference: &DiagnosticEvidenceRef) -> Result<Option<&D::PublicCopy>> {
        match self {
            Self::Capture(capture) => capture.public_copy(reference),
            Self::Selected(selected) => selected.public_copy(reference),
        }
    }
    fn source(&self) -> &D::Source {
        match self {
            Self::Capture(capture) => capture.source(),
            Self::Selected(selected) => selected.metadata().source(),
        }
    }
    fn gaps(&self) -> &[EvidenceGap] {
        match self {
            Self::Capture(capture) => capture.gaps(),
            Self::Selected(selected) => selected.gaps(),
        }
    }
}
pub(super) struct RecordLookup<D: ArchiveDomain> {
    rows: BTreeMap<RecordKey, OriginalRows<D>>,
    /// Why no row of a capture was looked up, by the key of the capture.
    unavailable: BTreeMap<String, Vec<EvidenceGap>>,
}
impl<D: ArchiveDomain> RecordLookup<D> {
    pub(super) fn new() -> Self {
        Self { rows: BTreeMap::new(), unavailable: BTreeMap::new() }
    }
    /// The row with everything that its original has.
    pub(super) fn original(
        &self,
        reference: &DiagnosticEvidenceRef,
    ) -> Result<Option<&VerifiedEvidenceRecord<D::Row>>> {
        self.rows.get(&key(reference)?).map(|rows| rows.selected(reference)).transpose().map(Option::flatten)
    }
    /// What the archive shows everybody of a row whose original is private.
    pub(super) fn copy(&self, reference: &DiagnosticEvidenceRef) -> Result<Option<&D::PublicCopy>> {
        self.rows.get(&key(reference)?).map(|rows| rows.copy(reference)).transpose().map(Option::flatten)
    }
    /// What this read can say of a row.
    pub(super) fn availability(&self, reference: &DiagnosticEvidenceRef) -> Result<IncidentEvidenceAvailability> {
        if !self.was_asked_for(reference)? {
            return Ok(IncidentEvidenceAvailability::LimitReached);
        }
        if self.original(reference)?.is_some() {
            return Ok(IncidentEvidenceAvailability::Authenticated);
        }
        let gaps = self.gaps(reference)?;
        if gaps.is_empty() {
            return Err(invalid());
        }
        Ok(match gaps.iter().all(|gap| gap.reason.is_only_private()) {
            true => IncidentEvidenceAvailability::Published,
            false => IncidentEvidenceAvailability::Unavailable { gaps },
        })
    }
    pub(super) fn source(&self, reference: &DiagnosticEvidenceRef) -> Result<Option<&D::Source>> {
        Ok(self.rows.get(&key(reference)?).map(OriginalRows::source))
    }
    /// False if this action had no room to look the row up. Nobody knows then whether it is there.
    fn was_asked_for(&self, reference: &DiagnosticEvidenceRef) -> Result<bool> {
        let key = key(reference)?;
        Ok(self.rows.contains_key(&key) || self.unavailable.contains_key(&key.0))
    }
    fn gaps(&self, reference: &DiagnosticEvidenceRef) -> Result<Vec<EvidenceGap>> {
        let key = key(reference)?;
        Ok(match self.rows.get(&key) {
            Some(rows) => ancestry::row_gaps(rows.gaps(), reference),
            None => self.unavailable.get(&key.0).cloned().unwrap_or_default(),
        })
    }
}

impl<D: ArchiveDomain> Assembly<'_, D> {
    pub(super) async fn record_lookup(&mut self, references: &[DiagnosticEvidenceRef]) -> Result<RecordLookup<D>> {
        if references.len() > MAX_DIAGNOSTIC_ANCESTRY_LINKS {
            return Err(capacity());
        }
        let mut distinct = BTreeMap::new();
        for reference in references {
            if !reference.is_valid() {
                return Err(invalid());
            }
            let key = key(reference)?;
            if distinct.get(&key).is_some_and(|known| *known != reference) {
                return Err(invalid());
            }
            distinct.insert(key, reference);
        }
        let mut groups = BTreeMap::<String, Vec<&DiagnosticEvidenceRef>>::new();
        for reference in distinct.into_values() {
            groups.entry(reference.capture_ref().key()?).or_default().push(reference);
        }
        let mut lookup = RecordLookup::new();
        for group in groups.into_values() {
            let range = range_id_for(self.contract, &group[0].capture)?;
            let mut missing = Vec::new();
            for reference in group {
                if let Some(capture) = self
                    .captures
                    .get(&range)
                    .filter(|capture| capture.families().iter().any(|family| family.stream() == reference.stream))
                {
                    references::validate_capture_reference(capture, &reference.capture_ref())?;
                    lookup.rows.insert(key(reference)?, OriginalRows::Capture(capture.clone()));
                } else if let Some(known) = self.selected_records.known(reference)? {
                    lookup.rows.insert(key(reference)?, known);
                } else {
                    missing.push(reference.clone());
                }
            }
            if missing.is_empty() {
                continue;
            }
            if self
                .selected_records
                .rows
                .len()
                .checked_add(missing.len())
                .is_none_or(|count| count > MAX_DIAGNOSTIC_ANCESTRY_LINKS)
            {
                self.is_limited = true;
                continue;
            }
            let expected = missing[0].capture_ref();
            let availability = self.authenticate_header(&range, &expected).await?;
            if availability != IncidentEvidenceAvailability::Authenticated {
                if let IncidentEvidenceAvailability::Unavailable { gaps } = availability {
                    lookup.unavailable.insert(expected.key()?, gaps.clone());
                    self.gaps.push(IncidentReadGap::CaptureUnavailable { capture: expected, gaps });
                }
                continue;
            }
            let selected = match self.session.read_records(&missing, self.originals).await {
                Ok(selected) => Arc::new(selected),
                Err(error) if self.stops_at(&error) => continue,
                Err(error) => return Err(error),
            };
            self.require_selected_header(&range, selected.metadata())?;
            self.selected_records.remember(selected.clone())?;
            for reference in missing {
                lookup.rows.insert(key(&reference)?, OriginalRows::Selected(selected.clone()));
            }
        }
        Ok(lookup)
    }
    fn require_selected_header(&self, range: &str, actual: &EvidenceCaptureMetadata<D>) -> Result<()> {
        let (capture, manifest, source, from, until) = if let Some(known) = self.captures.get(range) {
            (
                known.capture(),
                known.capture_manifest_sha256(),
                known.source(),
                known.collected_from(),
                known.collected_until(),
            )
        } else if let Some(known) = self.metadata.get(range) {
            (
                known.capture(),
                known.capture_manifest_sha256(),
                known.source(),
                known.collected_from(),
                known.collected_until(),
            )
        } else {
            return Err(invalid());
        };
        if capture != actual.capture()
            || manifest != actual.capture_manifest_sha256()
            || source != actual.source()
            || from != actual.collected_from()
            || until != actual.collected_until()
        {
            return Err(invalid());
        }
        Ok(())
    }
}
