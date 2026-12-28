//! A focused grant read binds one subject and each resource peer to its own native receipt.
use super::{ExecutionGrantObservation, MAX_REQUEST_MEMORY_OBSERVATIONS, focus::GrantPoint, statements};
use crate::request_work::participant::RequestObservation;
use crate::{source_read::named_statement::NamedStatement, sources::CURRENT_REQUEST_MEMORY};
use culprit_model::Result;
use culprit_protocol::{CollectionStop, DiagnosticEvidenceRef, NativeRecordIdentity};
use std::collections::BTreeSet;

pub type RecordedGrant<'a, Request> = (&'a DiagnosticEvidenceRef, &'a ExecutionGrantObservation<Request>);

/// Keep each observation with its authenticated ordinal, including sparse data.
pub fn recorded_grants<'a, Row: crate::facts::snapshot::OwnRow>(
    entries: &'a [(DiagnosticEvidenceRef, &'a Row)],
) -> Result<Vec<RecordedGrant<'a, crate::facts::snapshot::RequestIn<Row>>>> {
    use crate::facts::{MssqlFact, snapshot::SnapshotSample as _};
    entries
        .iter()
        .map(|(receipt, row)| match row.native_fact() {
            Some(MssqlFact::ExecutionGrant(grant)) => Ok((receipt, grant.as_ref())),
            _ => Err(culprit_model::locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error())),
        })
        .collect()
}

impl<Request: RequestObservation> ExecutionGrantObservation<Request> {
    pub(super) fn matches_receipt(&self, receipt: &DiagnosticEvidenceRef) -> Result<bool> {
        Ok(matches!(&receipt.native_key, NativeRecordIdentity::Operational {source,key}
            if *source == self.source && *key == self.key()?))
    }
}

/// Whether this can be a row of an answer about query memory.
pub(crate) fn is_grant_receipt(reference: &DiagnosticEvidenceRef) -> bool {
    reference.is_valid()
        && (reference.row_ordinal as usize) < MAX_REQUEST_MEMORY_OBSERVATIONS
        && matches!(&reference.native_key, NativeRecordIdentity::Operational { source, .. }
            if source == CURRENT_REQUEST_MEMORY.name)
}

pub struct GrantReceipts<'a> {
    subject: &'a DiagnosticEvidenceRef,
    peers: Vec<&'a DiagnosticEvidenceRef>,
    statements: Vec<NamedStatement>,
}

impl<'a> GrantReceipts<'a> {
    /// What the subject and the largest of its peers ran.
    pub fn statements(&self) -> &[NamedStatement] {
        &self.statements
    }

    pub fn subject(&self) -> &'a DiagnosticEvidenceRef {
        self.subject
    }

    pub fn peers(&self) -> impl ExactSizeIterator<Item = &'a DiagnosticEvidenceRef> + '_ {
        self.peers.iter().copied()
    }

    pub fn references(&self) -> impl Iterator<Item = &'a DiagnosticEvidenceRef> + '_ {
        std::iter::once(self.subject).chain(self.peers())
    }

    /// A replay may supply rows in a different order. Receipt positions and roles do not change.
    pub fn matches(
        &self,
        subject: &DiagnosticEvidenceRef,
        peers: &[DiagnosticEvidenceRef],
        named: &[NamedStatement],
    ) -> bool {
        self.subject == subject
            && self.peers.len() == peers.len()
            && self.peers.iter().all(|peer| peers.contains(peer))
            && self.statements == named
    }

    pub fn valid_report(
        subject: &DiagnosticEvidenceRef,
        peers: &[DiagnosticEvidenceRef],
        named: &[NamedStatement],
    ) -> bool {
        valid_roster(subject, peers.iter()) && (named.is_empty() || NamedStatement::are_askable(named))
    }
}

fn valid_roster<'a>(
    subject: &'a DiagnosticEvidenceRef,
    peers: impl ExactSizeIterator<Item = &'a DiagnosticEvidenceRef> + Clone,
) -> bool {
    let NativeRecordIdentity::Operational { source: owner, .. } = &subject.native_key else { return false };
    let count = peers.len() + 1;
    let mut keys = BTreeSet::new();
    let mut receipts = std::iter::once(subject).chain(peers);
    count <= MAX_REQUEST_MEMORY_OBSERVATIONS
        && DiagnosticEvidenceRef::are_distinct(receipts.clone())
        && receipts.all(|receipt| {
            receipt.capture == subject.capture
                && (receipt.row_ordinal as usize) < count
                && matches!(&receipt.native_key, NativeRecordIdentity::Operational { source, key }
                    if source == owner && keys.insert(key))
        })
}

impl GrantPoint<'_> {
    /// Bind each reopened receipt to its own grant. An ordinal in a sparse read refers
    /// to the original population, while the returned index addresses this slice.
    pub(crate) fn checked_subject_index<Request: RequestObservation>(
        &self,
        rows: &[RecordedGrant<'_, Request>],
        complete: bool,
    ) -> Result<Option<usize>> {
        let subject = self.observed_subject_index(rows.iter().map(|(_, row)| *row), complete)?;
        for &(receipt, row) in rows {
            if !row.matches_receipt(receipt)? {
                return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
            }
        }
        Ok(subject)
    }

    /// The caller checks the full serialized payload against the manifest. Here every
    /// receipt must also identify its exact native grant within the complete roster.
    pub fn receipts<'r, Request: RequestObservation + 'r>(
        &self,
        rows: &[RecordedGrant<'r, Request>],
    ) -> Result<Option<GrantReceipts<'r>>> {
        let Some(index) = self.checked_subject_index(rows, true)? else {
            return Ok(None);
        };
        let invalid = || culprit_model::locate_error!(CollectionStop::InvalidPage.error());
        let subject = rows[index].0;
        let mut peers = Vec::with_capacity(rows.len() - 1);
        for (position, &(receipt, _)) in rows.iter().enumerate() {
            if position != index {
                peers.push(receipt);
            }
        }
        if !valid_roster(subject, peers.iter().copied()) {
            return Err(invalid());
        }
        let statements = statements::named(rows[index].1, rows.iter().map(|(_, grant)| *grant));
        Ok(Some(GrantReceipts { subject, peers, statements }))
    }
}
