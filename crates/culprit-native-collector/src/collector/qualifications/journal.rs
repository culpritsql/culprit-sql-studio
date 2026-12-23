//! Issuance association and its independent artifact pin commit atomically in the existing private journal.

use super::*;
use crate::collector::outbox::{
    Files, RevisionAuthority, records::qualifications as bindings, repository as capture_journal,
};
use bindings::MAX_BINDING_BYTES;
use culprit_model::error_detail::{DeliveryProblem, OutboxProblem};
use culprit_model::locate_error;
use culprit_protocol::{OutboxCaptureState, SourceWorkState};

impl Files {
    pub(super) fn install_qualification(
        &mut self,
        mut binding: Binding,
        captured: CompletedQualificationOriginal,
    ) -> Result<IssuedQualification> {
        if !matches!(self.authority, RevisionAuthority::Local) {
            return Err(locate_error!(DeliveryProblem::Fenced.error()));
        }
        if binding.receipt.evidence.capture_ref() != *captured.capture() {
            return Err(locate_error!(integrity()));
        }
        let index = captured
            .row_ordinals()
            .iter()
            .position(|ordinal| *ordinal == binding.receipt.evidence.row_ordinal)
            .ok_or_else(|| locate_error!(integrity()))?;
        if captured.reference(index)? != binding.receipt.evidence {
            return Err(locate_error!(integrity()));
        }
        let capture = self.journal.capture(&binding.receipt.evidence.capture.observation_id)?;
        if capture.connection != binding.connection
            || capture.state != OutboxCaptureState::Ready
            || capture.source_work != SourceWorkState::Quiescent
        {
            return Err(locate_error!(integrity()));
        }
        let manifest_sha = self.journal.manifest_seal(&capture.identity.observation_id)?;
        if capture.identity != captured.capture().capture
            || manifest_sha.as_deref() != Some(captured.capture().manifest_sha256.as_str())
        {
            return Err(locate_error!(integrity()));
        }
        let extensions = &mut self.extensions;
        self.store.journal.with_accounted_tx(|tx| {
            let previous = bindings::lookup(tx, &binding.connection, &binding.receipt.recipe_id)?;
            if let Some(previous) = previous {
                let previous = decode(&previous)?;
                binding.revision = previous.revision.checked_add(1).ok_or_else(|| locate_error!(capacity()))?;
                if let Some(leases) = extensions.qualification_leases_mut() {
                    leases.retire(&previous.id()?);
                }
                capture_journal::unpin_owner(tx, &owner(&previous.id()?))?;
            }
            let id = binding.id()?;
            bindings::save(tx, &binding.connection, &binding.receipt.recipe_id, &encode(&binding)?)?;
            capture_journal::pin(tx, &owner(&id), &binding.receipt.evidence.capture.observation_id)
        })?;
        self.extensions.qualification_leases_mut().ok_or_else(|| locate_error!(integrity()))?.issue(binding)
    }

    pub(super) fn revoke_qualification(&mut self, connection: &str, recipe_id: &str) -> Result<bool> {
        let extensions = &mut self.extensions;
        self.store.journal.with_accounted_tx(|tx| {
            let previous = bindings::lookup(tx, connection, recipe_id)?;
            let Some(previous) = previous else { return Ok(false) };
            let mut binding = decode(&previous)?;
            if !binding.active {
                return Ok(false);
            }
            let id = binding.id()?;
            if let Some(leases) = extensions.qualification_leases_mut() {
                leases.retire(&id);
            }
            binding.active = false;
            binding.revision = binding.revision.checked_add(1).ok_or_else(|| locate_error!(capacity()))?;
            bindings::save(tx, &binding.connection, &binding.receipt.recipe_id, &encode(&binding)?)?;
            capture_journal::unpin_owner(tx, &owner(&id))?;
            Ok(true)
        })
    }

    pub(super) fn issued_qualifications(
        &mut self,
        control: &ReadControl,
        budget: CompletedCaptureBudget,
    ) -> Result<QualificationBindingsRead> {
        if !matches!(self.authority, RevisionAuthority::Local) {
            return Ok(QualificationBindingsRead { bindings: vec![], bytes_read: 0 });
        }
        let (json, bytes_read) = self.journal.with_conn(|conn| bindings::issued(conn, control, budget))?;
        let mut installed = Vec::new();
        for json in json {
            control.check()?;
            let binding = decode(&json)?;
            if !binding.active {
                installed.push(
                    self.extensions
                        .qualification_leases_mut()
                        .ok_or_else(|| locate_error!(integrity()))?
                        .issue(binding)?,
                );
                continue;
            }
            let id = binding.id()?;
            let pinned: bool = self.journal.with_conn(|conn| {
                capture_journal::pins::owns_pin(conn, &owner(&id), &binding.receipt.evidence.capture.observation_id)
            })?;
            let capture = self.journal.capture(&binding.receipt.evidence.capture.observation_id)?;
            if !pinned
                || capture.connection != binding.connection
                || capture.state != OutboxCaptureState::Ready
                || capture.source_work != SourceWorkState::Quiescent
            {
                return Err(locate_error!(integrity()));
            }
            installed.push(
                self.extensions.qualification_leases_mut().ok_or_else(|| locate_error!(integrity()))?.issue(binding)?,
            );
        }
        Ok(QualificationBindingsRead { bindings: installed, bytes_read })
    }
}

fn owner(id: &str) -> String {
    format!("qualification:{id}")
}
fn encode(binding: &Binding) -> Result<String> {
    let encoded = serde_json::to_string(binding).map_err(|_| locate_error!(integrity()))?;
    if encoded.len() > MAX_BINDING_BYTES {
        return Err(locate_error!(capacity()));
    }
    Ok(encoded)
}
fn decode(json: &str) -> Result<Binding> {
    if json.len() > MAX_BINDING_BYTES {
        return Err(locate_error!(integrity()));
    }
    let binding: Binding = serde_json::from_str(json).map_err(|_| locate_error!(integrity()))?;
    binding.id()?;
    Ok(binding)
}
fn capacity() -> culprit_model::Error {
    problem(OutboxProblem::Capacity)
}
