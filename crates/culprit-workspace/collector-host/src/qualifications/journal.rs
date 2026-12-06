//! Issuance association and its independent artifact pin commit atomically in the existing private journal.
use super::*;
use crate::failure::journal_failure;
use crate::outbox::{Files, RevisionAuthority, journal as capture_journal, storage};
use culprit_model::locate_error;
use rusqlite::{Connection, OptionalExtension, params};

const MAX_QUALIFICATION_BINDINGS: u32 = 256;
const MAX_BINDING_BYTES: usize = 128 * 1024;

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
        let max_bytes = self.store.journal.limits.max_bytes;
        let extension_metadata_bytes = self.store.journal.extension_metadata_bytes;
        let tx = self
            .store
            .journal
            .conn
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let previous: Option<String> = tx
            .query_row(
                "SELECT binding_json FROM qualifications WHERE connection=?1 AND recipe_id=?2",
                params![binding.connection, binding.receipt.recipe_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        if previous.is_none() {
            let count: u32 = tx
                .query_row("SELECT count(*) FROM qualifications", [], |row| row.get(0))
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            if count >= MAX_QUALIFICATION_BINDINGS {
                return Err(locate_error!(capacity()));
            }
        }
        if let Some(previous) = previous {
            let previous = decode(&previous)?;
            binding.revision = previous.revision.checked_add(1).ok_or_else(|| locate_error!(capacity()))?;
            if let Some(leases) = self.extensions.qualification_leases_mut() {
                leases.retire(&previous.id()?);
            }
            tx.execute("DELETE FROM diagnostic_pins WHERE owner=?1", [owner(&previous.id()?)])
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        }
        let id = binding.id()?;
        save_binding(&tx, &binding)?;
        capture_journal::pin(&tx, &owner(&id), &binding.receipt.evidence.capture.observation_id)?;
        enforce_capacity(&tx, max_bytes, extension_metadata_bytes)?;
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        self.extensions.qualification_leases_mut().ok_or_else(|| locate_error!(integrity()))?.issue(binding)
    }

    pub(super) fn revoke_qualification(&mut self, connection: &str, recipe_id: &str) -> Result<bool> {
        let max_bytes = self.store.journal.limits.max_bytes;
        let extension_metadata_bytes = self.store.journal.extension_metadata_bytes;
        let tx = self
            .store
            .journal
            .conn
            .transaction()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let previous: Option<String> = tx
            .query_row(
                "SELECT binding_json FROM qualifications WHERE connection=?1 AND recipe_id=?2",
                params![connection, recipe_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        let Some(previous) = previous else { return Ok(false) };
        let mut binding = decode(&previous)?;
        if !binding.active {
            return Ok(false);
        }
        let id = binding.id()?;
        if let Some(leases) = self.extensions.qualification_leases_mut() {
            leases.retire(&id);
        }
        binding.active = false;
        binding.revision = binding.revision.checked_add(1).ok_or_else(|| locate_error!(capacity()))?;
        save_binding(&tx, &binding)?;
        tx.execute("DELETE FROM diagnostic_pins WHERE owner=?1", [owner(&id)])
            .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        enforce_capacity(&tx, max_bytes, extension_metadata_bytes)?;
        tx.commit().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
        Ok(true)
    }

    pub(super) fn issued_qualifications(
        &mut self,
        control: &ReadControl,
        budget: CompletedCaptureBudget,
    ) -> Result<QualificationBindingsRead> {
        if !matches!(self.authority, RevisionAuthority::Local) {
            return Ok(QualificationBindingsRead { bindings: vec![], bytes_read: 0 });
        }
        let (json, bytes_read) = {
            let mut select = self
                .journal
                .conn
                .prepare("SELECT length(CAST(binding_json AS BLOB)),binding_json FROM qualifications ORDER BY connection,recipe_id LIMIT ?1")
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            let mut rows = select
                .query([MAX_QUALIFICATION_BINDINGS + 1])
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
            let mut json = Vec::new();
            let mut bytes = 0u64;
            while let Some(row) =
                rows.next().map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?
            {
                control.check()?;
                let signed_length: i64 =
                    row.get(0).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
                let length = u64::try_from(signed_length).map_err(|_| locate_error!(integrity()))?;
                if length > MAX_BINDING_BYTES as u64 || json.len() >= MAX_QUALIFICATION_BINDINGS as usize {
                    return Err(locate_error!(integrity()));
                }
                bytes = bytes.checked_add(length).ok_or_else(|| locate_error!(capacity()))?;
                if bytes > budget.max_bytes || json.len() >= budget.max_rows as usize {
                    return Err(locate_error!(DeliveryProblem::Capacity.error()));
                }
                json.push(
                    row.get::<_, String>(1)
                        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?,
                );
            }
            (json, bytes)
        };
        if json.len() > MAX_QUALIFICATION_BINDINGS as usize {
            return Err(locate_error!(integrity()));
        }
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
            let pinned: bool = self
                .journal
                .conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM diagnostic_pins WHERE owner=?1 AND observation_id=?2)",
                    params![owner(&id), binding.receipt.evidence.capture.observation_id],
                    |row| row.get(0),
                )
                .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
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

fn save_binding(conn: &Connection, binding: &Binding) -> Result<()> {
    let json = encode(binding)?;
    let charge =
        (json.len() as u64).checked_add(crate::outbox::CAPTURE_ACCOUNTING).ok_or_else(|| locate_error!(capacity()))?;
    conn.execute(
        "INSERT INTO qualifications VALUES(?1,?2,?3,?4) ON CONFLICT(connection,recipe_id) DO UPDATE SET binding_json=excluded.binding_json,charged_bytes=excluded.charged_bytes",
        params![binding.connection,binding.receipt.recipe_id,json,capture_journal::bytes_to_sql(charge)?],
    ).map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    Ok(())
}
fn enforce_capacity(
    conn: &Connection,
    max_bytes: u64,
    extension_metadata_bytes: crate::outbox::extensions::MetadataBytesFn,
) -> Result<()> {
    let total = capture_journal::capture_bytes(conn)?
        .checked_add(capture_journal::metadata_bytes_with(conn, extension_metadata_bytes)?)
        .ok_or_else(|| locate_error!(capacity()))?;
    if total > max_bytes {
        return Err(locate_error!(capacity()));
    }
    Ok(())
}

pub(crate) fn charged_bytes(conn: &Connection) -> Result<u64> {
    let bytes: i64 = conn
        .query_row("SELECT coalesce(sum(charged_bytes),0) FROM qualifications", [], |row| row.get(0))
        .map_err(|journal_error| journal_failure(locate_error!(storage()), &journal_error))?;
    capture_journal::bytes_from_sql(bytes)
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

pub(crate) const SCHEMA: &str = "
CREATE TABLE qualifications(connection TEXT NOT NULL,recipe_id TEXT NOT NULL,binding_json TEXT NOT NULL,charged_bytes INTEGER NOT NULL CHECK(charged_bytes>=0),PRIMARY KEY(connection,recipe_id));
";
