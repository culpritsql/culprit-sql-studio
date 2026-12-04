//! Resource analysis only uses authenticated receipts from the selected original.
use culprit_evidence::original_projection::{CaptureDomain, OriginalOwners, validate_native_records_in};
use culprit_model::{Result, Roster};

/// Validate the complete selected row set before any owner-specific interpretation.
pub fn admit_original<'a, Domain: CaptureDomain>(
    domain: &Domain,
    source: &Domain::Source,
    rows: &[&'a Domain::Row],
    roster: &Roster,
) -> Result<()> {
    validate_native_records_in(domain, source, rows.iter().copied())?;
    let mut owners = OriginalOwners::default();
    owners.include_in(domain, source, rows.iter().copied())?;
    owners.admit(roster)
}
