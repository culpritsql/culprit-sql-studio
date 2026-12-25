//! Bind reopened native rows to the same receipt and source checks used by live reads.
use super::SourceReadAnswer;
use crate::telemetry::source_read::{SourceReadExecutionScope, SourceReadFocus, invalid};
use crate::telemetry::{CollectionDescription, ExportedRecord, SourceObservation, TelemetryRecord};
use culprit_model::Result;
use culprit_protocol::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticOriginalRow, RequiredRows, ResponseRows,
    source_read::SnapshotReceipts,
};

pub(in crate::telemetry::source_read) struct SourceReadResponse<'a> {
    pub receipts: SnapshotReceipts,
    pub rows: ResponseRows<'a, TelemetryRecord>,
}

impl SourceReadFocus {
    pub(super) fn read_result<'a>(
        &self,
        original_source: &CollectionDescription,
        original: &ExportedRecord,
        source: &'a CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &'a [(&'a DiagnosticEvidenceRef, &'a ExportedRecord)],
    ) -> Result<SourceReadResponse<'a>> {
        let header = source.observation.source_read_header().ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        let execution = SourceReadExecutionScope::from_context(self.question, &header.execution)?;
        let basis_context = self
            .authorized_original_context(original_source, &execution)
            .ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        if !self.matches_original(original_source, original) {
            return Err(culprit_model::locate_error!(invalid()));
        }
        self.response_rows(basis_context, source, capture, rows, true)
    }

    /// The caller has either authenticated the trigger for issuance or is checking
    /// an existing answer against independently reopened response rows. This step
    /// establishes only the response, never authority to issue a new answer.
    pub(in crate::telemetry::source_read) fn response_rows<'a>(
        &self,
        basis_context: culprit_protocol::NativeReadContext,
        source: &'a CollectionDescription,
        capture: &DiagnosticCaptureRef,
        rows: &'a [(&'a DiagnosticEvidenceRef, &'a ExportedRecord)],
        complete: bool,
    ) -> Result<SourceReadResponse<'a>> {
        let required = if complete && !self.selects_result_rows() { RequiredRows::All } else { RequiredRows::Subset };
        let (receipts, rows) =
            SourceObservation::response_records(source, self, basis_context, capture, rows, required)?;
        Ok(SourceReadResponse { receipts, rows })
    }
}

impl SourceReadAnswer {
    /// A response can disprove a saved answer even after the trigger expires.
    /// Authenticate its available rows under the original header, without
    /// granting authority to issue a fresh answer or fill a gap.
    pub(crate) fn verify_reopened_selection(
        &self,
        focus: &SourceReadFocus,
        source: &CollectionDescription,
        rows: &[(&DiagnosticEvidenceRef, &ExportedRecord)],
        complete: bool,
    ) -> Result<()> {
        let response = focus.response_rows(self.original().1.clone(), source, self.result(), rows, complete)?;
        let matches = match self {
            Self::Mssql(value) => return value.verify_reopened_selection(focus, response, complete),
            Self::Mysql(value) => response.matches_metadata_lock(value.metadata_lock(), complete)?,
            Self::Postgres(value) => value.matches_reopened_answer(focus, response)?,
            Self::ReadableSecondaryRecovery(value) => response.matches_readable_secondary_recovery(value, focus)?,
        };
        matches.then_some(()).ok_or_else(|| culprit_model::locate_error!(invalid()))
    }
}

impl<'a> SourceReadResponse<'a> {
    fn operational(
        row: DiagnosticOriginalRow<'a, TelemetryRecord>,
    ) -> Result<(&'a DiagnosticEvidenceRef, &'a crate::Observation)> {
        let TelemetryRecord::Operational(point) = row.record else {
            return Err(culprit_model::locate_error!(invalid()));
        };
        Ok((row.reference, point))
    }

    pub fn optional_point(&self) -> Result<Option<(&'a DiagnosticEvidenceRef, &'a crate::Observation)>> {
        self.rows.optional_record()?.map(Self::operational).transpose()
    }

    pub fn single_point(&self) -> Result<(&'a DiagnosticEvidenceRef, &'a crate::Observation)> {
        self.optional_point()?.ok_or_else(|| culprit_model::locate_error!(invalid()))
    }

    pub fn points(&self) -> impl Iterator<Item = Result<(&'a DiagnosticEvidenceRef, &'a crate::Observation)>> + '_ {
        self.rows.verified().map(|row| row.and_then(Self::operational))
    }

    /// The only row, as the kind of fact that the question asks for.
    pub fn single_fact<T>(
        &self,
        select: impl Fn(&'a crate::ObservationBody) -> Option<&'a T>,
    ) -> Result<(&'a DiagnosticEvidenceRef, &'a T)> {
        self.single_point().and_then(|point| Self::fact(point, &select))
    }

    /// Every row as the kind of fact that the question asks for. A row of another kind refuses the answer.
    pub fn facts<T: 'a>(
        &self,
        select: impl Fn(&'a crate::ObservationBody) -> Option<&'a T>,
    ) -> impl Iterator<Item = Result<(&'a DiagnosticEvidenceRef, &'a T)>> {
        self.points().map(move |point| Self::fact(point?, &select))
    }

    /// The same for an answer that holds a limited number of rows.
    pub fn facts_up_to<T: 'a>(
        &self,
        most: usize,
        select: impl Fn(&'a crate::ObservationBody) -> Option<&'a T>,
    ) -> Result<Vec<(&'a DiagnosticEvidenceRef, &'a T)>> {
        if self.rows.declared() as usize > most {
            return Err(culprit_model::locate_error!(invalid()));
        }
        self.facts(select).collect()
    }

    fn fact<T>(
        (reference, point): (&'a DiagnosticEvidenceRef, &'a crate::Observation),
        select: impl Fn(&'a crate::ObservationBody) -> Option<&'a T>,
    ) -> Result<(&'a DiagnosticEvidenceRef, &'a T)> {
        let fact = select(&point.body).ok_or_else(|| culprit_model::locate_error!(invalid()))?;
        Ok((reference, fact))
    }
}
