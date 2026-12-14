//! The source declares how many rows exist. Reopening an archive can return a
//! subset of that population, but it cannot change the count, stream or ordering.
use crate::{
    DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticOriginalRow, ExportedRecord, RetainedRecord, invalid_page,
};
use culprit_model::Result;

pub enum RequiredRows {
    All,
    /// The caller retained selected candidates or knows the archive is incomplete.
    Subset,
}

pub struct ResponseRows<'a, Row: RetainedRecord> {
    source: &'a Row::Source,
    scope_id: String,
    declared: u32,
    rows: &'a [(&'a DiagnosticEvidenceRef, &'a ExportedRecord<Row>)],
}

impl<'a, Row: RetainedRecord> ResponseRows<'a, Row> {
    /// Check the population and each receipt before projecting native rows. The
    /// caller still authenticates storage and the source-specific selection.
    pub(crate) fn from_exports(
        source: &'a Row::Source,
        input: &DiagnosticCaptureRef,
        rows: &'a [(&'a DiagnosticEvidenceRef, &'a ExportedRecord<Row>)],
        required: RequiredRows,
    ) -> Result<Self> {
        let population = Row::declared_population(source).ok_or_else(invalid_page)?;
        if !input.is_valid()
            || rows.len() > population.rows as usize
            || matches!(required, RequiredRows::All) && rows.len() != population.rows as usize
        {
            return Err(invalid_page());
        }
        let scope_id = Row::receipt_scope_id(source)?;
        if scope_id != input.source_scope_id {
            return Err(invalid_page());
        }
        let mut previous = None;
        for (reference, _) in rows {
            if !reference.belongs_to(input)
                || !reference.is_for_stream(population.stream)
                || reference.row_ordinal >= population.rows
                || previous.is_some_and(|ordinal| ordinal >= reference.row_ordinal)
            {
                return Err(invalid_page());
            }
            previous = Some(reference.row_ordinal);
        }
        Ok(Self { source, scope_id, declared: population.rows, rows })
    }

    pub fn source(&self) -> &'a Row::Source {
        self.source
    }

    pub fn declared(&self) -> u32 {
        self.declared
    }

    pub fn missing_singleton(&self) -> bool {
        self.declared == 1 && self.rows.is_empty()
    }

    /// The caller can enforce a family-specific limit before any native row is reconstructed.
    pub fn verified(&self) -> impl Iterator<Item = Result<DiagnosticOriginalRow<'a, Row>>> + '_ {
        self.rows.iter().map(|&(reference, row)| {
            reference.validate_export_in_scope(self.source, &self.scope_id, row)?;
            Ok(DiagnosticOriginalRow { reference, record: &row.record })
        })
    }

    pub fn optional_record(&self) -> Result<Option<DiagnosticOriginalRow<'a, Row>>> {
        match (self.declared, self.rows) {
            (0, []) => Ok(None),
            (1, [_]) => self.verified().next().transpose(),
            _ => Err(invalid_page()),
        }
    }
}
