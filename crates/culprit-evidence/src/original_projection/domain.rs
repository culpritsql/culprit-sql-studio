//! Portable binding checks for a row in an already authenticated original.
use crate::delivery::evidence::RowReceipt;
use culprit_model::{CaptureIdentity, EngineId, EngineOwners, Result, error_detail::DeliveryProblem, locate_error};
use culprit_protocol::{CaptureExport, ExportedRecord, RetainedRecord, TelemetryStream};

/// The composition root supplies the native envelope, row and receipt types.
pub trait CaptureDomain {
    type Source: EngineOwners<EngineId>;
    type Row;
    type Payload: EngineOwners<EngineId>;
    type Receipt: Eq;

    fn source_owner(&self, source: &Self::Source) -> EngineId;
    fn payload<'a>(&self, row: &'a Self::Row) -> &'a Self::Payload;
    fn binding<'a>(&self, row: &'a Self::Row) -> RecordBinding<'a>;
    fn receipt(&self, row: &Self::Row, ordinal: u32) -> Result<Self::Receipt>;
    /// Validate the row against its source scope and collection bounds.
    fn matches_source(&self, source: &Self::Source, capture: &CaptureIdentity, row: &Self::Row) -> Result<bool>;
    fn validate_retained(&self, source: &Self::Source, payload: &Self::Payload) -> Result<()>;
}

/// Receipt binding for the protocol's export envelope. Only the producer interprets its payload.
pub(crate) struct ExportCapture<Row>(std::marker::PhantomData<fn() -> Row>);

impl<Row> ExportCapture<Row> {
    pub(crate) const fn new() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<Row: RetainedRecord> CaptureDomain for ExportCapture<Row> {
    type Source = <Row as CaptureExport>::Source;
    type Row = ExportedRecord<Row>;
    type Payload = Row;
    type Receipt = RowReceipt;

    fn source_owner(&self, source: &Row::Source) -> EngineId {
        Row::source_owner(source)
    }
    fn payload<'a>(&self, row: &'a Self::Row) -> &'a Row {
        &row.record
    }
    fn binding<'a>(&self, row: &'a Self::Row) -> RecordBinding<'a> {
        RecordBinding { capture: &row.capture, batch_id: &row.batch_id, stream: row.record.stream() }
    }
    fn receipt(&self, row: &Self::Row, ordinal: u32) -> Result<RowReceipt> {
        RowReceipt::from_export(row, ordinal)
    }
    fn matches_source(&self, source: &Row::Source, capture: &CaptureIdentity, row: &Self::Row) -> Result<bool> {
        // Stored rows no longer belong to a live collection. Failure to reproduce an
        // authenticated row is an integrity failure, even if its producer reports an invalid page.
        let rebound = ExportedRecord::new(source, capture, row.record.clone())
            .map_err(|_| locate_error!(DeliveryProblem::Integrity.error(), "evidence.row_receipt.source_binding"))?;
        Ok(rebound == *row)
    }
    fn validate_retained(&self, source: &Row::Source, payload: &Row) -> Result<()> {
        payload.validate_retained(source)
    }
}

#[derive(PartialEq, Eq)]
pub struct RecordBinding<'a> {
    pub capture: &'a CaptureIdentity,
    pub batch_id: &'a str,
    pub stream: TelemetryStream,
}

/// Check the exact original membership before asking the domain to qualify its native scope.
pub(crate) fn authenticate_row<D: CaptureDomain>(
    domain: &D,
    source: &D::Source,
    binding: RecordBinding<'_>,
    ordinal: u32,
    expected: &D::Receipt,
    row: &D::Row,
) -> Result<D::Receipt> {
    let invalid = || locate_error!(DeliveryProblem::Integrity.error(), "evidence.batch_row.receipt_binding");
    if domain.binding(row) != binding {
        return Err(invalid());
    }
    let receipt = domain.receipt(row, ordinal)?;
    if receipt != *expected || !domain.matches_source(source, binding.capture, row)? {
        return Err(invalid());
    }
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    struct TestDomain(Cell<usize>);
    struct Row {
        capture: CaptureIdentity,
        batch: String,
        digest: u32,
    }
    impl CaptureDomain for TestDomain {
        type Source = ();
        type Row = Row;
        type Payload = ();
        type Receipt = (u32, u32);

        fn source_owner(&self, _: &()) -> EngineId {
            EngineId::from_static("test-owner")
        }
        fn payload<'a>(&self, _: &'a Row) -> &'a () {
            &()
        }
        fn binding<'a>(&self, row: &'a Row) -> RecordBinding<'a> {
            RecordBinding { capture: &row.capture, batch_id: &row.batch, stream: TelemetryStream::QueryWaits }
        }
        fn receipt(&self, row: &Row, ordinal: u32) -> Result<Self::Receipt> {
            Ok((ordinal, row.digest))
        }
        fn matches_source(&self, _: &(), _: &CaptureIdentity, _: &Row) -> Result<bool> {
            self.0.set(self.0.get() + 1);
            Ok(true)
        }
        fn validate_retained(&self, _: &(), _: &()) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_foreign_binding_or_receipt_never_reaches_native_qualification() {
        let domain = TestDomain(Cell::new(0));
        let capture = CaptureIdentity { observation_id: "original".into(), revision: None };
        let mut row = Row { capture: capture.clone(), batch: "other".into(), digest: 123 };
        let binding = || RecordBinding { capture: &capture, batch_id: "batch", stream: TelemetryStream::QueryWaits };
        assert!(authenticate_row(&domain, &(), binding(), 1, &(1, 123), &row).is_err());
        row.batch = "batch".into();
        assert!(authenticate_row(&domain, &(), binding(), 2, &(1, 123), &row).is_err());
        assert!(authenticate_row(&domain, &(), binding(), 1, &(1, 456), &row).is_err());
        assert_eq!(domain.0.get(), 0);
        assert_eq!(authenticate_row(&domain, &(), binding(), 1, &(1, 123), &row).unwrap(), (1, 123));
        assert_eq!(domain.0.get(), 1);
    }
}
