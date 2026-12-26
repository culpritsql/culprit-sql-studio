//! A question that was asked of the logical database after one of its requests waited, and the receipts of its answer.
use super::{page_waits::reference, request_memory::context, workers::request};
use crate::activity::MssqlActivityPoint;
use culprit_model::SourceState;
use culprit_protocol::{
    CollectionTarget, DiagnosticEvidenceRef, NativeReadContext, NativeRecordIdentity, source_read::SnapshotReceipts,
};

pub const DATABASE: &str = "native-hs-logical-database";
pub const ANSWERED_AT: &str = "2020-01-01T08:02:00Z";

/// The row of the answer with this key.
pub fn row(source: &str, key: String, ordinal: u32) -> DiagnosticEvidenceRef {
    reference(NativeRecordIdentity::Operational { source: source.into(), key }, ordinal)
}

pub fn receipts(source: &str, source_state: SourceState) -> SnapshotReceipts {
    let mut asked = context();
    let CollectionTarget::Database(database) = &mut asked.target else { unreachable!("the question is a database's") };
    database.incarnation = Some(DATABASE.into());
    SnapshotReceipts {
        basis: reference(NativeRecordIdentity::Activity(request::<MssqlActivityPoint>("50").key), 0),
        result: row(source, "any".into(), 0).capture_ref(),
        result_context: NativeReadContext {
            observed_from: ANSWERED_AT.into(),
            observed_until: ANSWERED_AT.into(),
            ..asked.clone()
        },
        basis_context: asked,
        source_state,
    }
}
