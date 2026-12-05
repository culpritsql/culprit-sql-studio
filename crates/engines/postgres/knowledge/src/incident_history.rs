//! Presentation of a retained transaction-metadata answer.
use culprit_model::t;

pub fn transaction_metadata_prerequisite() -> [String; 2] {
    [t!("view.transaction_metadata.continuation.question"), t!("view.transaction_metadata.continuation.limit")]
}

pub fn transaction_metadata(overflowed: Option<u32>) -> Vec<String> {
    let Some(count) = overflowed else {
        return vec![t!("view.transaction_metadata.limit.unavailable")];
    };
    vec![t!("view.transaction_metadata.answer", count = count), t!("view.transaction_metadata.limit.cause")]
}
