//! Presentation of a retained transaction-metadata answer.
use culprit_model::t;

pub mod counter_events;

pub fn transaction_metadata_prerequisite() -> [String; 2] {
    [t!("view.transaction_metadata.continuation.question"), t!("view.transaction_metadata.continuation.limit")]
}

pub fn transaction_metadata(overflowed: Option<u32>) -> Vec<String> {
    let Some(count) = overflowed else {
        return vec![t!("view.transaction_metadata.limit.unavailable")];
    };
    vec![t!("view.transaction_metadata.answer", count = count), t!("view.transaction_metadata.limit.cause")]
}

pub fn sequence_capacity_title(name: &str, remaining_steps: Option<std::num::NonZeroU16>) -> String {
    match remaining_steps {
        None => culprit_model::t!("incident.native.sequence.boundary", name = name),
        Some(steps) => culprit_model::t!(
            "incident.native.sequence.near_boundary",
            name = name,
            n = steps.get(),
            count = culprit_model::format::digits(steps.to_string())
        ),
    }
}
