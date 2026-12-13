//! Presentation of a retained transaction-metadata answer.
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

pub mod counter_events;

pub fn transaction_metadata_prerequisite() -> [Message; 2] {
    [
        message!("view.transaction_metadata.continuation.question"),
        message!("view.transaction_metadata.continuation.limit"),
    ]
}

pub fn transaction_metadata(overflowed: Option<u32>) -> Vec<Message> {
    let Some(count) = overflowed else {
        return vec![message!("view.transaction_metadata.limit.unavailable")];
    };
    vec![message!("view.transaction_metadata.answer", count = count), message!("view.transaction_metadata.limit.cause")]
}

pub fn sequence_capacity_title(name: &str, remaining_steps: Option<std::num::NonZeroU16>) -> Message {
    match remaining_steps {
        None => message!("incident.native.sequence.boundary", name = name),
        Some(steps) => message!(
            "incident.native.sequence.near_boundary",
            name = name,
            n = steps.get(),
            count = MessageValue::Digits(steps.to_string())
        ),
    }
}
