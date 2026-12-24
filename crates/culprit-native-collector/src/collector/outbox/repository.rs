//! Bind the protocol journal to native request and manifest admission exactly once.
pub(crate) use culprit_collector_host::outbox::repository::*;
pub(crate) type Journal = CaptureJournal<super::domain::NativeCaptures>;
pub(crate) type Capture = CaptureRecord<super::domain::NativeCaptures>;
