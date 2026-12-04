//! Delivery failures are typed; callers never branch on translated messages.
pub use culprit_model::error_detail::DeliveryProblem;
pub use culprit_protocol::{DeliveryBacklog, DeliveryEntry, DeliveryPhase, QuarantineCounts};
