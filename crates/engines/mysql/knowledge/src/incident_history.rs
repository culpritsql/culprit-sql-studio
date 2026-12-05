//! Presentation of native incident evidence.
pub fn metadata_lock_context() -> String {
    culprit_model::t!("view.metadata_queue.candidate.recorded")
}

pub fn missing_metadata_lock_context() -> String {
    culprit_model::t!("view.metadata_queue.candidate.missing")
}

pub fn auto_increment_capacity_title(name: &str, remaining_steps: Option<std::num::NonZeroU16>) -> String {
    match remaining_steps {
        None => culprit_model::t!("incident.native.auto.boundary", name = name),
        Some(steps) => culprit_model::t!(
            "incident.native.auto.near_boundary",
            name = name,
            n = steps.get(),
            count = culprit_model::format::digits(steps.to_string())
        ),
    }
}
