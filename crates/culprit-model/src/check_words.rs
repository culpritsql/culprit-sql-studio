//! Optional check-wording callbacks supplied by an engine's portable profile.

#[allow(clippy::type_complexity)]
#[derive(Clone, Copy)]
pub struct CheckWords {
    pub counted_deadlocks_title: Option<fn(f64, &str, Option<String>) -> String>,
    pub parent_cold_updates: Option<fn(&str, f64, f64, &str) -> String>,
    pub compressed_large_values: Option<fn() -> String>,
    pub compress_log_images: Option<fn(&str) -> String>,
    pub slot_cannot_cap: Option<fn() -> String>,
    pub lost_slot_summary: Option<fn() -> String>,
    pub memory_grant_feedback: Option<fn() -> String>,
    pub missing_statistics_summary: Option<fn() -> String>,
    pub stale_statistics_since_many: Option<fn(&str, Option<String>, usize) -> String>,
}

impl CheckWords {
    pub const NONE: Self = Self {
        counted_deadlocks_title: None,
        parent_cold_updates: None,
        compressed_large_values: None,
        compress_log_images: None,
        slot_cannot_cap: None,
        lost_slot_summary: None,
        memory_grant_feedback: None,
        missing_statistics_summary: None,
        stale_statistics_since_many: None,
    };
}
