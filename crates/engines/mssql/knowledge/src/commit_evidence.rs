//! Interpret native transaction-log evidence without assigning a current producer.

use culprit_model::{FileKind, t};

pub fn is_log_io(kind: FileKind) -> bool {
    kind == FileKind::Log
}

pub fn is_log_catalog_file(native_type: &str) -> bool {
    native_type == "1"
}

pub fn has_log_records(count: Option<&str>) -> bool {
    count.and_then(|value| value.parse::<u64>().ok()).is_some_and(|value| value > 0)
}

pub enum LogContext {
    Transaction,
    Allocation,
    RateComponent,
}

impl LogContext {
    pub fn summary(self) -> String {
        match self {
            Self::Transaction => t!("view.commit_pipeline.context.transaction"),
            Self::Allocation => t!("view.commit_pipeline.context.allocation"),
            Self::RateComponent => t!("view.commit_pipeline.context.hyperscale"),
        }
    }
}
