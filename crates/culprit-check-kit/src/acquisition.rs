//! A reader knows the meaning and settlement rules of its own native interval.
use culprit_model::{Result, reports::source_overhead::SourceNativeIntervalExplanation};

pub trait ExplainNativeWork {
    fn explain_native_interval(&self) -> Result<SourceNativeIntervalExplanation>;
}
