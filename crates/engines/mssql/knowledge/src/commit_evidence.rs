//! Interpret native transaction-log evidence without assigning a current producer.

pub mod increases;

use culprit_model::FileKind;
use culprit_model::native_counters::{CounterNature, NativeCounterSample, NativeCounterSet};
use culprit_protocol::reports::commit_pipeline::{CommitPipelineCounterKind as Kind, CommitPipelineStage as Stage};

pub(crate) fn is_log_space(point: &crate::resources::space::MssqlOperationalSpace) -> bool {
    point.population == crate::resources::space::StoragePopulation::DatabaseTransactionLog
}

pub(crate) fn is_log_io(kind: FileKind) -> bool {
    kind == FileKind::Log
}

pub(crate) fn is_log_catalog_file(native_type: &str) -> bool {
    native_type == "1"
}

pub fn wait_stage(native: &str) -> Option<Stage> {
    Some(match native {
        "WRITELOG" => Stage::LocalLogFlush,
        "LOGBUFFER" => Stage::LogBufferSpace,
        "LOGMGR_RESERVE_APPEND" => Stage::LogSpaceReuse,
        "HADR_SYNC_COMMIT" => Stage::SynchronousHardeningAcknowledgement,
        _ => {
            let culprit_model::waits::WaitMechanism::LogRateGovernance(component) =
                crate::activity::waits::mechanism(native)?
            else {
                return None;
            };
            Stage::RateGovernance { component: Some(component) }
        }
    })
}

/// Only a recognized cumulative counter with its exact native unit supplies a quantity.
pub fn counter_kind(source: &str, set: &NativeCounterSet, counter: &NativeCounterSample) -> Option<Kind> {
    if source != crate::read_sources::resources::PERFORMANCE_COUNTERS.id {
        return None;
    }
    let spec = crate::resources::performance::PROFILE.field_in_sample(
        set,
        &counter.native_object,
        &counter.native_name,
        counter.native_instance.as_deref(),
    )?;
    let native_type = counter.native_type.as_deref()?.parse::<i32>().ok()?;
    if spec.meaning(native_type) != (counter.nature, counter.unit) || counter.nature != CounterNature::Cumulative {
        return None;
    }
    Some(match spec.id {
        "log_bytes_flushed" => Kind::WrittenBytes,
        "log_flushes" => Kind::FlushOperations,
        "log_flush_wait" => Kind::FlushWaitTime,
        _ => return None,
    })
}
