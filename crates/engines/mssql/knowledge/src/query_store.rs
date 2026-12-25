//! Query Store reads use one native options and interval declaration.

pub mod compilation;
pub mod definitions;
pub mod failure;
pub mod fragment;
pub mod fragments;
pub mod history;
pub mod identity;
pub mod intervals;
pub mod layout;
pub mod matching;
mod mode;
pub mod options;
pub mod page_server_reads;
pub mod periods;
pub mod population;
pub mod reads;
pub mod replicas;
pub mod runtime_fields;
pub mod runtime_fragments;
pub mod settings;
pub mod snapshot;
pub mod sql;
pub mod statement_report;
pub mod timeline;
pub mod variants;
pub mod wait_fragments;
pub mod waits;
#[cfg(feature = "plan-codecs")]
pub mod window;
pub use mode::QueryStoreReadMode;
pub(crate) use mode::RecordedMode;

pub type RuntimeMeasurement = culprit_model::runtime_measurement::RuntimeMeasurement<
    culprit_mssql_portable::reports::page_reads::PageServerReadStatistics,
>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitCapture {
    Enabled,
    Disabled,
}

impl WaitCapture {
    pub fn decode(row: &crate::row::NativeRow) -> culprit_model::Result<Self> {
        use crate::row::{invalid_data, text};
        Self::from_native(&text(row, "wait_stats_capture_mode_desc")?).ok_or_else(invalid_data)
    }

    pub(crate) fn from_setting(value: &str) -> Option<Self> {
        Self::from_native(&value.to_ascii_uppercase())
    }

    fn from_native(value: &str) -> Option<Self> {
        match value {
            "ON" => Some(Self::Enabled),
            "OFF" => Some(Self::Disabled),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowVerification {
    Unchanged,
    RuntimePopulationChanged,
    WaitCaptureChanged,
}

pub const fn verify_window_state(retained: bool, wait_capture_changed: bool) -> WindowVerification {
    if !retained {
        WindowVerification::RuntimePopulationChanged
    } else if wait_capture_changed {
        WindowVerification::WaitCaptureChanged
    } else {
        WindowVerification::Unchanged
    }
}

pub const QUERY_STORE: culprit_model::Source = culprit_model::Source {
    name: crate::read_sources::query_store::QUERY_STORE.id,
    reads: crate::read_sources::query_store::QUERY_STORE.reads,
    delivers: &[culprit_model::Capability::IntervalHistory],
};

/// The database's time per bucket and each query's trend. The checks of single plans don't rest on it.
pub const QUERY_STORE_TIMELINE: culprit_model::Source = culprit_model::Source {
    name: crate::read_sources::query_store::QUERY_STORE_TIMELINE.id,
    reads: crate::read_sources::query_store::QUERY_STORE_TIMELINE.reads,
    delivers: &[],
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::{NativeRow, Val};

    #[test]
    fn disabling_wait_capture_does_not_invalidate_the_runtime_population() {
        let read = |state: &str| {
            WaitCapture::decode(&NativeRow::of(&[("wait_stats_capture_mode_desc", Val::Text(state.into()))]))
        };
        let before = read("ON").unwrap();
        let after = read("OFF").unwrap();
        assert_eq!(verify_window_state(true, before != after), WindowVerification::WaitCaptureChanged);
        assert_eq!(verify_window_state(false, before != after), WindowVerification::RuntimePopulationChanged);
        assert_eq!(verify_window_state(true, before == after), WindowVerification::Unchanged);
        assert!(read("on").is_err());
    }
}
