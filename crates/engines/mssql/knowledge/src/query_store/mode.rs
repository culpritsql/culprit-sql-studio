/// Query Store being readable does not establish that the connected member records new local executions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryStoreReadMode {
    ReadOnly,
    ReadWrite,
    ReadCaptureSecondary,
}

impl QueryStoreReadMode {
    pub fn from_native(value: &str) -> Option<Self> {
        match value {
            "READ_ONLY" => Some(Self::ReadOnly),
            "READ_WRITE" => Some(Self::ReadWrite),
            "READ_CAPTURE_SECONDARY" => Some(Self::ReadCaptureSecondary),
            _ => None,
        }
    }

    /// Native permission to capture is separate from capture policy, retention and population coverage.
    pub fn accepts_local_capture(self) -> bool {
        matches!(self, Self::ReadWrite | Self::ReadCaptureSecondary)
    }
}

/// Settings are case-insensitive. Only whole native states carry meaning.
/// Raw collector rows still require the precise native spelling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecordedMode {
    Off,
    Readable(QueryStoreReadMode),
}

impl RecordedMode {
    pub(crate) fn from_setting(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("OFF") {
            Some(Self::Off)
        } else {
            QueryStoreReadMode::from_native(&value.to_ascii_uppercase()).map(Self::Readable)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_states_distinguish_historic_readability_from_active_local_capture() {
        for (native, readable, captures) in [
            ("READ_WRITE", true, true),
            ("READ_CAPTURE_SECONDARY", true, true),
            ("READ_ONLY", true, false),
            ("OFF", false, false),
            ("ERROR", false, false),
            ("read_write", false, false),
            ("FUTURE_MODE", false, false),
        ] {
            let mode = QueryStoreReadMode::from_native(native);
            assert_eq!(mode.is_some(), readable, "{native}");
            assert_eq!(mode.is_some_and(QueryStoreReadMode::accepts_local_capture), captures, "{native}");
        }
    }
}

#[cfg(test)]
mod read_tests;
