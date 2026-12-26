use crate::{NativeScan, SnapshotDraft as Snapshot, source_id};
use culprit_model::snapshot_options::SnapshotOptions;

macro_rules! snapshot_opt_ins {
    ($($kind:ident => ($field:ident, $answers:ident)),+ $(,)?) => {
        /// A scan option that requires explicit source accounting.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum SnapshotOptIn {
            $($kind),+
        }

        impl SnapshotOptIn {
            pub const ALL: &[Self] = &[$(Self::$kind),+];

            pub fn requested(options: &SnapshotOptions) -> impl Iterator<Item = Self> {
                // Classify every field so a new option needs an explicit accounting decision.
                let SnapshotOptions {
                    workload_population: _,
                    window_minutes: _,
                    top_queries: _,
                    plans: _,
                    $($field),+
                } = options;
                [$((*$field, Self::$kind)),+].into_iter()
                    .filter_map(|(enabled, opt_in)| enabled.then_some(opt_in))
            }

            pub(crate) fn sources(self, declarations: &culprit_protocol::scan_sources::OptionalSources) -> &'static [&'static str] {
                match self {
                    $(Self::$kind => declarations.$answers),+
                }
            }
        }
    };
}

snapshot_opt_ins! {
    RequestMemory => (collect_request_memory, request_memory),
    SessionMemory => (collect_session_memory, session_memory),
    PageWaitTargets => (collect_page_wait_targets, page_wait_targets),
    TaskSpace => (collect_task_space, task_space),
    MemoryFailures => (collect_memory_failures, memory_failures),
    NativeFailures => (collect_native_failures, native_failures),
    SharedResources => (collect_shared_resources, shared_resources),
}

impl SnapshotOptIn {
    /// The outcome's name when a scan can't account for the request. Several engines answer the first three. Each of
    /// the others is one engine's own read, so its declaration names it.
    pub fn fallback_source(self) -> &'static str {
        match self {
            Self::RequestMemory => source_id::CURRENT_REQUEST_MEMORY,
            Self::NativeFailures => source_id::NATIVE_FAILURES,
            Self::SharedResources => source_id::SHARED_RESOURCE_DETAILS,
            Self::SessionMemory | Self::PageWaitTargets | Self::TaskSpace | Self::MemoryFailures => {
                let declared =
                    <dyn NativeScan>::every_engine().find_map(|sources| self.sources(&sources.optional).first());
                declared.copied().expect("an engine declares the read behind each scan option")
            }
        }
    }

    /// A matching source outcome or an engine-owned typed assessment answers an explicit request.
    pub fn is_assessed_in(self, snapshot: &Snapshot, engine: culprit_model::Engine) -> bool {
        let scan = crate::engines::native_spec_for_id(&engine.id()).scan();
        let declared = scan.opt_in_sources(self);
        snapshot
            .sources
            .iter()
            .any(|outcome| outcome.source == self.fallback_source() || declared.contains(&outcome.source.as_str()))
            || scan.has_evidence(self, snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::SnapshotOptIn;

    #[test]
    fn a_request_without_an_answer_is_recorded_under_the_name_of_its_read() {
        let recorded: Vec<&str> = SnapshotOptIn::ALL.iter().map(|opt_in| opt_in.fallback_source()).collect();
        assert_eq!(
            recorded,
            [
                "current request memory",
                "session memory",
                "page wait targets",
                "task space",
                "memory failures",
                "native failures",
                "shared-resource-details",
            ]
        );
    }
}
