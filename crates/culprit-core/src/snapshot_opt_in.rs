use crate::{SnapshotDraft as Snapshot, source_id};
use culprit_model::snapshot_options::SnapshotOptions;

macro_rules! snapshot_opt_ins {
    ($($kind:ident => ($field:ident, $answers:ident, $source:ident)),+ $(,)?) => {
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

            /// The canonical outcome ID when a scan cannot account for the request.
            pub fn fallback_source(self) -> &'static str {
                match self {
                    $(Self::$kind => source_id::$source),+
                }
            }
        }
    };
}

snapshot_opt_ins! {
    RequestMemory => (collect_request_memory, request_memory, CURRENT_REQUEST_MEMORY),
    SessionMemory => (collect_session_memory, session_memory, SESSION_MEMORY),
    PageWaitTargets => (collect_page_wait_targets, page_wait_targets, PAGE_WAIT_TARGETS),
    TaskSpace => (collect_task_space, task_space, TASK_SPACE),
    MemoryFailures => (collect_memory_failures, memory_failures, MEMORY_FAILURES),
    NativeFailures => (collect_native_failures, native_failures, NATIVE_FAILURES),
    SharedResources => (collect_shared_resources, shared_resources, SHARED_RESOURCE_DETAILS),
}

impl SnapshotOptIn {
    pub(crate) fn matches_source(self, spec: &dyn crate::NativeEngineSpec, source: &str) -> bool {
        source == self.fallback_source() || spec.snapshot_opt_in_sources(self).contains(&source)
    }

    /// A matching source outcome or an engine-owned typed assessment answers an explicit request.
    pub fn is_assessed(self, snapshot: &Snapshot) -> bool {
        self.is_assessed_for(snapshot, snapshot.server.engine.clone())
    }

    pub fn is_assessed_in(self, snapshot: &Snapshot, engine: culprit_model::ResolvedEngine) -> bool {
        self.is_assessed_for(snapshot, engine.id())
    }

    fn is_assessed_for(self, snapshot: &Snapshot, id: culprit_model::EngineId) -> bool {
        let spec = crate::engines::native_spec_for_id(&id);
        snapshot.sources.iter().any(|outcome| self.matches_source(spec, &outcome.source))
            || spec.snapshot_opt_in_has_evidence(self, snapshot)
    }
}
