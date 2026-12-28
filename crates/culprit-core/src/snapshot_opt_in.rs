use crate::{SnapshotDraft as Snapshot, source_id};
use culprit_model::{SourceId, snapshot_options::SnapshotOptions};

/// A scan option that requires explicit source accounting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnapshotOptIn {
    RequestMemory,
    NativeFailures,
    SharedResources,
    Own(SourceId),
}

impl SnapshotOptIn {
    pub const SHARED: &[Self] = &[Self::RequestMemory, Self::NativeFailures, Self::SharedResources];

    /// Every built-in scan option: the shared ones and each engine's declared optional sources.
    pub fn declared() -> Vec<Self> {
        let mut all = Self::SHARED.to_vec();
        let own: std::collections::BTreeSet<&'static str> =
            crate::engines::every_engine().flat_map(|own| own.sources.optional.own.iter().copied()).collect();
        all.extend(own.into_iter().map(|source| Self::Own(SourceId::from_static(source))));
        all
    }

    pub fn requested(options: &SnapshotOptions) -> impl Iterator<Item = Self> + '_ {
        // Classify every field so a new option needs an explicit accounting decision.
        let SnapshotOptions {
            workload_population: _,
            window_minutes: _,
            top_queries: _,
            plans: _,
            collect_shared_resources,
            collect_request_memory,
            collect_native_failures,
            optional_sources,
        } = options;
        [
            (*collect_request_memory, Self::RequestMemory),
            (*collect_native_failures, Self::NativeFailures),
            (*collect_shared_resources, Self::SharedResources),
        ]
        .into_iter()
        .filter_map(|(enabled, opt_in)| enabled.then_some(opt_in))
        .chain(optional_sources.iter().cloned().map(Self::Own))
    }

    /// The reads with which this engine answers the option.
    pub fn sources_of(&self, engine: &culprit_model::EngineId) -> &'static [&'static str] {
        self.sources(crate::own_policies(engine))
    }

    fn sources(&self, own: &culprit_check_kit::own_policies::OwnPolicies) -> &'static [&'static str] {
        let optional = &own.sources.optional;
        match self {
            Self::RequestMemory => optional.request_memory,
            Self::NativeFailures => optional.native_failures,
            Self::SharedResources => optional.shared_resources,
            Self::Own(source) => {
                let declared: &'static [&'static str] = optional.own;
                declared.iter().position(|&name| name == source.as_str()).map_or(&[], |idx| &declared[idx..=idx])
            }
        }
    }

    /// The outcome's name when a scan can't account for the request.
    pub fn fallback_source(&self) -> &str {
        match self {
            Self::RequestMemory => source_id::CURRENT_REQUEST_MEMORY,
            Self::NativeFailures => source_id::NATIVE_FAILURES,
            Self::SharedResources => source_id::SHARED_RESOURCE_DETAILS,
            Self::Own(source) => source.as_str(),
        }
    }

    /// A matching source outcome or an engine-owned typed assessment answers an explicit request.
    pub fn is_assessed_in(&self, snapshot: &Snapshot, engine: culprit_model::Engine) -> bool {
        let declared = self.sources_of(&engine.id());
        snapshot
            .sources
            .iter()
            .any(|outcome| outcome.source == self.fallback_source() || declared.contains(&outcome.source.as_str()))
            || self.has_evidence(snapshot)
    }

    /// Whether the scan holds what the option asked for, although it may record no outcome of a read.
    pub fn has_evidence(&self, snapshot: &Snapshot) -> bool {
        let engine = &snapshot.server.engine;
        match self {
            // Whoever brings them into a scan may name their source. They stand in the scan's place for them.
            Self::NativeFailures => {
                [snapshot.native_failures_fact(), snapshot.jobs_fact()].iter().any(|fact| matches!(fact, Ok(Some(_))))
            }
            Self::RequestMemory | Self::SharedResources | Self::Own(_) => {
                let read = |source: &&str| matches!(snapshot.fact_read_from(source), Ok(Some(_)));
                self.sources_of(engine).iter().any(read)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SnapshotOptIn;

    #[test]
    fn a_request_without_an_answer_is_recorded_under_the_name_of_its_read() {
        let declared = SnapshotOptIn::declared();
        let recorded: Vec<&str> = declared.iter().map(SnapshotOptIn::fallback_source).collect();
        assert_eq!(
            recorded,
            [
                "current request memory",
                "native failures",
                "shared-resource-details",
                "memory failures",
                "page wait targets",
                "session memory",
                "task space",
            ]
        );
    }
}
