//! Retained wait coverage and measured operations for shared presentation.

use std::fmt::Write as _;

use super::yugabyte::ClusterWaits;
use culprit_core::{ResolvedSnapshot, facts::CountersSummary, source_id};
use culprit_model::{format, resources::FileScope, t};

pub struct RetainedOverview<'a> {
    cluster: ClusterWaits<'a>,
    operations: CountersSummary<'a>,
    sessions_unavailable: Option<String>,
}

impl<'a> RetainedOverview<'a> {
    pub fn from_snapshot(snapshot: &ResolvedSnapshot<'a>) -> Self {
        Self {
            cluster: ClusterWaits::from_snapshot(snapshot),
            operations: snapshot.wire().counters_summary(),
            sessions_unavailable: snapshot.wire().source_problem(&[source_id::SESSIONS]),
        }
    }

    pub fn operations(&self) -> &CountersSummary<'a> {
        &self.operations
    }

    pub fn activity_unavailable(&self) -> Option<&str> {
        self.cluster.activity_unavailable()
    }

    pub fn sessions_unavailable(&self) -> Option<&str> {
        self.sessions_unavailable.as_deref()
    }

    pub fn notes(&self) -> impl Iterator<Item = &str> {
        self.activity_unavailable().into_iter().chain(self.sessions_unavailable())
    }

    pub(super) fn write_cluster_json(&self, response: &mut serde_json::Value) {
        self.cluster.write_json(response);
    }

    pub fn termination_text(&self) -> String {
        self.cluster.termination_text()
    }

    pub fn operations_text(&self) -> String {
        let mut text = self.cluster.node_resources_text();
        for space in &self.operations.spaces {
            let growth = match space.growth_enabled {
                Some(true) => t!("cli.waits.growth.configured"),
                Some(false) => t!("cli.waits.growth.unavailable"),
                None => t!("cli.unknown"),
            };
            let space_line = t!(
                "cli.waits.space",
                used = format::bytes(space.used_bytes),
                total = format::bytes(space.total_bytes),
                scope = scope_label(space.scope),
                growth = growth
            );
            writeln!(text, "{}: {space_line} {}", space.name, t!("cli.waits.headroom")).expect("writing to a String");
            if let Some(reason) = &space.reuse_wait {
                writeln!(text, "  {}", t!("cli.waits.log_reuse", reason = reason)).expect("writing to a String");
            }
            for part in &space.parts {
                writeln!(text, "  {}: {}", part.name, format::bytes(part.bytes)).expect("writing to a String");
            }
        }
        for c in &self.operations.counters {
            let since = c.since.clone().unwrap_or_else(|| t!("cli.waits.unknown_reset"));
            let recorded = t!(
                "cli.waits.counter",
                n = c.count,
                count = format::count(c.count),
                scope = scope_label(c.scope),
                since = since
            );
            writeln!(
                text,
                "{} · {}: {recorded} {}",
                culprit_model::wire_name(&c.kind).replace('-', " "),
                c.subject,
                t!("cli.waits.counter_not_incident")
            )
            .expect("writing to a String");
        }
        if let Some(wal) = &self.operations.sqlite {
            let size = wal.wal_bytes.map_or_else(|| t!("cli.unknown"), format::bytes);
            writeln!(text, "{} {}", t!("cli.waits.wal", size = size), t!("cli.waits.wal_not_work"))
                .expect("writing to a String");
        }
        for seq in &self.operations.sequences {
            let line = t!(
                "cli.waits.sequence",
                current = seq.current.to_string(),
                minimum = seq.minimum.to_string(),
                maximum = seq.maximum.to_string(),
                increment = seq.increment.to_string(),
                cycles = seq.cycles.to_string()
            );
            writeln!(text, "{}: {line} {}", seq.name, t!("cli.waits.sequence_no_forecast"))
                .expect("writing to a String");
        }
        for age in &self.operations.multixacts {
            writeln!(text, "{}: {}", age.subject, t!("cli.waits.multixact", age = format::count(age.age)))
                .expect("writing to a String");
        }
        if let Some(cluster) = &self.operations.cluster {
            let state = cluster.local_state.clone().unwrap_or_else(|| t!("cli.waits.state_unknown"));
            writeln!(
                text,
                "{}",
                t!(
                    "cli.waits.galera",
                    ready = flag_label(cluster.ready),
                    connected = flag_label(cluster.connected),
                    primary = flag_label(cluster.primary_component),
                    state = state
                )
            )
            .expect("writing to a String");
        }
        text
    }
}

fn scope_label(scope: FileScope) -> String {
    match scope {
        FileScope::Database => t!("cli.waits.scope.database"),
        FileScope::Server => t!("cli.waits.scope.server"),
    }
}
fn flag_label(value: Option<bool>) -> String {
    match value {
        Some(true) => t!("cli.yes"),
        Some(false) => t!("cli.no"),
        None => t!("cli.unknown"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::SnapshotDraft;
    use culprit_model::coverage::{SourceOutcome, SourceState};
    use culprit_model::{LocalizedText, SourceId};

    #[test]
    fn only_the_admitted_cluster_owner_can_publish_an_activity_refusal() {
        for (fixture, expected) in [
            (include_str!("../../../../../fixtures/yugabyte-demo.json"), Some("fixture activity is unavailable")),
            (include_str!("../../../../../fixtures/sqlite-demo.json"), None),
        ] {
            let mut snapshot: SnapshotDraft = serde_json::from_str(fixture).unwrap();
            snapshot.sources.retain(|source| {
                source.source.as_str() != culprit_yugabyte_knowledge::scan_sources::ACTIVITY_HISTORY.name
            });
            snapshot.sources.push(SourceOutcome {
                source: SourceId::parse(culprit_yugabyte_knowledge::scan_sources::ACTIVITY_HISTORY.name).unwrap(),
                state: SourceState::Unavailable,
                reason: Some(LocalizedText::engine("fixture activity is unavailable")),
            });
            let roster = culprit_portable_roster::builtin_roster();
            let admitted = ResolvedSnapshot::resolve(&snapshot, &roster).unwrap();
            assert_eq!(RetainedOverview::from_snapshot(&admitted).activity_unavailable(), expected);
        }
    }
}
