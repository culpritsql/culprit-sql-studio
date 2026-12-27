//! The analyses that a view reads, chosen by what the view knows of them. A view that knows it and yet reads every analysis
//! of the archive gets slower with each day, though its answer doesn't grow.
use super::literal;
use crate::{
    catalog::SchemaCatalog,
    eligibility::{self, Published},
};
use culprit_evidence::analytical::{query_helpers::QueryHelperBinding, schema::control::PUBLICATIONS};
use culprit_model::Result;
use culprit_protocol::{TelemetryStream, derived_diagnosis::DERIVED_DIAGNOSIS_SOURCE};

const ASOF: &str = "asof={asof:DateTime64(9, 'UTC')}";
/// How a view names an incident to the views that it reads. ClickHouse hands a list on from view to view only up to about
/// one MiB: 15,000 IDs, but more than 100,000 of these. Two incidents with the same key would only be read together, every
/// answer still goes by the ID.
const EPISODE_KEY: &str = "cityHash64(EpisodeId)";

type Select = fn(&SchemaCatalog, &str, &str, &str, &str) -> String;

pub(super) struct ChosenAnalyses<'a> {
    pub(super) catalog: &'a SchemaCatalog,
    pub(super) binding: &'a QueryHelperBinding,
    pub(super) archive: &'a str,
    pub(super) history: &'a str,
}
impl ChosenAnalyses<'_> {
    /// `ranges` names at least the ranges that the view with this `parameter` reads.
    fn reads(&self, select: Select, view: &str, parameter: &str, ranges: String) -> (String, Published) {
        let view = format!("{}{view}", self.binding.policy.name);
        let archive = format!("{} AND RangeId IN {ranges}", self.archive);
        let definition = select(self.catalog, &view, &archive, "1", self.history);
        (definition, Published { view: format!("{view}({parameter},{ASOF})"), ranges })
    }
    /// The analyses from a moment on. The table has them side by side by database and time, their names all over it.
    fn later_reads(&self) -> (String, Published) {
        let view = format!("{}LaterReads", self.binding.policy.name);
        let archive = format!("{} AND SourceName={}", self.archive, literal(DERIVED_DIAGNOSIS_SOURCE));
        let chosen = "CollectedUntil>={since:DateTime64(9, 'UTC')}";
        let definition = eligibility::published_copies(self.catalog, &view, &archive, chosen, self.history);
        let published = Published {
            view: format!("{view}(since={{since:DateTime64(9, 'UTC')}},{ASOF})"),
            ranges: format!("(SELECT RangeId FROM {PUBLICATIONS} WHERE {archive} AND {chosen})"),
        };
        (definition, published)
    }
    /// What `friendly.sql` has instead of its markers.
    pub(super) fn values(&self) -> Result<Vec<(&'static str, String)>> {
        let n = &self.binding.policy.name;
        let incidents = self.catalog.get(TelemetryStream::DerivedIncidents)?;
        let in_episodes = format!("{EPISODE_KEY} IN {{episodes:Array(UInt64)}}");
        let (episode_reads, of_episodes) = self.reads(
            eligibility::published_copies,
            "EpisodeReads",
            "episodes={episodes:Array(UInt64)}",
            format!("(SELECT RangeId FROM {} WHERE {in_episodes})", incidents.table()),
        );
        let (named_reads, named) = self.reads(
            eligibility::published_where,
            "ChosenReads",
            "ranges={ranges:Array(String)}",
            "{ranges:Array(String)}".into(),
        );
        let (later_reads, later) = self.later_reads();
        let batches = |stream, view: &str| -> Result<String> {
            Ok(eligibility::complete_batches(self.catalog.get(stream)?, &format!("{n}{view}"), &named))
        };
        let rows = |stream, view: &str| -> Result<String> {
            Ok(eligibility::eligible_among(self.catalog.get(stream)?, &format!("{n}{view}"), &named, "1"))
        };
        Ok(vec![
            ("$EPISODE_KEY", EPISODE_KEY.to_owned()),
            ("$EPISODE_READS", episode_reads),
            (
                "$EPISODE_ROWS",
                eligibility::eligible_among(incidents, &format!("{n}EpisodeRows"), &of_episodes, &in_episodes),
            ),
            ("$CHOSEN_READS", named_reads),
            ("$INCIDENT_BATCHES", batches(TelemetryStream::DerivedIncidents, "IncidentBatches")?),
            ("$FINDING_BATCHES", batches(TelemetryStream::DerivedFindings, "FindingBatches")?),
            ("$CHANGE_BATCHES", batches(TelemetryStream::DerivedChanges, "ChangeBatches")?),
            ("$CHOSEN_FINDINGS", rows(TelemetryStream::DerivedFindings, "ChosenFindings")?),
            ("$CHOSEN_DEADLOCKS", rows(TelemetryStream::DeadlockEvents, "ChosenDeadlocks")?),
            ("$LATER_READS", later_reads),
            ("$LATER_BATCHES", eligibility::complete_batches(incidents, &format!("{n}LaterBatches"), &later)),
        ])
    }
}
