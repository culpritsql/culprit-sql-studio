//! What a saved capture says about the CPU and the memory of the nodes. A scan, a window and an incident all take it from
//! here.

use crate::{
    evidence::{YB_SERVERS_METRICS_SOURCE, YugabyteFact},
    operational::saved_node,
    reads::resources::reading,
    scan_sources::NODE_RESOURCES,
};
use culprit_model::{
    ErrorCode, LocalizedText, Result, SourceOutcome, SourceState, StateSourceCoverage, coverage::read_outcome,
    error_detail::DeliveryProblem, i18n::Message, message, native_counters::NativeCounterSet,
};
use culprit_protocol::{
    own_rows::{RowSource, SharedBody},
    saved_report::{OwnRead, ReadBody, ReadRow},
    saved_scan::{SavedCapture, SavedRow},
};
use culprit_yugabyte_portable::reports::{NodeResource, NodeResources};

pub(crate) struct SavedNodes<'a> {
    /// Under the name that a scan has for this read.
    pub outcome: SourceOutcome,
    /// Each with the position of its row in the capture.
    pub nodes: Vec<(usize, NodeResource)>,
    /// Why no node is known, or why one can be missing.
    pub missing: Option<Message>,
    pub observed_from: &'a str,
    pub observed_until: &'a str,
}

impl<'a> SavedNodes<'a> {
    /// `None` for a capture that never asked for them.
    pub fn of<Read, Source: RowSource<Row>, Row: SavedRow>(
        capture: &SavedCapture<'a, YugabyteFact<Read>, Source, Row>,
    ) -> Result<Option<Self>> {
        let Some(header) = capture.source.operational_header() else { return Ok(None) };
        let Some(read) = header.sources.iter().find(|read| read.source == YB_SERVERS_METRICS_SOURCE) else {
            return Ok(None);
        };
        let rows = capture.rows.iter().filter(|(_, row)| row.sample().source.as_str() == YB_SERVERS_METRICS_SOURCE);
        let rows = rows.filter_map(|&(position, row)| Some((position, row.counters()?)));
        Self::read(read, rows, capture.complete, [&header.observed_from, &header.observed_until]).map(Some)
    }

    /// The same for the report of one capture, which holds nothing but the rows of this source.
    pub fn alone<Read>(capture: &'a OwnRead<'_, YugabyteFact<Read>>) -> Result<Self> {
        let &[read] = capture.sources.as_slice() else { return Err(DeliveryProblem::UnsupportedSchema.error()) };
        let counters = |(position, row): (usize, &ReadRow<'a, YugabyteFact<Read>>)| match row.body {
            ReadBody::Shared(SharedBody::Counters(counters)) => Ok((position, counters)),
            _ => Err(DeliveryProblem::Integrity.error()),
        };
        let rows = capture.rows.iter().enumerate().map(counters).collect::<Result<Vec<_>>>()?;
        let context = &capture.context;
        Self::read(read, rows, capture.is_complete(), [&context.observed_from, &context.observed_until])
    }

    fn read<'r>(
        read: &StateSourceCoverage,
        rows: impl IntoIterator<Item = (usize, &'r NativeCounterSet)>,
        complete: bool,
        [observed_from, observed_until]: [&'a str; 2],
    ) -> Result<Self> {
        let nodes: Vec<_> = rows.into_iter().map(|(position, row)| (position, saved_node(row))).collect();
        let named = StateSourceCoverage { source: NODE_RESOURCES.name.into(), ..read.clone() };
        let outcome = read_outcome(&named, nodes.len(), complete)?;
        let missing = missing(read, &outcome);
        Ok(Self { outcome, nodes, missing, observed_from, observed_until })
    }

    /// Without a single node, it says nothing but why.
    pub fn report(self) -> NodeResources {
        let nodes: Vec<_> = self.nodes.into_iter().map(|(_, node)| node).collect();
        let mut report = reading(self.observed_from.into(), self.observed_until.into(), nodes);
        report.partial = self.missing.is_some();
        if report.nodes.is_empty() {
            report.notes.clear();
        }
        report.notes.extend(self.missing.map(LocalizedText::new));
        report
    }
}

fn missing(read: &StateSourceCoverage, outcome: &SourceOutcome) -> Option<Message> {
    let unread = || message!("machines.yugabyte.refused");
    let refused = |code| match code {
        ErrorCode::PermissionDenied => message!("provider.yugabyte.error.resources_privilege_hint"),
        _ => unread(),
    };
    let known = || outcome.reason.as_ref().map(LocalizedText::message).or_else(|| read.failure_message(refused));
    match outcome.state {
        SourceState::Collected => None,
        SourceState::Empty => Some(message!("machines.yugabyte.no_node")),
        SourceState::Partial => {
            Some(known().unwrap_or_else(|| message!("provider.yugabyte.coverage.resources_partial")))
        }
        SourceState::Unavailable | SourceState::NotApplicable => Some(known().unwrap_or_else(unread)),
    }
}

#[cfg(test)]
mod tests;
