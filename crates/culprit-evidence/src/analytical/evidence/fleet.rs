//! Bounded per-resource fleet candidate discovery. Every selected candidate is authenticated against immutable
//! recovery manifests and projection indexes before entering a fleet report.
use super::{
    CollectedEvidenceMetrics, DamagedRowSet, EvidenceReadBudget, PublishedResourceClock, PublishedResourceContent,
    PublishedResourceHint, PublishedResourceQuery,
};
use super::{damaged::Listed, resources::Targets};
use crate::{analytical::ranked_answers::AnalysisRules, delivery::contract::Contract};
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::locate_error;
use culprit_model::plan::digest;
use culprit_model::{Result, valid_digest};
use culprit_protocol::{PublishedResourceRequest, WarehouseFleetCursor, WarehouseFleetRequest};
use serde_json::{Map, Value};

#[derive(Clone, Debug)]
pub struct FleetResourceQuery {
    pub selection: WarehouseFleetRequest,
    pub recovery_store_id: String,
    /// Only what its newest analysis calls like this, a database or a whole server. The warehouse knows the name of the
    /// connection, and the database's own name only if the collector may publish it. Without a name only databases.
    pub name: Option<String>,
    /// Of `All`, the newest analysis counts before anything newer. Of any other kind, the newest one.
    pub content: PublishedResourceContent,
    /// Those of the reader. Of several analyses of one read, theirs count first.
    pub rules: AnalysisRules,
}

impl FleetResourceQuery {
    pub fn key(&self, contract: &Contract) -> Result<String> {
        Ok(digest(
            &serde_json::to_vec(&(
                "warehouse-fleet-selection-v4",
                contract.id()?,
                &self.recovery_store_id,
                &self.selection.as_of,
                &self.selection.window,
                self.selection.max_age_seconds,
                &self.selection.filter,
                self.selection.sort,
                &self.name,
                self.content,
                &self.rules,
            ))
            .map_err(|_| locate_error!(invalid()))?,
        ))
    }

    pub fn validate(&self, contract: &Contract) -> Result<()> {
        contract.validate()?;
        self.selection.validate()?;
        if !valid_digest(&self.recovery_store_id) || !self.cursor_matches(contract)? {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
        }
        Ok(())
    }

    /// The recovery namespace is authenticated before a reader classifies a bad cursor as a client request fault.
    pub fn cursor_matches(&self, contract: &Contract) -> Result<bool> {
        self.selection.after.as_ref().map_or(Ok(true), |cursor| Ok(self.key(contract)? == cursor.selection_key))
    }

    pub fn within_budget(&self, contract: &Contract, budget: EvidenceReadBudget) -> Result<Self> {
        self.validate(contract)?;
        budget.validate()?;
        let mut request = self.clone();
        request.selection.page_rows =
            request.selection.page_rows.min(budget.page_rows).min(budget.max_rows.saturating_sub(1));
        if request.selection.page_rows == 0 {
            return Err(locate_error!(DeliveryProblem::Capacity.error()));
        }
        Ok(request)
    }

    pub(super) fn hint_from_values(
        &self,
        contract: &Contract,
        values: &Map<String, Value>,
    ) -> Result<PublishedResourceHint> {
        let base = PublishedResourceQuery {
            selection: PublishedResourceRequest {
                as_of: self.selection.as_of.clone(),
                window: self.selection.window.clone(),
                after: None,
                page_rows: self.selection.page_rows.min(culprit_protocol::MAX_PUBLISHED_RESOURCE_PAGE_ROWS),
            },
            recovery_store_id: self.recovery_store_id.clone(),
            database: None,
            servers: vec![],
            clock: PublishedResourceClock::Acquisition,
            content: self.content,
            rules: self.rules.clone(),
        };
        let targets = if self.name.is_some() { Targets::Any } else { Targets::Databases };
        PublishedResourceHint::from_values(contract, &base, targets, values)
    }
}

pub struct FleetDiscoveryPage {
    pub candidates: Vec<PublishedResourceHint>,
    pub next: Option<WarehouseFleetCursor>,
    pub charged_candidate_rows: u32,
    pub damaged: DamagedRowSet,
    pub metrics: CollectedEvidenceMetrics,
}

pub(super) fn page(
    contract: &Contract,
    request: &FleetResourceQuery,
    page: Listed<PublishedResourceHint>,
) -> Result<FleetDiscoveryPage> {
    let Listed { rows: candidates, has_more, charged_rows: charged_candidate_rows, damaged, metrics } = page;
    request.validate(contract)?;
    let mut previous = request.selection.after.as_ref().map(|cursor| cursor.resource_id.as_str());
    for candidate in &candidates {
        let current = candidate.position.resource_id.as_str();
        if previous.is_some_and(|prior| prior >= current) {
            return Err(locate_error!(invalid()));
        }
        previous = Some(current);
    }
    // Without a row that can be read there is no place to go on from.
    let next = match candidates.last().filter(|_| has_more) {
        Some(last) => Some(WarehouseFleetCursor {
            selection_key: request.key(contract)?,
            resource_id: last.position.resource_id.clone(),
        }),
        None => None,
    };
    Ok(FleetDiscoveryPage { candidates, next, charged_candidate_rows, damaged, metrics })
}

fn invalid() -> culprit_model::Error {
    DeliveryProblem::Integrity.error()
}
