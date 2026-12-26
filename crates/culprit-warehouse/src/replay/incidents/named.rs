//! Which published database a person means by a name.
use super::{
    ArchiveDomain, CancellationToken, DeliveryProblem, Error, ErrorDetail, EvidenceReadBudget, EvidenceService,
    EvidenceSession, IncidentDatabaseSelector, IncidentReport, IncidentRequest, PublishedResourceSelector,
    PublishedSource as _, Result, around_clock, complete_resource, invalid, t,
};
use crate::replay::{
    session::{MetadataAccounting, SessionUsage},
    target,
};
use culprit_evidence::{
    analytical::evidence::{
        CollectedEvidenceMetrics, FleetResourceQuery, intact, matches_resource_hint, resource_namespace_id,
    },
    delivery::{
        object_store::TypedRecoveryReader,
        recovery::{RecoveryRead as _, reopen},
    },
};
use culprit_protocol::WarehouseFleetRequest;

const MAX_RESOURCE_NAME_BYTES: usize = 1024;

impl<D: ArchiveDomain> EvidenceService<D> {
    /// The incidents of the database with this name, from the same allowance as the search for it.
    pub async fn incident_named(
        &self,
        resource_name: &str,
        around: &str,
        budget: EvidenceReadBudget,
        cancellation: &CancellationToken,
    ) -> Result<IncidentReport<D>> {
        around_clock(around)?;
        let as_of = chrono::Utc::now().to_rfc3339();
        let mut session = self.session(budget, cancellation)?;
        let selector = resolve(&mut session, resource_name, &as_of).await?;
        let mut request = IncidentRequest::around_selector(selector.database.clone(), around, budget)?;
        // Discovery and the existing incident assembler share one fixed processing cutoff, not a new native clock.
        request.recorded_before = as_of;
        complete_resource(session, &self.contract, &selector, request).await
    }
}

/// The name of its connection, which every list shows, or else the database's own name. The warehouse looks it up in the
/// newest analysis of each database. The own name isn't in the warehouse unless the collector may publish it, so if nobody
/// is known by this name, the newest capture of each database tells it. Neither grows with the archive.
pub(super) async fn resolve<D: ArchiveDomain>(
    session: &mut EvidenceSession<'_, D>,
    name: &str,
    as_of: &str,
) -> Result<PublishedResourceSelector> {
    if name.trim().is_empty() || name.len() > MAX_RESOURCE_NAME_BYTES || name.chars().any(char::is_control) {
        return Err(Error::invalid(t!("incident.cli.resource_name_invalid")));
    }
    let limit = |error: Error| match error.detail {
        Some(ErrorDetail::Delivery(DeliveryProblem::Capacity)) => {
            error.with_hint(t!("incident.cli.resource_incomplete"))
        }
        _ => error,
    };
    let (mut called, mut is_complete) = databases_called(session, name, true, as_of).await.map_err(limit)?;
    if called.is_empty() {
        (called, is_complete) = databases_called(session, name, false, as_of).await.map_err(limit)?;
    }
    let Some(first) = called.pop() else {
        return Err(Error::invalid(match is_complete {
            true => t!("incident.cli.resource_missing"),
            false => t!("incident.cli.resource_incomplete"),
        }));
    };
    match called.iter().all(|other| *other == first) {
        true => Ok(first),
        false => Err(Error::invalid(t!("incident.cli.resource_ambiguous"))),
    }
}

/// The databases whose capture has this name. The warehouse only says which captures to look at: all of them have the name
/// if it `knows` the name, and otherwise there is one of each database. False if a damaged one couldn't say its name.
async fn databases_called<D: ArchiveDomain>(
    session: &mut EvidenceSession<'_, D>,
    name: &str,
    knows: bool,
    as_of: &str,
) -> Result<(Vec<PublishedResourceSelector>, bool)> {
    session
        .perform(
            |budget| budget.validate(),
            |service, budget, fence| async move {
                let accounting = MetadataAccounting::new(
                    service.recovery.clone(),
                    budget.max_queries,
                    budget.max_proof_bytes,
                    fence.clone(),
                );
                let recovery = TypedRecoveryReader::<D>::open(accounting.clone(), service.contract.clone()).await?;
                let namespace_id = resource_namespace_id(&service.contract, recovery.id())?;
                let mut query = FleetResourceQuery {
                    selection: WarehouseFleetRequest { as_of: as_of.into(), ..Default::default() },
                    recovery_store_id: recovery.id().into(),
                    name: knows.then(|| name.to_owned()),
                    rules: D::current_rules(),
                };
                let mut usage = SessionUsage { metrics: CollectedEvidenceMetrics::default(), candidate_rows: 0 };
                let (mut called, mut is_complete) = (Vec::new(), true);
                loop {
                    fence.check()?;
                    let budget = usage.next_read(budget, &accounting)?;
                    let page = service.reader.fleet_candidates(&service.contract, &query, budget).await?;
                    usage.record(&page.metrics)?;
                    usage.candidate_rows = usage.candidate_rows.saturating_add(page.charged_candidate_rows);
                    is_complete &= page.damaged.told().is_none();
                    for hint in &page.candidates {
                        let range = match intact(reopen(&recovery, &hint.position.range_id).await) {
                            Ok(Some(range)) => range,
                            Ok(None) => {
                                is_complete = false;
                                continue;
                            }
                            Err(error) if error.detail == Some(ErrorDetail::Delivery(DeliveryProblem::NotReady)) => {
                                return Err(Error::invalid(t!("incident.cli.resource_incomplete")));
                            }
                            Err(error) => return Err(error),
                        };
                        if !matches_resource_hint(hint, &range)? {
                            is_complete = false;
                            continue;
                        }
                        let source = &range.manifest().source;
                        let database = target::<D>(source)?.database().ok_or_else(invalid)?;
                        let display = source.observation_envelope().diagnosis().map(|diagnosis| &diagnosis.display);
                        let is_called = database.database == name
                            || display.is_some_and(|display| {
                                display.connection_alias == name || display.database_name.as_deref() == Some(name)
                            });
                        if is_called {
                            let database = IncidentDatabaseSelector::from_route(database)?;
                            called.push(PublishedResourceSelector { namespace_id: namespace_id.clone(), database });
                        }
                    }
                    let Some(next) = page.next else { break };
                    query.selection.after = Some(next);
                }
                usage.include_metadata(accounting.work()?.bytes)?;
                Ok(((called, is_complete), usage))
            },
        )
        .await
}
