//! Which published database or server a person means by a name.
use super::{
    ArchiveDomain, CancellationToken, DeliveryProblem, Error, ErrorDetail, EvidenceReadBudget, EvidenceService,
    EvidenceSession, IncidentDatabaseSelector, IncidentReport, IncidentRequest, IncidentTime,
    PublishedResourceSelector, PublishedSource as _, Result, around_clock, complete_resource, invalid, t,
};
use crate::replay::{session::SessionUsage, target};
use culprit_evidence::{
    analytical::evidence::{
        CollectedEvidenceMetrics, FleetResourceQuery, PublishedResourceContent, intact, matches_resource_hint,
        resource_namespace_id,
    },
    delivery::recovery::{RecoveryRead as _, reopen},
};
use culprit_protocol::WarehouseFleetRequest;
use std::collections::BTreeSet;

const MAX_RESOURCE_NAME_BYTES: usize = 1024;

impl<D: ArchiveDomain> EvidenceService<D> {
    /// The incidents of the database with this name, from the same allowance as the search for it.
    pub async fn incident_named(
        &self,
        resource_name: &str,
        time: IncidentTime<'_>,
        budget: EvidenceReadBudget,
        cancellation: &CancellationToken,
    ) -> Result<IncidentReport<D>> {
        let as_of = match time {
            IncidentTime::Around(at) => around_clock(at).map(|_| chrono::Utc::now().to_rfc3339())?,
            IncidentTime::Window { as_of, .. } => as_of.to_owned(),
        };
        let mut session = self.session(budget, cancellation)?;
        let named = resolve(&mut session, resource_name, &as_of).await?;
        let database = named.selector.database.clone();
        let mut request = IncidentRequest::for_selector(database, time, budget)?;
        // Discovery and the existing incident assembler share one fixed processing cutoff, not a new native clock.
        request.recorded_before = as_of;
        complete_resource(session, &self.contract, named, request).await
    }
}

/// What a name leads to.
pub(in crate::replay) struct NamedResource {
    pub(in crate::replay) selector: PublishedResourceSelector,
    /// The servers that go by the same name. Whoever asks for the database hears of them too.
    pub(in crate::replay) servers: BTreeSet<IncidentDatabaseSelector>,
}

impl From<PublishedResourceSelector> for NamedResource {
    fn from(selector: PublishedResourceSelector) -> Self {
        Self { selector, servers: BTreeSet::new() }
    }
}

/// The name of its connection, which every list shows, or else the database's own name. The warehouse looks it up in the
/// newest analysis of each database. The own name isn't in the warehouse unless the collector may publish it, so if nobody
/// is known by this name, the newest capture of each database tells it. Neither grows with the archive.
pub(super) async fn resolve<D: ArchiveDomain>(
    session: &mut EvidenceSession<'_, D>,
    name: &str,
    as_of: &str,
) -> Result<NamedResource> {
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
    let Called { databases, mut servers, namespace_id } = called;
    let database = match databases.len() {
        0 => servers.pop_first(),
        1 => databases.into_iter().next(),
        _ => return Err(Error::invalid(t!("incident.cli.resource_ambiguous"))),
    };
    let Some(database) = database else {
        return Err(Error::invalid(match is_complete {
            true => t!("incident.cli.resource_missing"),
            false => t!("incident.cli.resource_incomplete"),
        }));
    };
    Ok(NamedResource { selector: PublishedResourceSelector { namespace_id, database }, servers })
}

/// Everything that goes by one name.
struct Called {
    databases: BTreeSet<IncidentDatabaseSelector>,
    servers: BTreeSet<IncidentDatabaseSelector>,
    namespace_id: String,
}

impl Called {
    fn is_empty(&self) -> bool {
        self.databases.is_empty() && self.servers.is_empty()
    }
}

/// The databases and servers whose capture has this name. The warehouse only says which captures to look at: all of them have the name
/// if it `knows` the name, and otherwise there is one of each database. False if a damaged one couldn't say its name.
async fn databases_called<D: ArchiveDomain>(
    session: &mut EvidenceSession<'_, D>,
    name: &str,
    knows: bool,
    as_of: &str,
) -> Result<(Called, bool)> {
    let archive = session.archive();
    session
        .perform(
            |budget| budget.validate(),
            |service, budget, fence| async move {
                let (recovery, accounting) = archive.open(budget, &fence).await?;
                let namespace_id = resource_namespace_id(&service.contract, recovery.id())?;
                let mut query = FleetResourceQuery {
                    selection: WarehouseFleetRequest { as_of: as_of.into(), ..Default::default() },
                    recovery_store_id: recovery.id().into(),
                    content: PublishedResourceContent::All,
                    name: knows.then(|| name.to_owned()),
                    rules: D::current_rules(),
                };
                let mut usage = SessionUsage { metrics: CollectedEvidenceMetrics::default(), candidate_rows: 0 };
                let mut called = Called { databases: BTreeSet::new(), servers: BTreeSet::new(), namespace_id };
                let mut is_complete = true;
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
                        let target = target::<D>(source)?;
                        let display = source.observation_envelope().diagnosis().map(|diagnosis| &diagnosis.display);
                        let is_called = target.database().is_some_and(|database| database.database == name)
                            || display.is_some_and(|display| {
                                display.connection_alias == name || display.database_name.as_deref() == Some(name)
                            });
                        if is_called {
                            let selector = IncidentDatabaseSelector::of(target)?.ok_or_else(invalid)?;
                            match target.database() {
                                Some(_) => called.databases.insert(selector),
                                None => called.servers.insert(selector),
                            };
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
