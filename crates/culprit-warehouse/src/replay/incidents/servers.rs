//! What happens to a whole server belongs to none of its databases. Whoever looks at one of them needs it all the same.
use super::{
    ArchiveDomain, Assembly, BTreeSet, DamagedRowSet, DeliveryProblem, ErrorDetail, EvidenceSession,
    IncidentDatabaseSelector, IncidentReadGap, IncidentRequest, MAX_PUBLISHED_RESOURCE_PAGE_ROWS,
    PublishedResourceRequest, PublishedResourceWindow, PublishedSource as _, Result, intact,
};
use crate::replay::session::SessionUsage;
use culprit_evidence::{
    analytical::evidence::{
        CollectedEvidenceMetrics, MAX_SERVERS_OF_A_DATABASE, PublishedResourceClock, PublishedResourceContent,
        PublishedResourceQuery, matches_resource_hint,
    },
    delivery::recovery::{RecoveryRead as _, reopen},
};
use culprit_protocol::SourcePartition;

/// Each page after the first one begins with another server or with another start of the same one.
const MAX_PAGES: usize = 8;

#[derive(Default)]
struct Servers {
    found: BTreeSet<IncidentDatabaseSelector>,
    damaged: DamagedRowSet,
    is_complete: bool,
}

impl<D: ArchiveDomain> Assembly<'_, D> {
    pub(super) fn servers(&self) -> Vec<IncidentDatabaseSelector> {
        self.servers.iter().cloned().collect()
    }

    /// Every server that the database ran on at that time.
    pub(super) async fn find_servers(&mut self, request: &IncidentRequest) -> Result<()> {
        let window = PublishedResourceWindow { from: request.from.clone(), until: request.until.clone() };
        let mut servers = self.session.servers_of(&request.database, window, &request.recorded_before).await?;
        self.damaged.append(&mut servers.damaged);
        if !servers.is_complete {
            self.note(IncidentReadGap::CandidateLimit);
        }
        self.servers.append(&mut servers.found);
        self.servers.remove(&request.database);
        while self.servers.len() > MAX_SERVERS_OF_A_DATABASE {
            self.servers.pop_last();
            self.note(IncidentReadGap::CandidateLimit);
        }
        Ok(())
    }
}

impl<D: ArchiveDomain> EvidenceSession<'_, D> {
    /// Each poll of a database says on which server it ran. One poll of each source is enough.
    async fn servers_of(
        &mut self,
        database: &IncidentDatabaseSelector,
        window: PublishedResourceWindow,
        as_of: &str,
    ) -> Result<Servers> {
        let archive = self.archive();
        self.perform(
            |budget| budget.validate(),
            |service, budget, fence| async move {
                let (recovery, accounting) = archive.open(budget, &fence).await?;
                let mut query = PublishedResourceQuery {
                    selection: PublishedResourceRequest {
                        as_of: as_of.into(),
                        window: Some(window),
                        after: None,
                        page_rows: MAX_PUBLISHED_RESOURCE_PAGE_ROWS,
                    },
                    recovery_store_id: recovery.id().into(),
                    database: Some(database.clone()),
                    servers: vec![],
                    clock: PublishedResourceClock::Acquisition,
                    content: PublishedResourceContent::Activity,
                    rules: D::current_rules(),
                };
                let mut usage = SessionUsage { metrics: CollectedEvidenceMetrics::default(), candidate_rows: 0 };
                let mut servers = Servers::default();
                let mut read = None;
                for _ in 0..MAX_PAGES {
                    fence.check()?;
                    let budget = usage.next_read(budget, &accounting)?;
                    let mut page = service.reader.resource_candidates(&service.contract, &query, budget).await?;
                    usage.record(&page.metrics)?;
                    usage.candidate_rows = usage.candidate_rows.saturating_add(page.charged_candidate_rows);
                    servers.damaged.append(&mut page.damaged);
                    for hint in &page.candidates {
                        let source = Some((hint.position.resource_id.clone(), hint.position.source_id.clone()));
                        if read == source {
                            continue;
                        }
                        let range = match intact(reopen(&recovery, &hint.position.range_id).await) {
                            Err(error) if error.detail == Some(ErrorDetail::Delivery(DeliveryProblem::NotReady)) => {
                                continue;
                            }
                            range => range?,
                        };
                        let Some(range) = range.filter(|range| matches_resource_hint(hint, range).unwrap_or(false))
                        else {
                            servers.damaged.insert_capture(&hint.position.range_id, Some(&hint.collected_until));
                            continue;
                        };
                        if let SourcePartition::InstanceLocal { member: Some(member), .. } =
                            range.manifest().source.partition()
                        {
                            servers.found.insert(IncidentDatabaseSelector::of_shared(member)?);
                        }
                        read = source;
                    }
                    let Some(mut next) = page.next else {
                        servers.is_complete = true;
                        break;
                    };
                    // The other polls of this source name the same server.
                    next.position.range_id = "f".repeat(64);
                    query.selection.after = Some(next);
                }
                usage.include_metadata(accounting.work()?.bytes)?;
                Ok((servers, usage))
            },
        )
        .await
    }
}
