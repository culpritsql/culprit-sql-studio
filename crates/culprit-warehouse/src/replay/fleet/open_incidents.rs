//! The open incidents of the listed databases, whichever read found them. The newest analysis of a database says nothing
//! of the others: it can be about another read, or come from a copy that is fine.
//! A shortage of a whole server belongs to none of its databases, and their own polls leave it to the server. So the row
//! of each database that runs there says it.
use super::{
    ArchiveDomain, ArchivedIncident as _, ArchivedRow, BTreeMap, DeliveryProblem, ErrorDetail, EvidenceCapture,
    EvidenceFamily, EvidenceReadBudget, FleetResourceQuery, IncidentDatabaseSelector, IncidentHistoryEntry,
    KnownArchive, MAX_PARALLEL_MANIFESTS, PublishedResourceContent, PublishedSource as _, ReadFence, Result,
    SessionUsage, intact, invalid, join_all, reopen, t, target, utc_time,
};
use crate::replay::session::MetadataAccounting;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use culprit_evidence::{
    analytical::{
        evidence::{
            DamagedRowSet, IncidentCandidateHint, IncidentCandidateSelection, IncidentDiscoveryPage,
            IncidentDiscoveryRequest, MAX_INCIDENT_CANDIDATE_PAGE_ROWS, matches_resource_hint,
        },
        ranked_answers::OPEN_WITHOUT_NEWS_DAYS,
    },
    delivery::object_store::TypedRecoveryReader,
};
use culprit_protocol::{PublishedResourceWindow, WarehouseFleetCursor, diagnostic_revision::TroubleOf};
use std::collections::BTreeSet;

/// A poll may be so much older than the beginning of an incident and still say where the database ran then. Databases are
/// polled far more often than this. Yesterday's poll says nothing about today, because a database can move.
const RAN_THERE_MINUTES: i64 = 15;
/// With more open incidents than fit on these, the list says that it doesn't know all of them.
const MOST_PAGES: usize = 4;

pub(super) struct Listed<'a> {
    pub(super) resource_id: &'a str,
    pub(super) database: &'a IncidentDatabaseSelector,
    /// The list has read this analysis already, with all its incidents.
    pub(super) range_id: &'a str,
}

pub(super) struct Lookup<'a, D: ArchiveDomain> {
    pub(super) archive: &'a KnownArchive<'a, D>,
    pub(super) recovery: &'a TypedRecoveryReader<D>,
    pub(super) accounting: &'a MetadataAccounting,
    pub(super) query: &'a FleetResourceQuery,
    pub(super) budget: EvidenceReadBudget,
    pub(super) fence: &'a ReadFence,
}

struct RanOn {
    server: IncidentDatabaseSelector,
    at: DateTime<Utc>,
}

struct AtAServer {
    server: IncidentDatabaseSelector,
    connection: String,
    title: String,
    score: f64,
    since: DateTime<Utc>,
}

pub(super) struct OpenIncidents<D: ArchiveDomain> {
    /// By the resource ID of the database, as in all of these.
    ran_on: BTreeMap<String, RanOn>,
    in_databases: BTreeMap<String, Vec<IncidentHistoryEntry>>,
    at_servers: Vec<AtAServer>,
    pub(super) captures: Vec<EvidenceCapture<D>>,
    pub(super) damaged: DamagedRowSet,
    pub(super) is_complete: bool,
}

impl<D: ArchiveDomain> OpenIncidents<D> {
    /// Those of a database that its newest analysis doesn't have.
    pub(super) fn of(&self, resource_id: &str) -> &[IncidentHistoryEntry] {
        self.in_databases.get(resource_id).map_or(&[], Vec::as_slice)
    }

    /// What the row of a database says about its server.
    pub(super) fn at_the_server_of(&self, resource_id: &str) -> Option<String> {
        let ran_on = self.ran_on.get(resource_id)?;
        let mut there: Vec<_> = self.at_servers.iter().filter(|incident| incident.is_about(ran_on)).collect();
        there.sort_by(|left, right| right.score.total_cmp(&left.score).then_with(|| left.title.cmp(&right.title)));
        let connection = &there.first()?.connection;
        let mut titles: Vec<&str> = vec![];
        for incident in &there {
            if !titles.contains(&incident.title.as_str()) {
                titles.push(&incident.title);
            }
        }
        Some(t!("fleet.reader.at_the_server", server = connection, titles = titles.join("; ")))
    }
}

impl AtAServer {
    fn is_about(&self, ran_on: &RanOn) -> bool {
        self.server == ran_on.server && ran_on.at >= self.since - Duration::minutes(RAN_THERE_MINUTES)
    }
}

impl<D: ArchiveDomain> Lookup<'_, D> {
    /// The rows are read already. If the rest of the allowance is too small for this, the list says so and stays.
    pub(super) async fn read(&self, listed: &[Listed<'_>], usage: &mut SessionUsage) -> Result<OpenIncidents<D>> {
        let mut found = OpenIncidents {
            ran_on: BTreeMap::new(),
            in_databases: BTreeMap::new(),
            at_servers: vec![],
            captures: vec![],
            damaged: DamagedRowSet::default(),
            is_complete: true,
        };
        match self.find(listed, usage, &mut found).await {
            Err(error) if error.detail == Some(ErrorDetail::Delivery(DeliveryProblem::Capacity)) => {
                found.is_complete = false;
            }
            read => read?,
        }
        Ok(found)
    }

    async fn find(&self, listed: &[Listed<'_>], usage: &mut SessionUsage, found: &mut OpenIncidents<D>) -> Result<()> {
        // The same database can be listed twice, once deleted and once restored.
        let mut targets: Vec<_> = listed.iter().map(|one| one.database.clone()).collect();
        targets.sort_by(|left, right| left.key().cmp(right.key()));
        targets.dedup();
        if targets.is_empty() {
            return Ok(());
        }
        // Seldom is more open than the newest analyses have. Then this is the only question.
        let first = self.ask(self.question(targets.clone(), true)?, usage, found).await?;
        let mut hints = first.candidates;
        let is_listed = |hint: &IncidentCandidateHint| listed.iter().any(|one| *one.database == hint.database);
        if first.next.is_some() || !hints.iter().all(is_listed) {
            self.where_they_ran(listed, usage, found).await?;
        }
        let servers: BTreeMap<_, _> =
            found.ran_on.values().map(|ran_on| (ran_on.server.key().to_owned(), ran_on.server.clone())).collect();
        if first.next.is_some() {
            // Many are open in this warehouse. Servers of other databases mustn't take the place of the listed ones.
            targets.extend(servers.values().cloned());
            hints = self.ask_for_all(self.question(targets, false)?, usage, found).await?;
        }
        let known: BTreeSet<_> = listed.iter().map(|one| one.range_id).collect();
        let mut ranges: BTreeMap<&str, Vec<&IncidentCandidateHint>> = BTreeMap::new();
        for hint in &hints {
            let range_id = hint.position.range_id.as_str();
            if !known.contains(range_id) && (is_listed(hint) || servers.contains_key(hint.database.key())) {
                ranges.entry(range_id).or_default().push(hint);
            }
        }
        for (range_id, hints) in ranges {
            self.read_analysis(range_id, &hints, usage, found).await?;
        }
        Ok(())
    }

    fn question(&self, targets: Vec<IncidentDatabaseSelector>, any_server: bool) -> Result<IncidentDiscoveryRequest> {
        let from = match &self.query.selection.window {
            Some(window) => window.from.clone(),
            None => self.before_the_end(Duration::days(OPEN_WITHOUT_NEWS_DAYS.into()))?,
        };
        Ok(IncidentDiscoveryRequest {
            selection: IncidentCandidateSelection::Open { targets, any_server, from },
            recorded_before: self.end()?,
            after: None,
            page_rows: MAX_INCIDENT_CANDIDATE_PAGE_ROWS,
        })
    }

    async fn ask(
        &self,
        question: IncidentDiscoveryRequest,
        usage: &mut SessionUsage,
        found: &mut OpenIncidents<D>,
    ) -> Result<IncidentDiscoveryPage> {
        self.fence.check()?;
        let budget = usage.next_read(self.budget, self.accounting)?;
        let service = self.archive.service;
        let mut page = service.reader.incident_candidates(&service.contract, &question, budget).await?;
        usage.record(&page.metrics)?;
        usage.candidate_rows = usage.candidate_rows.saturating_add(page.charged_candidate_rows);
        found.damaged.append(&mut page.damaged);
        Ok(page)
    }

    async fn ask_for_all(
        &self,
        mut question: IncidentDiscoveryRequest,
        usage: &mut SessionUsage,
        found: &mut OpenIncidents<D>,
    ) -> Result<Vec<IncidentCandidateHint>> {
        let mut hints = vec![];
        for _ in 0..MOST_PAGES {
            let mut page = self.ask(question.clone(), usage, found).await?;
            hints.append(&mut page.candidates);
            question.after = page.next;
            if question.after.is_none() {
                return Ok(hints);
            }
        }
        found.is_complete = false;
        Ok(hints)
    }

    /// The newest poll of each listed database says on which server it runs. If the login may not see that, the poll names
    /// no server, and the row says nothing.
    async fn where_they_ran(
        &self,
        listed: &[Listed<'_>],
        usage: &mut SessionUsage,
        found: &mut OpenIncidents<D>,
    ) -> Result<()> {
        self.fence.check()?;
        let listed: BTreeSet<_> = listed.iter().map(|one| one.resource_id).collect();
        let Some(last) = listed.last() else { return Ok(()) };
        let service = self.archive.service;
        let mut polls = self.query.clone();
        polls.content = PublishedResourceContent::Activity;
        let from = self.before_the_end(Duration::seconds(self.query.selection.max_age_seconds.into()))?;
        polls.selection.window = Some(PublishedResourceWindow { from, until: self.end()? });
        polls.selection.after = None;
        if let Some(after) = &self.query.selection.after {
            let selection_key = polls.key(&service.contract)?;
            polls.selection.after =
                Some(WarehouseFleetCursor { selection_key, resource_id: after.resource_id.clone() });
        }
        let budget = usage.next_read(self.budget, self.accounting)?;
        let mut page = service.reader.fleet_candidates(&service.contract, &polls, budget).await?;
        usage.record(&page.metrics)?;
        usage.candidate_rows = usage.candidate_rows.saturating_add(page.charged_candidate_rows);
        found.damaged.append(&mut page.damaged);
        found.is_complete &= page.next.is_none_or(|next| next.resource_id.as_str() >= *last);

        let wanted: Vec<_> =
            page.candidates.iter().filter(|hint| listed.contains(hint.position.resource_id.as_str())).collect();
        for group in wanted.chunks(MAX_PARALLEL_MANIFESTS) {
            self.fence.check()?;
            let manifests = join_all(group.iter().map(|hint| reopen(self.recovery, &hint.position.range_id))).await;
            for (hint, manifest) in group.iter().zip(manifests) {
                let range = match intact(manifest) {
                    Err(error) if error.detail == Some(ErrorDetail::Delivery(DeliveryProblem::NotReady)) => {
                        found.is_complete = false;
                        continue;
                    }
                    range => range?,
                };
                let Some(range) = range.filter(|range| matches_resource_hint(hint, range).unwrap_or(false)) else {
                    found.damaged.insert_capture(&hint.position.range_id, Some(&hint.collected_until));
                    continue;
                };
                let manifest = range.manifest();
                if !polls.selection.accepts_acquisition(&manifest.collected_from, &manifest.collected_until) {
                    continue;
                }
                if let Some(member) = manifest.source.partition().member() {
                    let at = utc_time(&manifest.collected_until).ok_or_else(invalid)?;
                    let server = IncidentDatabaseSelector::of_shared(member)?;
                    found.ran_on.insert(hint.position.resource_id.clone(), RanOn { server, at });
                }
            }
        }
        Ok(())
    }

    /// The archive only points to a row. What the row says comes from its proven copy.
    async fn read_analysis(
        &self,
        range_id: &str,
        hints: &[&IncidentCandidateHint],
        usage: &mut SessionUsage,
        found: &mut OpenIncidents<D>,
    ) -> Result<()> {
        self.fence.check()?;
        let range = match intact(reopen(self.recovery, range_id).await) {
            Err(error) if error.detail == Some(ErrorDetail::Delivery(DeliveryProblem::NotReady)) => {
                found.is_complete = false;
                return Ok(());
            }
            range => range?,
        };
        let Some(range) = range else {
            found.damaged.insert_capture(range_id, None);
            return Ok(());
        };
        let budget = usage.next_read(self.budget, self.accounting)?;
        let reader = &self.archive.service.reader;
        let capture = reader.read_capture(&range, &[EvidenceFamily::DerivedIncidents], budget, None).await?;
        usage.record(capture.metrics())?;
        found.damaged.insert_gaps(capture.range_id(), capture.collected_until(), capture.gaps());
        found.is_complete &= capture.is_read_complete();
        let description = capture.source().observation_envelope().diagnosis().ok_or_else(invalid)?;
        let database = target::<D>(capture.source())?.database().map(|database| database.telemetry_id()).transpose()?;
        for hint in hints {
            let position = &hint.position;
            let record = capture
                .records()
                .iter()
                .find(|row| row.batch_id() == position.batch_id && row.row_ordinal() == position.row_ordinal);
            // The gaps of the capture name it.
            let Some(record) = record else { continue };
            let Some(ArchivedRow::Incident(incident)) = D::published(&record.row().record) else {
                return Err(invalid());
            };
            let entry = incident.entry();
            let is_what_the_archive_said = incident.database() == Some(&hint.database)
                && entry.episode_id == position.episode_id
                && entry.controller_version == position.controller_version
                && entry.revision == position.revision
                && !entry.lifecycle.has_ended()
                && description.contains_capture_for(incident.revision_reference());
            if !is_what_the_archive_said {
                let (range, batch) = (&position.range_id, &position.batch_id);
                found.damaged.insert_row(range, batch, position.row_ordinal, Some(&hint.recorded_at));
                continue;
            }
            match (&database, entry.trouble_of) {
                (Some(database), _) => {
                    found.in_databases.entry(database.clone()).or_default().push(entry.clone());
                }
                (None, TroubleOf::Server) => {
                    let since = utc_time(entry.first_seen_at.as_str()).ok_or_else(invalid)?;
                    let mut incident = incident.clone();
                    incident.refresh_for_reader()?;
                    let answer = incident.reading().answer;
                    found.at_servers.push(AtAServer {
                        server: hint.database.clone(),
                        connection: description.display.connection_alias.clone(),
                        title: answer.title,
                        score: answer.score,
                        since,
                    });
                }
                // The server's poll opened it for one database that nobody watches, or that didn't answer.
                (None, TroubleOf::Database) => {}
            }
        }
        found.captures.push(capture);
        Ok(())
    }

    /// The last moment that the list is about.
    fn end(&self) -> Result<String> {
        let selection = &self.query.selection;
        let as_of = utc_time(&selection.as_of).ok_or_else(invalid)?;
        let window = selection.window.as_ref().map(|window| utc_time(&window.until).ok_or_else(invalid)).transpose()?;
        Ok(written(window.map_or(as_of, |until| until.min(as_of))))
    }

    fn before_the_end(&self, so_long: Duration) -> Result<String> {
        let end = utc_time(&self.end()?).ok_or_else(invalid)?;
        Ok(written(end.checked_sub_signed(so_long).ok_or_else(invalid)?))
    }
}

fn written(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_database_hears_only_of_the_server_on_which_it_ran_then() {
        let at = |text: &str| utc_time(text).unwrap();
        let server = |digit: &str| IncidentDatabaseSelector::from_key(&digit.repeat(64)).unwrap();
        let incident = AtAServer {
            server: server("1"),
            connection: "pool-1".into(),
            title: "Memory is full".into(),
            score: 1.0,
            since: at("2026-12-30T12:00:00Z"),
        };
        let cases = [
            ("it runs there while the incident is open", "1", "2026-12-30T15:00:00Z", true),
            ("its newest poll came shortly before the incident", "1", "2026-12-30T11:50:00Z", true),
            ("it ran there yesterday, and nobody knows where it is now", "1", "2026-12-29T12:00:00Z", false),
            ("it moved to another server", "2", "2026-12-30T15:00:00Z", false),
        ];
        for (case, digit, polled, expected) in cases {
            let ran_on = RanOn { server: server(digit), at: at(polled) };
            assert_eq!(incident.is_about(&ran_on), expected, "{case}");
        }
    }
}
