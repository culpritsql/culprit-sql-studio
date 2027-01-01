//! What else this collector watches on the server of a poll. `culprit-checks` decides which target has an incident that
//! several of them see.
use super::*;
use crate::collector::outbox::{
    Files,
    records::diagnostics::{WatchedPart, other_parts, save_answer, save_part},
};
use culprit_checks::blocking::{OnThisServer, OtherTarget};
use culprit_core::retained_synthesis::collected_evidence::server_of;
use culprit_model::UtcInstant;
use culprit_protocol::{
    diagnostic_checkpoint_key,
    diagnostic_revision::{ReadLacks, RevisionSignal as _, TroubleOf},
};

/// The part of a server that a target watches.
struct Part {
    /// The ID that the server proved. Two servers can have the same name, and one server can have two.
    server: String,
    /// `None` for the server itself.
    database: Option<String>,
    controller_key: String,
    /// What was read. Another kind of read says nothing about whether this one answers.
    read: String,
}

impl Part {
    /// `None` for a capture that doesn't prove its server.
    fn of(input: &DiagnosticInput) -> Result<Option<Self>> {
        let database = match &input.source.target {
            CollectionTarget::Database(database) => Some(database.database.clone()),
            CollectionTarget::Shared(_) => None,
            CollectionTarget::ConfiguredConnection(_) => return Ok(None),
        };
        let Some(server) = server_of(&input.source)? else { return Ok(None) };
        let controller_key = diagnostic_checkpoint_key(&input.source.target, input.controller_version)?;
        let read = serde_json::to_string(&input.source.observation.collection())
            .map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?;
        Ok(Some(Self { server, database, controller_key, read }))
    }

    fn watched(&self) -> WatchedPart<'_> {
        let Self { server, database, controller_key, read } = self;
        WatchedPart { server, database: database.as_deref(), controller_key, read }
    }
}

/// When the server was read, by its own clock. `None` for a history, which has the times of its rows only.
fn read_at(input: &DiagnosticInput) -> Result<Option<UtcInstant>> {
    let observation = &input.source.observation;
    let polled = observation.activity().map(|poll| poll.at.as_str());
    let at = polled.or_else(|| observation.snapshot().map(|read| read.observed_until.as_str()));
    let broken = |_| locate_error!(CollectionStop::InvalidPage.error());
    at.map(|at| UtcInstant::parse(at).map_err(broken)).transpose()
}

/// Only asked if the capture opens an incident, or if a database has one that can go on at its server. Every other capture
/// is right without it.
pub(super) async fn on_this_server(
    outbox: &mut Outbox,
    input: &DiagnosticInput,
    diagnosis: &Diagnosis,
) -> Result<Option<OnThisServer<DiagnosticEpisode>>> {
    let is_known = |episode: &DiagnosticEpisode| {
        input.checkpoint.iter().flat_map(|before| &before.episodes).any(|known| known.id == episode.id)
    };
    let is_database = input.source.target.database().is_some();
    let can_go_on_there = |episode: &DiagnosticEpisode| {
        is_database && !episode.lifecycle.has_ended() && episode.signal.trouble_of() == TroubleOf::Server
    };
    if diagnosis.update.checkpoint.episodes.iter().all(|episode| is_known(episode) && !can_go_on_there(episode)) {
        return Ok(None);
    }
    let Some((part, at)) = Part::of(input)?.zip(read_at(input)?) else { return Ok(None) };
    let read = move |files: &mut Files| {
        files.journal.with_conn(|conn| other_parts::<DiagnosticEpisode>(conn, &part.watched()))
    };
    let others = outbox.files.run(|| read).await?.into_iter().map(|other| {
        let open = other.checkpoint.into_iter().flat_map(|checkpoint| checkpoint.episodes);
        // After a failover a target still has the incidents of the server on which it was before.
        let on_this_one = |episode: &DiagnosticEpisode| episode.scope.partition.same_member(&input.source.partition);
        let open = open.filter(|episode| !episode.lifecycle.has_ended() && on_this_one(episode)).collect();
        (other.database, OtherTarget { answers: other.answers_until.is_some_and(|until| until >= at), open })
    });
    Ok(Some(if is_database {
        OnThisServer::Itself(others.map(|(_, server)| server).next())
    } else {
        OnThisServer::Databases(others.filter_map(|(name, database)| Some((name?, database))).collect())
    }))
}

/// Whether a read showed every trouble that it can show, and its target had room for them.
fn answered(input: &DiagnosticInput, diagnosis: &Diagnosis) -> bool {
    let observation = &input.source.observation;
    let shows_all = match (observation.activity(), observation.snapshot()) {
        (Some(poll), _) => ReadLacks::shows_all_troubles(poll),
        (None, Some(report)) => !report.sources.is_empty() && report.sources.iter().all(ReadLacks::shows_all_of),
        (None, None) => false,
    };
    let opens_all = diagnosis.refusals.iter().all(|refusal| {
        use DiagnosisRefusal::{Answer, Incident, Question};
        matches!(refusal, Question { .. } | Incident { .. } | Answer { .. })
    });
    shows_all && opens_all
}

/// What a capture says about its target to the others of the server.
pub(super) struct News {
    part: Part,
    at: UtcInstant,
    /// A target counts as one that answers until its next reads of this kind are late. `None` if this capture isn't such an
    /// answer. The others still have to find what this target has open.
    answers_until: Option<UtcInstant>,
}

impl News {
    pub(super) fn of(
        input: &DiagnosticInput,
        diagnosis: &Diagnosis,
        longest_silence: Option<Duration>,
    ) -> Result<Option<Self>> {
        let silence = longest_silence.filter(|_| answered(input, diagnosis));
        let has_open = diagnosis.update.checkpoint.episodes.iter().any(|episode| !episode.lifecycle.has_ended());
        if silence.is_none() && !has_open {
            return Ok(None);
        }
        let Some((part, at)) = Part::of(input)?.zip(read_at(input)?) else { return Ok(None) };
        let answers_until = silence.map(|silence| UtcInstant::from_datetime(at.datetime() + silence)).transpose()?;
        Ok(Some(Self { part, at, answers_until }))
    }

    /// Belongs behind the commit of the capture. If the collector stops in between, the next poll says it again.
    pub(super) async fn keep(self, outbox: &mut Outbox) -> Result<()> {
        let Self { part, at, answers_until } = self;
        let write = move |files: &mut Files| {
            files.journal.with_accounted_tx(|tx| match &answers_until {
                Some(until) => save_answer(tx, &part.watched(), until),
                None => save_part(tx, &part.watched(), &at),
            })
        };
        outbox.files.run(|| write).await
    }
}
