//! What is known of one case. An incident and a finding save it in the same form, so whoever reads one of them gets the
//! same kind of answer. `culprit-checks` decides everything in it.
use super::{
    DerivedParticipants,
    participants::{DerivedParticipantStatement, DerivedStatementIdentity},
    valid_derived_utc,
    validation::valid_prose,
};
use crate::{DiagnosticCaptureRef, DiagnosticEvidenceRef};
use culprit_model::{
    Counter, LocalizedText, NativeQueryIdentity,
    derived_diagnosis::{DerivedAttributionStatus, DerivedClaimKind},
    dialect::grammar::GrammarProfile,
    error::ReadInterval,
    finding::Confidence,
    i18n::Message,
    plan::DefinitionPayload,
    redact::{public, redact_argument_values, redact_message_with},
    sql::{ProseSource, redact_prose_for_grammar},
    workload::{family::StatementId, share::RecordedShare},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// One sentence, and what it may be used for. What was seen never shares a sentence with what is only possible.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct DerivedClaim {
    pub kind: DerivedClaimKind,
    pub text: LocalizedText,
}

/// How sure the whole answer is, and why.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct DerivedConfidence {
    pub level: Confidence,
    pub reasons: Vec<LocalizedText>,
}

/// The moment at which most sessions waited.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct DerivedWaiting {
    pub observed_at: String,
    pub requests: u32,
    /// More of them waited than are saved here.
    pub at_least: bool,
    /// The longest wait of the whole case. `None` if the server measures no time.
    pub longest_ms: Option<Counter>,
}

/// How much the case cost.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct DerivedImpact {
    /// 0–100. Incidents and findings are ranked by it together.
    pub score: f64,
    /// `None` if nobody was seen waiting.
    pub waiting: Option<DerivedWaiting>,
    /// Every kind of recorded work of which the statement did most, the largest share first, each with both amounts. If
    /// somebody was seen waiting, it's the part that the statement had of all such waiting in that hour, however small.
    pub shares: Vec<RecordedShare>,
    /// The same over the hours of the last day that were read as a whole. Empty if nobody read more than one hour.
    pub over_day: Vec<RecordedShare>,
}

/// The text of the query that a finding is about, and the row that defines it. It isn't saved like this.
#[derive(Clone, Debug, PartialEq)]
pub struct DefinedQuery {
    pub identity: NativeQueryIdentity,
    pub reference: DiagnosticEvidenceRef,
    pub sql: DefinitionPayload,
}

/// What was decided about a case, before it is saved with what it rests on.
#[derive(Clone, Debug, PartialEq)]
pub struct CaseVerdict {
    pub status: DerivedAttributionStatus,
    pub headline: Option<Message>,
    pub confidence: DerivedConfidence,
    pub impact: DerivedImpact,
}

/// What the machines below the server had left when an incident began, or why nobody knows. Who used it up isn't known from
/// that, so it's no claim about the cause.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct DerivedMachines {
    /// When the machines were asked. `None` if nobody asked them close enough to the beginning.
    pub read: Option<ReadInterval>,
    pub said: Vec<LocalizedText>,
}

impl DerivedMachines {
    fn is_valid(&self) -> bool {
        let is_known = |read: &ReadInterval| valid_derived_utc(&read.from) && valid_derived_utc(&read.until);
        !self.said.is_empty() && self.read.as_ref().is_none_or(is_known)
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct DerivedCase {
    /// Who or what is responsible, in one sentence. `None` if the title of the incident or finding says all that is known.
    pub headline: Option<LocalizedText>,
    pub status: DerivedAttributionStatus,
    pub confidence: DerivedConfidence,
    pub impact: DerivedImpact,
    pub claims: Vec<DerivedClaim>,
    /// `None` for a finding, and for an engine that doesn't measure the machines below its server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub machines: Option<DerivedMachines>,
    /// Who and what took part, and who waited for whom.
    pub participants: DerivedParticipants,
    /// The captures from which the collector had kept what the case says about them. The analysis didn't read them itself.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<DiagnosticCaptureRef>>", optional)]
    pub kept_captures: Vec<DiagnosticCaptureRef>,
}

impl DerivedCase {
    pub fn new(verdict: CaseVerdict, claims: Vec<DerivedClaim>, participants: DerivedParticipants) -> Self {
        let CaseVerdict { status, headline, confidence, impact } = verdict;
        let headline = headline.map(LocalizedText::new);
        let kept_captures = Vec::new();
        Self { headline, status, confidence, impact, claims, machines: None, participants, kept_captures }
    }

    /// Names those of the kept captures that the case cites.
    pub fn name_kept<'a>(&mut self, kept: impl IntoIterator<Item = &'a DiagnosticCaptureRef>) {
        let cited: Vec<_> = self.captures().collect();
        let mut named = Vec::new();
        for capture in kept {
            if cited.contains(capture) && !named.contains(capture) {
                named.push(capture.clone());
            }
        }
        self.kept_captures = named;
    }

    /// Whether the case says that this row comes from what the collector had kept. Only the collector knows if that is true.
    pub(super) fn names_as_kept(&self, reference: &DiagnosticEvidenceRef) -> bool {
        self.kept_captures.iter().any(|capture| reference.belongs_to(capture))
    }

    /// Where everybody who is named was seen, and where a statement was looked for.
    pub fn captures(&self) -> impl Iterator<Item = DiagnosticCaptureRef> {
        let whole = self.participants.searched().chain(self.participants.answered_in());
        self.participants.evidence().map(DiagnosticEvidenceRef::capture_ref).chain(whole.cloned())
    }

    fn cites_what_it_names_as_kept(&self) -> bool {
        let kept = &self.kept_captures;
        if kept.is_empty() {
            return true;
        }
        let cited: Vec<_> = self.captures().collect();
        let is_named_once = |(at, capture): (usize, &DiagnosticCaptureRef)| !kept[..at].contains(capture);
        kept.iter().all(|capture| capture.is_valid() && cited.contains(capture))
            && kept.iter().enumerate().all(is_named_once)
    }

    /// The text to show first. An ellipsis says where somebody has cut it. If it's a whole batch, the kind of the answer
    /// says that.
    pub fn first_sql(&self) -> Option<std::borrow::Cow<'_, str>> {
        let (kind, statement) = self.first_statement()?;
        if kind.is_a_batch() { statement.own_or_batch_text() } else { statement.sql.shown_text() }
    }

    /// The same text for a comparison with other statements. A cut one could be the beginning of several.
    pub fn first_whole_sql(&self) -> Option<&str> {
        self.first_statement()?.1.sql.whole_text()
    }

    /// Under which IDs the query history has that statement. Empty if it doesn't, or if it can't say which one ran.
    pub fn first_queries(&self) -> Vec<&NativeQueryIdentity> {
        let known = self.first_statement().and_then(|(_, statement)| statement.history.as_ref());
        known.map(|history| history.found().0).unwrap_or_default()
    }

    /// The statement whose recorded work the case is about. Its source says that all its queries are one statement.
    pub fn recorded_statement(&self) -> Option<&StatementId> {
        let known = self.participants.entries.iter().flat_map(|participant| &participant.statements);
        known.map(DerivedParticipantStatement::statement).find_map(|statement| match &statement.identity {
            Some(DerivedStatementIdentity::Recorded(id)) => Some(id),
            _ => None,
        })
    }

    pub fn is_valid(&self) -> bool {
        self.participants.is_valid()
            && self.participants.allows(self.status)
            && self.impact.is_valid()
            && self.cites_what_it_names_as_kept()
            && self.machines.as_ref().is_none_or(DerivedMachines::is_valid)
            && self.sentences().all(|text| valid_prose(text) && text.source().is_some() && text.source_matches_text())
    }

    fn sentences(&self) -> impl Iterator<Item = &LocalizedText> {
        let claims = self.claims.iter().map(|claim| &claim.text);
        let machines = self.machines.iter().flat_map(|machines| &machines.said);
        self.headline.iter().chain(claims).chain(&self.confidence.reasons).chain(machines)
    }

    fn sentences_mut(&mut self) -> impl Iterator<Item = &mut LocalizedText> {
        let claims = self.claims.iter_mut().map(|claim| &mut claim.text);
        let machines = self.machines.iter_mut().flat_map(|machines| &mut machines.said);
        self.headline.iter_mut().chain(claims).chain(&mut self.confidence.reasons).chain(machines)
    }

    /// For everybody who may not see a value of the customer's data. A new field doesn't compile until somebody has decided
    /// about it.
    pub fn redact_for_grammar(&mut self, grammar: &GrammarProfile) {
        let Self { headline, status, confidence, impact, claims, machines, participants, kept_captures } = self;
        let DerivedConfidence { level, reasons } = confidence;
        let DerivedImpact { score, waiting, shares, over_day } = impact;
        public((status, level, score, waiting, shares, over_day, kept_captures));
        let claims = claims.iter_mut().map(|DerivedClaim { kind, text }| {
            public(kind);
            text
        });
        let machines = machines.iter_mut().flat_map(|DerivedMachines { read, said }| {
            public(read);
            said
        });
        for text in headline.iter_mut().chain(claims).chain(reasons).chain(machines) {
            text.redact(|message| redact_words(message, grammar));
        }
        participants.redact_for_grammar(grammar);
        participants.hide_secrets();
    }

    /// A saved case in the reader's language, without the passwords that a client reported in its name.
    pub fn refresh_for_reader(&mut self) {
        self.sentences_mut().for_each(LocalizedText::render);
        self.participants.hide_secrets();
    }
}

impl DerivedImpact {
    fn is_valid(&self) -> bool {
        (0.0..=100.0).contains(&self.score)
            && self.shares.iter().chain(&self.over_day).all(RecordedShare::is_valid)
            && self
                .waiting
                .as_ref()
                .is_none_or(|waiting| waiting.requests > 0 && valid_derived_utc(&waiting.observed_at))
    }
}

/// Hides what a user or an application can have written into a sentence.
pub(super) fn redact_words(message: &mut Message, grammar: &GrammarProfile) {
    redact_message_with(message, &mut |role, text| {
        redact_argument_values(role, text, |text| redact_prose_for_grammar(text, grammar, ProseSource::User))
    });
}
