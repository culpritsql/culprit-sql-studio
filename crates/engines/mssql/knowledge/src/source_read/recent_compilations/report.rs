//! The words of a compile history after a compile wait: which queries to look at first, and what stays unknown.
use super::{RecentCompilation, RecentCompilationsAnswer};
use crate::{query_store::reads::costs::HEAVIEST_COMPILATIONS, source_read::unknown_role};
use culprit_model::{
    SourceState,
    derived_diagnosis::DerivedClaimKind,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::derived_diagnosis::explanation::IncidentExplanation;

impl RecentCompilation {
    fn words(&self) -> Message {
        let query = self.counters.identity.query_id.as_str();
        let count = MessageValue::Digits(self.counters.compilations.into());
        let time = MessageValue::Duration(self.counters.average_duration_us / 1000.0);
        match self.memory.as_ref().and_then(|memory| memory.last_kb) {
            Some(memory) => message!(
                "view.compilation.recent.query",
                query = query,
                memory = MessageValue::Bytes(memory * 1024.0),
                count = count,
                time = time
            ),
            None => {
                message!("view.compilation.recent.query_without_memory", query = query, count = count, time = time)
            }
        }
    }
}

impl RecentCompilationsAnswer {
    /// Query Store recorded nothing, so an empty answer isn't the answer that nothing was compiled.
    fn not_recorded(&self) -> bool {
        self.source_state == SourceState::Unavailable
    }

    fn mechanism(&self) -> Vec<Message> {
        if self.not_recorded() {
            return vec![message!("view.compilation.recent.not_recorded")];
        }
        if self.heaviest.is_empty() {
            return vec![message!("view.compilation.recent.none")];
        }
        std::iter::once(message!("view.compilation.recent.summary", n = self.heaviest.len()))
            .chain(self.heaviest.iter().map(RecentCompilation::words))
            .collect()
    }

    fn limitations(&self) -> impl Iterator<Item = Message> {
        let incomplete = self.source_state == SourceState::Partial;
        std::iter::once(message!("view.compilation.recent.not_the_holder"))
            .chain(incomplete.then(|| message!("view.compilation.recent.incomplete", n = HEAVIEST_COMPILATIONS)))
            .chain(unknown_role(&self.basis_context, &self.result_context))
    }

    pub fn retained_explanation(&self) -> IncidentExplanation {
        let mut incident = IncidentExplanation::default();
        let found = Message::paragraph(self.mechanism());
        if self.not_recorded() {
            incident.add_limitation(found);
        } else if self.heaviest.is_empty() {
            incident.claim(DerivedClaimKind::Observed, found);
        } else {
            // None of them is known to be the one that this request waited for.
            incident.claim(DerivedClaimKind::Supports, found);
        }
        if self.not_recorded() {
            incident.action = Some(message!("view.compilation.recent.start_recording"));
        } else if !self.heaviest.is_empty() {
            incident.action = Some(message!("view.compilation.recent.action"));
            incident.verify = Some(message!("view.compilation.recent.verify"));
        }
        incident.limitations.extend(self.limitations());
        incident
    }

    pub fn incident_history_words(&self) -> impl Iterator<Item = Message> {
        self.mechanism().into_iter().chain(self.limitations())
    }
}
