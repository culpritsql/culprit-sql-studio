//! The words of a compile history after a compile wait: which queries to look at first, and what stays unknown.
use super::{RecentCompilation, RecentCompilationsAnswer};
use crate::query_store::compilation::view::CompilationCoverage;
use culprit_model::{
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
    fn mechanism(&self) -> Vec<Message> {
        if self.recent == 0 {
            return vec![message!("view.compilation.recent.none", n = self.queries)];
        }
        std::iter::once(message!("view.compilation.recent.summary", n = self.recent))
            .chain(self.heaviest.iter().map(RecentCompilation::words))
            .collect()
    }

    fn limitations(&self) -> impl Iterator<Item = Message> {
        std::iter::once(message!("view.compilation.recent.not_the_holder"))
            .chain(CompilationCoverage::source_limitation(Some(self.source_state)))
    }

    pub fn retained_explanation<Q>(&self) -> IncidentExplanation<Q> {
        let mut incident = IncidentExplanation {
            mechanism: Some(Message::paragraph(self.mechanism())),
            ..IncidentExplanation::default()
        };
        if self.recent > 0 {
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
