//! The questions to the servers about lost reads. A server that doesn't answer leaves its question open for half a minute,
//! so each of them runs beside the reads. [`super::Holds`] decides who is asked and when.
use super::FleetBackend;
use culprit_core::telemetry::BuiltinCaptureFiles;
use culprit_protocol::lost_read::ReadEnd;
use futures_util::stream::{FuturesUnordered, StreamExt};
use std::{collections::BTreeMap, time::Duration};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

/// Chosen, not measured. Whoever isn't asked at once is asked as soon as another question is over.
const AT_ONCE: usize = 4;

struct Open {
    group: String,
    asked_at: Duration,
}

pub(super) struct Answer {
    pub observation_id: String,
    pub end: ReadEnd,
    /// The server says this about a time after that.
    pub asked_at: Duration,
}

/// The side of the runner.
pub(super) struct Questions {
    /// By observation. No more than this are on their way.
    open: BTreeMap<String, Open>,
    asked: UnboundedSender<String>,
    answers: UnboundedReceiver<(String, ReadEnd)>,
    received: Option<(String, ReadEnd)>,
}

/// The side of the servers.
struct Line {
    asked: UnboundedReceiver<String>,
    answers: UnboundedSender<(String, ReadEnd)>,
}

fn connect() -> (Questions, Line) {
    let ((asked, wanted), (answers, answered)) = (unbounded_channel(), unbounded_channel());
    let questions = Questions { open: BTreeMap::new(), asked, answers: answered, received: None };
    (questions, Line { asked: wanted, answers })
}

impl Default for Questions {
    /// Nobody is asked before a run has begun.
    fn default() -> Self {
        connect().0
    }
}

impl Questions {
    pub fn begin(backend: &dyn FleetBackend<BuiltinCaptureFiles>) -> (Self, Asker<'_>) {
        let (questions, line) = connect();
        (questions, Asker { backend, line })
    }

    /// The servers of a group get one question at a time. While there is no room for this one, nothing happens.
    pub fn ask(&mut self, observation_id: &str, group: &str, now: Duration) {
        let is_busy = self.open.len() >= AT_ONCE || self.open.values().any(|open| open.group == group);
        if !is_busy && self.asked.send(observation_id.into()).is_ok() {
            self.open.insert(observation_id.into(), Open { group: group.into(), asked_at: now });
        }
    }

    pub fn is_open(&self, observation_id: &str) -> bool {
        self.open.contains_key(observation_id)
    }

    pub fn has_answer(&self) -> bool {
        self.received.is_some() || !self.answers.is_empty()
    }

    /// Ends as soon as there is an answer.
    pub async fn answered(&mut self) {
        if self.received.is_none() {
            self.received = self.answers.recv().await;
        }
        if self.received.is_none() {
            // Nobody is left who could answer.
            std::future::pending().await
        }
    }

    pub fn next_answer(&mut self) -> Option<Answer> {
        let (observation_id, end) = self.received.take().or_else(|| self.answers.try_recv().ok())?;
        let asked_at = self.open.remove(&observation_id)?.asked_at;
        Some(Answer { observation_id, end, asked_at })
    }
}

pub(in crate::collector::fleet) struct Asker<'a> {
    backend: &'a dyn FleetBackend<BuiltinCaptureFiles>,
    line: Line,
}

impl Asker<'_> {
    /// Ask while `reads` runs. A question that is still open at its end gets the time that it needs: cut off, it would
    /// leave sessions behind of which nobody knows whether they have ended.
    pub async fn beside<T>(self, reads: impl Future<Output = T>) -> T {
        let Self { backend, mut line } = self;
        let ask = |id: String| async move {
            let end = backend.check_lost_read(&id).await;
            (id, end)
        };
        let (mut open, mut reads) = (FuturesUnordered::new(), Box::pin(reads));
        let result = loop {
            tokio::select! { biased;
                result = &mut reads => break result,
                Some(id) = line.asked.recv() => open.push(ask(id)),
                Some(answer) = open.next() => {
                    // A runner that is gone needs no answer.
                    _ = line.answers.send(answer);
                }
            }
        };
        while open.next().await.is_some() {}
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_protocol::lost_read::EndUnknown;
    const S: fn(u64) -> Duration = Duration::from_secs;

    fn sent(line: &mut Line) -> Vec<String> {
        std::iter::from_fn(|| line.asked.try_recv().ok()).collect()
    }

    #[test]
    fn a_group_gets_one_question_at_a_time_and_all_groups_together_four() {
        let (mut questions, mut line) = connect();
        for (id, group) in [("a", "one"), ("b", "one"), ("c", "two"), ("d", "three"), ("e", "four"), ("f", "five")] {
            questions.ask(id, group, S(10));
        }
        assert_eq!(sent(&mut line), ["a", "c", "d", "e"]);
        assert!(questions.is_open("a") && !questions.is_open("b") && !questions.has_answer());

        line.answers.send(("a".into(), ReadEnd::Running)).unwrap();
        assert!(questions.has_answer());
        let answer = questions.next_answer().unwrap();
        assert_eq!((answer.observation_id.as_str(), answer.end, answer.asked_at), ("a", ReadEnd::Running, S(10)));
        assert!(!questions.has_answer() && questions.next_answer().is_none());
        for (id, group) in [("f", "two"), ("b", "one"), ("f", "five")] {
            questions.ask(id, group, S(20));
        }
        assert_eq!(sent(&mut line), ["b"], "one group is still being asked, and then there is no room");
    }

    #[tokio::test(start_paused = true)]
    async fn whoever_waits_for_an_answer_still_gets_it() {
        let (mut questions, line) = connect();
        questions.ask("a", "one", S(0));
        let end = ReadEnd::Unknown(EndUnknown::NoAnswer);
        line.answers.send(("a".into(), end)).unwrap();
        questions.answered().await;
        questions.answered().await;
        assert!(questions.has_answer());
        assert_eq!(questions.next_answer().unwrap().end, end);
        drop(line);
        assert!(tokio::time::timeout(S(60), questions.answered()).await.is_err(), "nobody can answer any more");
    }
}
