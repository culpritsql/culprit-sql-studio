//! Which part of a read is running, and how long each part took.
use crate::read::SessionEnd;
use culprit_model::{
    Result,
    error::{ReadStep, StepTime, StoppedRead},
};
use std::time::Duration;
use tokio::time::Instant;

#[derive(Default)]
pub(super) struct Steps {
    taken: Vec<(ReadStep, Duration)>,
    running: Option<(ReadStep, Instant)>,
    pages: u32,
    /// The part that didn't reach its end.
    stopped: Option<ReadStep>,
}

impl Steps {
    pub(super) fn begin(&mut self, step: ReadStep) {
        self.pages += u32::from(step == ReadStep::Page);
        self.running = Some((step, Instant::now()));
    }

    pub(super) fn complete(&mut self) {
        let Some((step, began)) = self.running.take() else { return };
        match self.taken.iter_mut().find(|(known, _)| *known == step) {
            Some((_, took)) => *took += began.elapsed(),
            None => self.taken.push((step, began.elapsed())),
        }
    }

    /// The clock of the running part ends with its error. Neither storing it nor stopping the server counts.
    pub(super) fn ended<T>(&mut self, read: Result<T>) -> Result<T> {
        if read.is_err() {
            self.stop();
        }
        read
    }

    pub(super) fn stop(&mut self) {
        if let Some((step, _)) = self.running {
            self.stopped = Some(step);
        }
        self.complete();
    }

    /// A connection opens with a statement, so its time is taken out of the part that needed it.
    pub(super) fn stopped_read(&self, session: SessionEnd) -> StoppedRead {
        let SessionEnd { statement, limit, connecting, connected } = session;
        let (mut steps, mut stopped) = (self.taken.clone(), self.stopped);
        if let Some(took) = connecting {
            if connected {
                steps.iter_mut().take(1).for_each(|(_, first)| *first = first.saturating_sub(took));
                steps.insert(0, (ReadStep::Connect, took));
            } else if let Some((step, _)) = steps.last_mut() {
                *step = ReadStep::Connect;
                stopped = Some(ReadStep::Connect);
            }
        }
        let time = |(step, took): (ReadStep, Duration)| StepTime { step, elapsed_ms: took.as_secs_f64() * 1000.0 };
        StoppedRead {
            step: stopped,
            page: (stopped == Some(ReadStep::Page)).then_some(self.pages),
            statement,
            limit,
            stop_confirmed: true,
            steps: steps.into_iter().map(time).collect(),
        }
    }
}

#[cfg(test)]
mod tests;
