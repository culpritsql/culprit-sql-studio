//! What failed in the collector's own work: the stages at which everything fails, and the pieces that rest or were given
//! up.
use super::readiness::{Reason, ReasonCode};
use super::*;
use crate::failing::{Failing, Stage};
use culprit_model::t;

#[derive(Clone, Default)]
pub(super) struct FailedWork(Vec<FailedStage>);

#[derive(Clone)]
struct FailedStage {
    stage: Stage,
    /// The place in the code at which every piece fails now.
    broken: Option<String>,
    resting: u64,
    given_up_today: u64,
    given_up: u64,
    /// One that rests, or the newest that was given up, with its place in the code.
    example: Option<(String, String)>,
}

impl FailedWork {
    /// Of all journals. Each stage is in one of them.
    pub fn new(lists: &[Failing], now_ms: i64) -> Self {
        let stage = |stage: Stage| {
            let pieces = |of: fn(&Failing, Stage, i64) -> Vec<(String, String)>| {
                lists.iter().flat_map(|list| of(list, stage, now_ms)).collect::<Vec<_>>()
            };
            let resting = pieces(|list, stage, now| {
                list.resting(stage, now).map(|(piece, why)| (piece.to_owned(), why.rule.clone())).collect()
            });
            let given_up = pieces(|list, stage, now| {
                list.given_up_today(stage, now).map(|(piece, why)| (piece.to_owned(), why.rule.clone())).collect()
            });
            FailedStage {
                stage,
                broken: lists.iter().find_map(|list| list.broken(stage, now_ms)).map(str::to_owned),
                resting: resting.len() as u64,
                given_up_today: given_up.len() as u64,
                given_up: lists.iter().map(|list| list.given_up_in_all(stage)).sum(),
                example: resting.into_iter().next().or_else(|| given_up.into_iter().next_back()),
            }
        };
        Self(Stage::ALL.iter().copied().map(stage).collect())
    }

    pub fn reasons(&self) -> impl Iterator<Item = Reason> {
        self.0.iter().filter_map(|failed| {
            let stage = failed.stage.word();
            if let Some(rule) = &failed.broken {
                let text = t!("collector.ready.work_broken", stage = stage, rule = rule.as_str());
                return Some(Reason::new(ReasonCode::WorkBroken, text));
            }
            let (piece, rule) = failed.example.as_ref()?;
            let text = t!(
                "collector.ready.work_failing",
                stage = stage,
                resting = culprit_model::format::count(failed.resting as f64),
                given_up = culprit_model::format::count(failed.given_up_today as f64),
                piece = piece.as_str(),
                rule = rule.as_str()
            );
            Some(Reason::new(ReasonCode::WorkFailing, text))
        })
    }

    /// Every stage, so that a zero is a statement and not a gap.
    pub fn write_metrics(&self, body: &mut impl std::io::Write) -> Result<()> {
        for FailedStage { stage, broken, resting, given_up, .. } in &self.0 {
            for (name, value) in
                [("broken", u64::from(broken.is_some())), ("resting", *resting), ("given_up_total", *given_up)]
            {
                writeln!(body, "culprit_collector_work_{name}{{stage=\"{}\"}} {value}", stage.word())
                    .map_err(|_| locate_error!(metric_error()))?;
            }
        }
        Ok(())
    }
}
