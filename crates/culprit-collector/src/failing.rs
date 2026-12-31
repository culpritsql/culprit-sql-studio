//! What becomes of a piece of work that fails for a reason nobody planned for. It is kept and named, rests longer each
//! time and is given up in the end, so it costs only itself and the next start doesn't take it first.
//!
//! When different pieces of different connections fail for the same reason one after the other, not they are broken but
//! what works on them. Then nothing is given up, and one try now and then shows whether it works again. A stage that can
//! test itself finds out sooner which of the two it is, because the later pieces all wait behind the one that failed.
use crate::{
    delivery::recovery::unreachable,
    ending::Ending,
    service::{FailedWork, name_text},
};
use culprit_evidence::analytical::answer::has_other_columns;
use culprit_model::{Error, error::FailureClass, error_detail::OutboxProblem, format, t, valid_digest};
use culprit_protocol::{FailedPiece, FailedStage};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

/// Declares the stages once, each with the word for `/ready`, `/metrics` and the docs, and after how many tries one of its
/// pieces is given up. None for work that comes back anyway and is never done for good.
macro_rules! stages {
    ($($(#[$doc:meta])* $stage:ident, $word:literal, $tries:expr;)*) => {
        /// Which part of the collector works on the pieces.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(rename_all = "kebab-case")]
        pub enum Stage {
            $($(#[$doc])* $stage,)*
        }
        impl Stage {
            pub const ALL: &'static [Self] = &[$(Self::$stage,)*];

            pub fn word(self) -> &'static str {
                match self {
                    $(Self::$stage => $word,)*
                }
            }

            pub fn tries(self) -> Option<u32> {
                match self {
                    $(Self::$stage => $tries,)*
                }
            }
        }
    };
}
/// The others wait behind this piece, so it is given up after about seven minutes.
const OTHERS_WAIT: Option<u32> = Some(4);
/// Nothing waits for this piece, so it has about half an hour.
const ALONE: Option<u32> = Some(6);
stages! {
    /// What the archive gives back to a new queue: the last diagnosis of one database or one sample. No database is read
    /// before that, so there is only one more try, after a minute.
    Restore, "restore", Some(2);
    /// One sample on its way to the archive.
    Archive, "archive", OTHERS_WAIT;
    /// One sample that the archive has, on its way out of the queue.
    Eviction, "eviction", ALONE;
    /// One range on its way to the warehouse.
    Delivery, "delivery", ALONE;
    /// The findings of one sample.
    Analysis, "analysis", OTHERS_WAIT;
    /// What one hour of statements changes in the incidents.
    Hours, "hours", ALONE;
    /// What one later read of a query history says about the incidents that were seen before it.
    LaterReads, "later-reads", ALONE;
    /// One question about an incident.
    Questions, "questions", ALONE;
    /// One question that waits for its read or was answered: whether anybody still needs it.
    AskedQuestions, "asked-questions", ALONE;
    /// The search for the questions about one database, or about all older incidents.
    Search, "search", None;
    /// What answered questions leave behind, or the end of the incidents of one database that nobody reads any more.
    Upkeep, "upkeep", None;
    /// The choice of the next read.
    Schedule, "schedule", None;
    /// The report about one saved sample, if there was no time for it. The later ones go on.
    Synthesis, "synthesis", ALONE;
    /// The state that the probes and the metrics show.
    Health, "health", None;
}

impl Stage {
    /// Whether a piece can also be finished without a result, which is saved in the same way as one. If that works, the
    /// stage does, however many pieces have failed in it.
    fn can_test_itself(self) -> bool {
        matches!(self, Self::Analysis)
    }
}

const FIRST_PAUSE_MS: i64 = 60_000;
const LONGEST_PAUSE_MS: i64 = 8 * FIRST_PAUSE_MS;
/// By then it would have been tried again. So it left its queue by another way, or the clock of this machine was set back.
/// Or its whole stage has been broken for so long that it may go first again, like one that didn't fail yet.
const FORGOTTEN_AFTER_MS: i64 = 60 * 60_000;
const DAY_MS: i64 = 24 * 60 * 60_000;
/// So many failures in a row for the same reason, each of another piece and another connection, are no chance.
const IN_A_ROW: usize = 3;
/// More are counted and no longer named.
const MAX_NAMED: usize = 64;

/// One minute, then twice as long each time.
fn pause_ms(failures: u32) -> i64 {
    (FIRST_PAUSE_MS << failures.saturating_sub(1).min(8)).min(LONGEST_PAUSE_MS)
}

fn is_near(until_ms: i64, now_ms: i64) -> bool {
    until_ms.abs_diff(now_ms) < FORGOTTEN_AFTER_MS.unsigned_abs()
}

fn is_ahead(until_ms: i64, now_ms: i64) -> bool {
    until_ms > now_ms && is_near(until_ms, now_ms)
}

/// The place in the code that reported the error, which never names any data. Without one, only the kind of the error.
pub fn rule_of(error: &Error) -> String {
    let place = error.diagnostic().and_then(|diagnostic| diagnostic.locator());
    place.map_or_else(|| format!("{:?}", error.code), |place| place.to_string())
}

/// The last failures of one stage since something went well.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Streak {
    rule: String,
    pieces: Vec<String>,
    /// The connections of these pieces. A piece without one stands for itself.
    sources: Vec<String>,
    is_broken: bool,
    /// The newest of them had no time.
    out_of_time: bool,
}
impl Streak {
    /// Work that is never given up has no pieces, so there every failure counts.
    fn failed(&mut self, failed: Failed<'_>, has_pieces: bool, rule: &str) {
        if self.rule != rule {
            *self = Self { rule: rule.to_owned(), ..Self::default() };
        }
        let source = failed.connection.unwrap_or(failed.piece);
        for (names, name) in [(&mut self.pieces, failed.piece), (&mut self.sources, source)] {
            if names.len() < IN_A_ROW && !(has_pieces && names.iter().any(|known| known == name)) {
                names.push(name.into());
            }
        }
        self.out_of_time = failed.out_of_time;
        // One connection with many bad pieces is no broken stage, unless there is no other one.
        self.is_broken = self.pieces.len() >= IN_A_ROW && self.sources.len() >= IN_A_ROW.min(failed.connections);
    }
}

/// A piece that rests or was given up.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Piece {
    pub connection: Option<String>,
    /// The others of this group build on it, so they wait as well.
    pub group: Option<String>,
    /// When the sample of this piece was read, if it is about one.
    pub read_at: Option<String>,
    pub rule: String,
    pub failures: u32,
    failed_at_ms: i64,
    pub retry_at_ms: i64,
    pub given_up: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Failures {
    pieces: BTreeMap<String, Piece>,
    streak: Streak,
    /// While the whole stage is broken: how often it was tried since, and when it is tried next.
    tried: u32,
    rests_until_ms: Option<i64>,
    given_up: u64,
    /// What failed at this place in the code was finished without a result. So the pieces are at fault there, and not the
    /// stage.
    of_pieces: Option<String>,
}
impl Failures {
    fn begin_anew(&mut self) {
        (self.streak, self.tried, self.rests_until_ms) = (Streak::default(), 0, None);
    }
    /// The next tries of a broken stage. One that didn't fail yet says most and may go at once. The others follow one
    /// after the other, and the one that failed last is the last of them. None goes before its own pause is over.
    fn take_turns(&mut self, last: &str) {
        let Some(until) = self.rests_until_ms else { return };
        let mut resting = self.pieces.iter_mut().filter(|(_, piece)| !piece.given_up).collect::<Vec<_>>();
        resting.sort_by_key(|(id, piece)| (id.as_str() == last, piece.retry_at_ms));
        for (turn, (_, piece)) in (1..).zip(resting) {
            let turn = until.saturating_add((turn * FIRST_PAUSE_MS).min(LONGEST_PAUSE_MS));
            piece.retry_at_ms = piece.retry_at_ms.max(turn);
        }
    }
    /// False when a broken stage would have been tried again long ago.
    fn is_recent(&self, now_ms: i64) -> bool {
        self.rests_until_ms.is_none_or(|until| is_near(until, now_ms))
    }
}

/// The same try can go well later, although nobody changes the piece: a service didn't answer or the queue is full.
/// Whoever works on the pieces waits for that by its own rules.
fn is_passing(error: &Error) -> bool {
    let class = error.diagnostic().and_then(|diagnostic| diagnostic.class.as_ref());
    matches!(class, Some(FailureClass::Http(_)))
        || unreachable(error)
        || has_other_columns(error)
        || OutboxProblem::refused_for_room(error)
}

/// Whether the error says something about this piece alone, so that the others needn't wait for it.
pub fn is_its_own(error: &Error) -> bool {
    Ending::of(error).is_none() && !is_passing(error)
}

/// What failed.
#[derive(Clone, Copy, Debug)]
pub struct Failed<'a> {
    pub stage: Stage,
    pub piece: &'a str,
    pub connection: Option<&'a str>,
    /// When its sample was read, if it is about one.
    pub read_at: Option<&'a str>,
    pub group: Option<&'a str>,
    /// Another try can't end differently.
    pub is_final: bool,
    /// The piece itself breaks a rule. That says nothing about the stage, whatever happens to the other pieces.
    pub is_own_fault: bool,
    /// It didn't end within the collector's own limit. The code is right, and so is the piece: this machine is too slow for
    /// it now.
    pub out_of_time: bool,
    /// It comes back anyway, so it is never given up.
    pub comes_back: bool,
    /// How many connections the collector reads.
    pub connections: usize,
}
impl<'a> Failed<'a> {
    pub fn new(stage: Stage, piece: &'a str) -> Self {
        let comes_back = stage.tries().is_none();
        Self {
            stage,
            piece,
            connection: None,
            read_at: None,
            group: None,
            is_final: false,
            is_own_fault: false,
            out_of_time: false,
            comes_back,
            connections: 1,
        }
    }

    /// The connection that the piece came from. A saved digest instead of its name names nobody.
    pub fn of(self, connection: &'a str) -> Self {
        Self { connection: Some(connection).filter(|name| !valid_digest(name)), ..self }
    }

    /// A turn of work that comes back anyway.
    pub fn turn(stage: Stage) -> Self {
        Self { comes_back: true, ..Self::new(stage, stage.word()) }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    Rests {
        failures: u32,
        until_ms: i64,
    },
    /// Whoever works on it finishes it without a result.
    GivenUp {
        failures: u32,
    },
}
impl Fate {
    pub fn is_given_up(self) -> bool {
        matches!(self, Self::GivenUp { .. })
    }
}

/// Everything that failed and isn't settled, for each stage. It outlives a restart.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Failing(BTreeMap<Stage, Failures>);

impl Failing {
    pub fn failed(&mut self, failed: Failed<'_>, error: &Error, now_ms: i64) -> Fate {
        let rule = rule_of(error);
        let failures = self.0.entry(failed.stage).or_default();
        let is_of_pieces = failures.of_pieces.as_ref() == Some(&rule);
        let failed = Failed { is_own_fault: failed.is_own_fault || is_of_pieces, ..failed };
        if !failures.is_recent(now_ms) {
            failures.begin_anew();
        }
        let limit = failed.stage.tries().filter(|_| !failed.comes_back);
        let limit = limit.map(|tries| if failed.is_final { 1 } else { tries });
        // While a service doesn't answer or the queue is full, nothing is wrong with the stage.
        if !is_passing(error) && !failed.is_own_fault {
            failures.streak.failed(failed, limit.is_some(), &rule);
        }
        let is_broken = failures.streak.is_broken && !failed.is_own_fault;
        let before = failures.pieces.get(failed.piece);
        let was_over = before.is_some_and(|before| before.given_up);
        let before = before.map_or(0, |before| before.failures);
        // What fails while the whole stage is broken says nothing about this piece.
        let tries = if is_broken { before.max(1) } else { before.saturating_add(1) };
        // Another piece showed that. Whether it's still true, this one has to show after its own tries.
        let is_tested = is_of_pieces && failed.stage.can_test_itself();
        let is_over = was_over || !is_broken && !is_tested && limit.is_some_and(|limit| tries >= limit);
        failures.pieces.retain(|_, piece| piece.given_up || is_near(piece.failed_at_ms, now_ms));
        let piece = Piece {
            connection: failed.connection.map(str::to_owned),
            group: failed.group.map(str::to_owned),
            read_at: failed.read_at.map(str::to_owned),
            rule,
            failures: tries,
            failed_at_ms: now_ms,
            retry_at_ms: now_ms.saturating_add(pause_ms(tries)),
            given_up: is_over,
        };
        failures.given_up += u64::from(is_over && !was_over);
        failures.pieces.insert(failed.piece.to_owned(), piece);
        if is_broken {
            // Several may be on their way at once. They all failed in the same try of the stage.
            if !failures.rests_until_ms.is_some_and(|until| is_ahead(until, now_ms)) {
                failures.tried = failures.tried.saturating_add(1);
                failures.rests_until_ms = Some(now_ms.saturating_add(pause_ms(failures.tried)));
            }
            failures.take_turns(failed.piece);
        }
        let pieces = &mut failures.pieces;
        let until_ms = pieces.get(failed.piece).map_or(now_ms, |piece| piece.retry_at_ms);
        // The first of those that were given up says least by now. One that rests stays, or it would be tried at once.
        if pieces.values().filter(|piece| piece.given_up).count() > MAX_NAMED {
            let gone = pieces.iter().filter(|(_, piece)| piece.given_up);
            let oldest = gone.min_by_key(|(_, piece)| piece.retry_at_ms).map(|(id, _)| id.clone());
            oldest.map(|id| pieces.remove(&id));
        }
        if is_over { Fate::GivenUp { failures: tries } } else { Fate::Rests { failures: tries, until_ms } }
    }

    /// Whether whoever works on this piece has to try to finish it without a result, although it isn't given up. That shows
    /// what is at fault: the stage, or only this piece. Either the whole stage seems to be broken and has had as many tries
    /// as a piece gets, or this piece has had them itself at a place where others were at fault before.
    pub fn has_to_test_itself(&self, stage: Stage, piece: &str) -> bool {
        let (Some(failures), Some(tries)) = (self.0.get(&stage), stage.tries()) else { return false };
        let is_at_that_place = |piece: &&Piece| failures.of_pieces.as_ref() == Some(&piece.rule);
        let had_its_tries =
            failures.pieces.get(piece).filter(is_at_that_place).is_some_and(|piece| piece.failures >= tries);
        stage.can_test_itself() && (failures.tried >= tries || had_its_tries)
    }

    /// Somebody tried to finish this piece without a result. If that is saved, the stage works and the piece is given up.
    /// Otherwise the stage is at fault, and the piece gets its tries again. Returns whether it is given up only now.
    pub fn finished_without(&mut self, stage: Stage, piece: &str, is_saved: bool) -> bool {
        let failures = self.0.entry(stage).or_default();
        let Some(piece) = failures.pieces.get_mut(piece) else { return false };
        failures.of_pieces = is_saved.then(|| piece.rule.clone());
        if !is_saved {
            piece.failures = 1;
            return false;
        }
        let is_news = !std::mem::replace(&mut piece.given_up, true);
        failures.given_up += u64::from(is_news);
        failures.begin_anew();
        is_news
    }

    /// This piece is done. Whether that changes anything.
    pub fn went_well(&mut self, stage: Stage, piece: &str) -> bool {
        let was_known = self.0.get_mut(&stage).is_some_and(|failures| failures.pieces.remove(piece).is_some());
        self.stage_works(stage) || was_known
    }

    /// Something else does the work of this stage from now on, so every piece gets all its tries again.
    pub fn forget(&mut self, stage: Stage) {
        if let Some(failures) = self.0.get_mut(&stage) {
            failures.pieces.clear();
            failures.begin_anew();
        }
    }

    /// One step of this stage went well, although its piece isn't done yet. Whether that changes anything. The pieces that
    /// failed keep the count of their tries, or one that always fails would begin anew with each success of another one.
    /// Once the stage works again, they wait only as long as they would have to by themselves.
    pub fn stage_works(&mut self, stage: Stage) -> bool {
        let Some(failures) = self.0.get_mut(&stage) else { return false };
        let before = failures.clone();
        if let Some(until) = failures.rests_until_ms {
            for piece in failures.pieces.values_mut().filter(|piece| !piece.given_up) {
                piece.retry_at_ms = piece.retry_at_ms.min(until.saturating_add(pause_ms(piece.failures)));
            }
        }
        failures.begin_anew();
        *failures != before
    }

    /// Whether this piece rests or was given up.
    pub fn knows(&self, stage: Stage, piece: &str) -> bool {
        self.piece(stage, piece).is_some()
    }

    /// Whether this piece may not be tried now. One that was given up has left its queue. If it is still there, the end
    /// of that step wasn't saved, and the next try ends it.
    pub fn waits(&self, stage: Stage, piece: &str, now_ms: i64) -> bool {
        self.stage_waits(stage, now_ms)
            || self.piece(stage, piece).is_some_and(|piece| !piece.given_up && is_ahead(piece.retry_at_ms, now_ms))
    }

    /// Why this piece isn't tried any more, for work without a queue of its own, which would come up again.
    pub fn given_up(&self, stage: Stage, piece: &str) -> Option<&Piece> {
        self.piece(stage, piece).filter(|piece| piece.given_up)
    }

    /// This piece, if its own last try failed and the next one isn't due, or if there is none.
    pub fn held_back(&self, stage: Stage, piece: &str, now_ms: i64) -> Option<&Piece> {
        self.piece(stage, piece).filter(|piece| piece.given_up || is_ahead(piece.retry_at_ms, now_ms))
    }

    /// Whether nothing of this stage may be tried now.
    pub fn stage_waits(&self, stage: Stage, now_ms: i64) -> bool {
        self.0.get(&stage).and_then(|failures| failures.rests_until_ms).is_some_and(|until| is_ahead(until, now_ms))
    }

    /// The groups in which one piece rests.
    pub fn waiting_groups(&self, stage: Stage, now_ms: i64) -> impl Iterator<Item = &str> {
        let rests = move |piece: &&Piece| !piece.given_up && is_ahead(piece.retry_at_ms, now_ms);
        self.pieces(stage).map(|(_, piece)| piece).filter(rests).filter_map(|piece| piece.group.as_deref())
    }

    /// The pieces that are still to be tried again.
    pub fn resting(&self, stage: Stage, now_ms: i64) -> impl Iterator<Item = (&str, &Piece)> {
        self.pieces(stage).filter(move |(_, piece)| !piece.given_up && is_near(piece.retry_at_ms, now_ms))
    }

    /// The last pieces that were given up within a day, the newest one last.
    pub fn given_up_today(&self, stage: Stage, now_ms: i64) -> impl Iterator<Item = (&str, &Piece)> {
        let is_recent = move |piece: &Piece| piece.retry_at_ms.abs_diff(now_ms) < DAY_MS.unsigned_abs();
        let mut pieces = self.pieces(stage).filter(|(_, piece)| piece.given_up && is_recent(piece)).collect::<Vec<_>>();
        pieces.sort_by_key(|(_, piece)| piece.retry_at_ms);
        pieces.into_iter()
    }

    fn pieces(&self, stage: Stage) -> impl Iterator<Item = (&str, &Piece)> {
        self.0.get(&stage).into_iter().flat_map(|failures| &failures.pieces).map(|(id, piece)| (id.as_str(), piece))
    }

    fn piece(&self, stage: Stage, piece: &str) -> Option<&Piece> {
        self.0.get(&stage)?.pieces.get(piece)
    }

    /// How many were given up since this machine keeps the list.
    pub fn given_up_in_all(&self, stage: Stage) -> u64 {
        self.0.get(&stage).map_or(0, |failures| failures.given_up)
    }

    /// The rule that every piece of this stage breaks now. None while the stage works, or once it has had nothing to try
    /// for a while.
    pub fn broken(&self, stage: Stage, now_ms: i64) -> Option<&str> {
        self.broken_by(stage, now_ms).map(|streak| streak.rule.as_str())
    }

    fn broken_by(&self, stage: Stage, now_ms: i64) -> Option<&Streak> {
        let failures = self.0.get(&stage)?;
        (failures.streak.is_broken && failures.is_recent(now_ms)).then_some(&failures.streak)
    }
}

/// Every stage, with what failed in it. Each stage is in one of these lists.
pub fn stages(lists: &[Failing], now_ms: i64) -> Vec<FailedStage> {
    let example = |(piece, failed): (&str, &Piece)| {
        let Piece { connection, read_at, rule, .. } = failed.clone();
        FailedPiece { piece: piece.into(), connection, read_at, rule }
    };
    let of = |&stage: &Stage| {
        let resting = || lists.iter().flat_map(|list| list.resting(stage, now_ms));
        let given_up = || lists.iter().flat_map(|list| list.given_up_today(stage, now_ms));
        let broken = lists.iter().find_map(|list| list.broken_by(stage, now_ms));
        FailedStage {
            stage: stage.word().into(),
            broken: broken.map(|streak| streak.rule.clone()),
            out_of_time: broken.is_some_and(|streak| streak.out_of_time),
            resting: resting().count() as u32,
            given_up_today: given_up().count() as u32,
            given_up: lists.iter().map(|list| list.given_up_in_all(stage)).sum(),
            example: resting().next().or_else(|| given_up().last()).map(example),
        }
    };
    Stage::ALL.iter().map(of).collect()
}

/// A piece has a name that says nothing to a person. So its database and the time of its sample follow, if it has them.
///
/// Only a person chose the name of the connection. The piece is an ID or a digest that the collector made, and a rule is
/// always a place in the code or the name of an error code, so neither can hold what a server or a person wrote.
fn named(piece: &str, connection: Option<&str>, read_at: Option<&str>) -> String {
    let more = connection.map(name_text).into_iter().chain(read_at.map(str::to_owned)).collect::<Vec<_>>();
    if more.is_empty() { piece.to_owned() } else { format!("{piece} ({})", more.join(", ")) }
}

/// What an operator reads about a stage in which something failed lately.
pub fn sentence(failed: &FailedStage) -> Option<String> {
    let stage = failed.stage.as_str();
    if let Some(rule) = &failed.broken {
        if failed.out_of_time {
            return Some(t!("collector.ready.work_out_of_time", stage = stage));
        }
        return Some(t!("collector.ready.work_broken", stage = stage, rule = rule.as_str()));
    }
    let FailedPiece { piece, connection, read_at, rule } = failed.example.as_ref()?;
    Some(t!(
        "collector.ready.work_failing",
        stage = stage,
        resting = format::count(f64::from(failed.resting)),
        given_up = format::count(f64::from(failed.given_up_today)),
        piece = named(piece, connection.as_deref(), read_at.as_deref()),
        rule = rule.as_str()
    ))
}

impl FailedWork {
    /// What the log says of a piece when it fails for the first time, and when it's given up.
    pub fn sentence(&self) -> String {
        let (stage, rule) = (self.stage.word(), self.rule.as_str());
        let piece = named(&self.piece, self.connection.as_deref(), self.read_at.as_deref());
        match self.given_up {
            false => t!("outbox.work_failed", stage = stage, piece = piece, rule = rule),
            true if self.out_of_time => t!("outbox.work_out_of_time", stage = stage, piece = piece),
            true => t!("outbox.work_given_up", stage = stage, piece = piece, rule = rule),
        }
    }
}

/// The list, shared by whoever works on the pieces and whoever reports about them. Its journal saves it.
#[derive(Clone, Default)]
pub struct SharedFailing(Arc<Mutex<Failing>>);

impl SharedFailing {
    /// A damaged list begins anew. The pieces themselves are in their queues, so nothing is lost with it.
    pub fn from_json(saved: &str) -> Self {
        Self(Arc::new(Mutex::new(serde_json::from_str(saved).unwrap_or_default())))
    }

    pub fn lock(&self) -> MutexGuard<'_, Failing> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(&*self.lock()).unwrap_or_else(|_| "{}".into())
    }
}

#[cfg(test)]
mod tests;
