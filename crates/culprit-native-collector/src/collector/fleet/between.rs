//! What the reads leave to do: their analysis, the questions that they raise and the upkeep of both. All of it shares one
//! slot with the reads, and a poll that starts late doesn't see what ended before it. So it is done in small pieces, and
//! a piece begins only if every poll behind it still starts in time.
use super::*;
use std::collections::VecDeque;

/// In the order in which they are done.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Piece {
    /// The analysis of one poll or of one answer. An incident can be over within seconds.
    Quick,
    /// The questions about one database that was just read.
    Questions,
    /// The analysis of one other capture. A large one can take longer than all polls together.
    Capture,
    /// The incidents of statements, from one hour whose analysis is done.
    Hour,
    /// What answered questions leave behind.
    Upkeep,
    /// The questions about older incidents of any database.
    Search,
    /// The incidents of one database that nobody reads any more.
    Unobserved,
}

impl Piece {
    fn stage(self) -> Stage {
        match self {
            Self::Quick | Self::Capture => Stage::Analysis,
            Self::Hour => Stage::Hours,
            Self::Upkeep | Self::Unobserved => Stage::Upkeep,
            Self::Questions | Self::Search => Stage::Search,
        }
    }
}

const ALL: [Piece; 7] =
    [Piece::Quick, Piece::Questions, Piece::Capture, Piece::Hour, Piece::Upkeep, Piece::Search, Piece::Unobserved];
/// Nobody knows how long the first piece of its kind takes. Chosen, not measured.
const UNKNOWN: Duration = Duration::from_secs(5);
/// How many pieces of a kind tell how long the next one takes.
const REMEMBERED: usize = 8;
/// With polls that leave no time at all, nothing else would ever be done. So a piece that has waited for this long is
/// done anyway, and only one in this time.
const LONGEST_WAIT: Duration = Duration::from_secs(60);

#[derive(Default)]
struct Kind {
    /// Since when it has waited for its next piece. None while it has nothing to do.
    waits_since: Option<Duration>,
    took: VecDeque<Duration>,
}

#[derive(Default)]
pub(super) struct Between {
    kinds: BTreeMap<Piece, Kind>,
    /// The databases whose questions are to be planned.
    followed: VecDeque<String>,
    /// When a piece last went before a poll that needed its time.
    went_first: Option<Duration>,
    /// The queue has no room for a diagnosis, so nothing can be done until it has.
    pub is_full: bool,
    /// How long the pieces since the last read took.
    spent: Duration,
}

impl Between {
    pub fn open(&mut self, piece: Piece, now: Duration) {
        self.kinds.entry(piece).or_default().waits_since.get_or_insert(now);
    }

    pub fn follow(&mut self, target: &str, now: Duration) {
        if !self.followed.iter().any(|known| known == target) {
            self.followed.push_back(target.to_owned());
        }
        self.open(Piece::Questions, now);
    }

    pub fn next_followed(&mut self) -> Option<String> {
        self.followed.pop_front()
    }

    fn waiting(&self) -> impl Iterator<Item = (Piece, Duration)> {
        ALL.into_iter().filter_map(|piece| Some((piece, self.kinds.get(&piece)?.waits_since?)))
    }

    /// It isn't tried now, and comes back with the next look.
    pub fn leave(&mut self, piece: Piece) {
        self.kinds.entry(piece).or_default().waits_since = None;
    }

    /// The first kind that has something to do.
    pub fn first(&self) -> Option<Piece> {
        self.waiting().map(|(piece, _)| piece).next().filter(|_| !self.is_full)
    }

    /// The piece that has waited too long, and when that is or was.
    fn overdue(&self) -> Option<(Piece, Duration)> {
        let (piece, since) = self.waiting().min_by_key(|(_, since)| *since).filter(|_| !self.is_full)?;
        let turn = self.went_first.map_or(Duration::ZERO, |last| last + LONGEST_WAIT);
        Some((piece, (since + LONGEST_WAIT).max(turn)))
    }

    /// The piece to do now. `has_time` says whether one of this kind that takes this long fits before the next poll.
    pub fn next(&self, now: Duration, has_time: impl Fn(Piece, Duration) -> bool) -> Option<Piece> {
        let fits = self.first().filter(|piece| has_time(*piece, self.takes(*piece)));
        fits.or_else(|| self.overdue().filter(|(_, at)| *at <= now).map(|(piece, _)| piece))
    }

    /// How long until a piece is done in any case.
    pub fn wait(&self, now: Duration) -> Option<Duration> {
        self.overdue().map(|(_, at)| at.saturating_sub(now))
    }

    pub fn spent(&mut self) -> Duration {
        std::mem::take(&mut self.spent)
    }

    /// The next one can take longer than those before it, so a quarter is added.
    fn takes(&self, piece: Piece) -> Duration {
        self.kinds.get(&piece).and_then(|kind| kind.took.iter().max()).map_or(UNKNOWN, |longest| *longest * 5 / 4)
    }

    /// `more` is whether this kind may have something left. `in_time` is whether it left the polls their time.
    pub fn done(&mut self, piece: Piece, began: Duration, now: Duration, more: bool, in_time: bool) {
        let kind = self.kinds.entry(piece).or_default();
        kind.waits_since = more.then_some(now);
        kind.took.push_back(now.saturating_sub(began));
        self.spent += now.saturating_sub(began);
        if kind.took.len() > REMEMBERED {
            kind.took.pop_front();
        }
        if !in_time {
            self.went_first = Some(began);
        }
    }
}

impl FleetRunner<'_> {
    /// Nothing tells whether a read or a wait changed what can be analyzed, so the queue is asked again.
    pub(super) fn look_again(&mut self) {
        let now = self.started.elapsed();
        self.between.is_full = false;
        for piece in [Piece::Quick, Piece::Capture, Piece::Hour, Piece::Search] {
            self.between.open(piece, now);
        }
        if self.unobserved.is_due(now) {
            self.between.open(Piece::Unobserved, now);
        }
    }

    /// The piece that comes before the next read, if there is one.
    pub(super) fn next_piece(&mut self, turn: &room::Turn) -> Option<Piece> {
        self.between.first()?;
        let now = self.look_ahead(turn);
        self.between.next(now, |piece, takes| self.has_time_for(piece, takes, turn, now))
    }

    /// Every piece asks the scheduler how much time it has, and this tells it first which reads don't wait for the polls.
    fn look_ahead(&mut self, turn: &room::Turn) -> Duration {
        let now = self.started.elapsed();
        self.scheduler.look_ahead(now, |job| self.investigations.route_available(job), |due| turn.fits(due));
        now
    }

    /// A poll goes first, and then the way to a question: the analysis of what was just read and the search for what it
    /// raises. Everything else also waits for the question itself.
    fn has_time_for(&self, piece: Piece, takes: Duration, turn: &room::Turn, now: Duration) -> bool {
        let goes_first = match piece {
            Piece::Quick | Piece::Questions => false,
            Piece::Capture | Piece::Hour | Piece::Upkeep | Piece::Unobserved => {
                let allowed = |job: &admission_state::FocusedJob| self.investigations.route_available(job);
                self.scheduler.has_question(now, allowed, |due| turn.fits(due))
            }
            Piece::Search => self.next_delay(turn).is_zero(),
        };
        !goes_first && self.scheduler.has_time_for(now, takes)
    }

    /// A piece that fails costs only its turn. A stage that keeps failing rests, and the reads go on.
    pub(super) async fn do_piece(
        &mut self,
        piece: Piece,
        is_service: bool,
        cancellation: &CancellationToken,
    ) -> Result<(), Ended> {
        let records = self.storage.outbox.records().clone();
        if records.waits(piece.stage(), piece.stage().word()) {
            self.between.leave(piece);
            return Ok(());
        }
        let began = self.started.elapsed();
        let in_time = self.scheduler.has_time_for(began, self.between.takes(piece));
        let tried = self.try_piece(piece, cancellation).await;
        let (more, is_full) = records.turn(piece.stage(), is_service, tried).await?.unwrap_or_default();
        // A piece that needs room comes back with the next look.
        self.between.is_full |= is_full && matches!(piece, Piece::Quick | Piece::Capture | Piece::Hour);
        self.between.done(piece, began, self.started.elapsed(), more, in_time);
        Ok(())
    }

    /// Whether this kind may have something left, and whether the queue has no room for it.
    async fn try_piece(&mut self, piece: Piece, cancellation: &CancellationToken) -> Result<(bool, bool)> {
        Ok(match piece {
            Piece::Quick => self.analyze_next(Inputs::Quick, cancellation).await?,
            Piece::Capture => self.analyze_next(Inputs::All, cancellation).await?,
            Piece::Questions => {
                let is_full = match self.between.next_followed() {
                    Some(target) => self.follow_read(&target, cancellation).await?,
                    None => false,
                };
                (!self.between.followed.is_empty(), is_full)
            }
            Piece::Hour => self.follow_hour().await?,
            Piece::Upkeep => {
                let is_full = self.reconcile(cancellation).await?;
                (self.investigations.has_more_to_tell(), is_full)
            }
            Piece::Search => (false, self.search(cancellation).await?),
            Piece::Unobserved => self.end_unobserved(cancellation).await?,
        })
    }

    /// A run with a fixed amount of work ends with everything that its reads left to do.
    pub(super) async fn do_the_rest(
        &mut self,
        is_service: bool,
        cancellation: &CancellationToken,
    ) -> Result<(), Ended> {
        while let Some(piece) = self.between.first().filter(|piece| *piece != Piece::Search) {
            if cancellation.is_cancelled() {
                break;
            }
            self.look_ahead(&room::Turn::unknown());
            self.do_piece(piece, is_service, cancellation).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: fn(u64) -> Duration = Duration::from_secs;

    #[test]
    fn a_piece_waits_for_a_gap_that_is_long_enough_for_the_longest_of_the_last_ones() {
        let mut between = Between::default();
        assert_eq!(between.next(S(0), |_, _| true), None);
        between.open(Piece::Capture, S(0));
        let within = |between: &Between, now, gap| between.next(now, |_, takes| takes <= gap);
        assert_eq!(within(&between, S(1), S(4)), None, "an unknown one counts as long");
        assert_eq!(within(&between, S(1), UNKNOWN), Some(Piece::Capture));
        between.done(Piece::Capture, S(1), S(9), true, true);
        assert_eq!(within(&between, S(9), S(9)), None);
        assert_eq!(within(&between, S(9), S(10)), Some(Piece::Capture));
        for second in 0..REMEMBERED as u64 {
            between.done(Piece::Capture, S(10 + second), S(11 + second), true, true);
        }
        assert_eq!(within(&between, S(20), S(2)), Some(Piece::Capture), "the long one is forgotten");
        between.done(Piece::Capture, S(20), S(21), false, true);
        assert_eq!(between.first(), None);
    }

    #[test]
    fn polls_without_a_break_leave_one_piece_a_minute_and_each_kind_gets_its_turn() {
        let mut between = Between::default();
        for piece in ALL {
            between.open(piece, S(0));
        }
        let (mut done, mut now) = (vec![], S(0));
        while now < S(600) {
            if let Some(piece) = between.next(now, |_, _| false) {
                done.push((now.as_secs(), piece));
                between.done(piece, now, now + S(1), true, false);
            }
            now += S(1);
        }
        let times = done.iter().map(|(at, _)| *at).collect::<Vec<_>>();
        assert_eq!(times, (1..10).map(|minute| minute * 60).collect::<Vec<_>>());
        assert_eq!(done[..ALL.len()].iter().map(|(_, piece)| *piece).collect::<Vec<_>>(), ALL);
        assert_eq!(done[ALL.len()].1, Piece::Quick);
    }

    #[test]
    fn the_analysis_comes_before_the_questions_and_a_full_queue_stops_both() {
        let mut between = Between::default();
        between.follow("shop", S(0));
        between.follow("shop", S(0));
        assert_eq!(between.first(), Some(Piece::Questions));
        between.open(Piece::Quick, S(1));
        assert_eq!(between.first(), Some(Piece::Quick));
        between.is_full = true;
        assert_eq!((between.next(S(500), |_, _| true), between.wait(S(500))), (None, None));
        between.is_full = false;
        assert_eq!(between.wait(S(20)), Some(S(40)));
        assert_eq!((between.next_followed().as_deref(), between.next_followed()), (Some("shop"), None));
    }
}
