//! The reads of the table whose rows a check looks at. The scan asks each as a collector would: the database proves itself,
//! answers and proves itself again. So a new one needs no line here.
use crate::{
    probe::Probe,
    reads::{DeclaredRead, PagedRead, PointRead, ReadVisitor, ScannedRow, SelectedRead, ask},
    scan::{ScanSessions, application_budget},
    session::{Opening, ReadSeries, finish},
    sources,
};
use culprit_model::{Coverage, Result, Source, StateSourceCoverage};
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionSubject};
use std::{
    pin::Pin,
    time::{Duration, Instant},
};

/// The most that all of them may take together, so that nobody waits much longer for a scan. Each read gets what the others
/// left of it, and the coverage names those that it was too short for.
const TIME: Duration = Duration::from_secs(10);

type Answer = Result<(StateSourceCoverage, Vec<ScannedRow>)>;

/// One after the other, each on a session of its own.
pub async fn collect(sessions: &impl ScanSessions, probe: &Probe) -> CheckedReads {
    let mut asked = CheckedReads::within(TIME);
    for read in DeclaredRead::ALL {
        let Some(rows) = read.checked() else { continue };
        asked
            .read(rows.source(), read.recipe().editions, probe, |left| read.visit(Ask { sessions, probe, left }))
            .await;
    }
    asked
}

/// After a read that takes too long or loses the server, nobody asks another one.
pub struct CheckedReads {
    started: Instant,
    time: Duration,
    series: ReadSeries,
    pub(crate) rows: Vec<ScannedRow>,
    pub(crate) coverage: Coverage,
}

impl CheckedReads {
    pub(crate) fn within(time: Duration) -> Self {
        let (series, coverage) = (ReadSeries::default(), Coverage::default());
        Self { started: Instant::now(), time, series, rows: Vec::new(), coverage }
    }

    pub(crate) async fn read<'a>(
        &mut self,
        source: &Source,
        editions: &[i64],
        probe: &Probe,
        ask: impl FnOnce(CollectionBudget) -> Asked<'a>,
    ) {
        let left = self.time.saturating_sub(self.started.elapsed());
        let in_time = async {
            if !editions.is_empty() && !editions.contains(&probe.capabilities.edition.code()) {
                return Ok((StateSourceCoverage::not_applicable(source.name.to_owned()), Vec::new()));
            }
            // The form of the read is known to be one that a scan can ask.
            let Some(answer) = budget_of(left).and_then(ask) else { return Err(CollectionStop::TimedOut.error()) };
            answer.await
        };
        let answer = self.series.read(in_time).await.and_then(|(state, rows)| {
            self.coverage.captured(source, &state, rows.len())?;
            Ok(rows)
        });
        // A failed read is never an empty one.
        match answer {
            Ok(rows) => self.rows.extend(rows),
            Err(error) => {
                let error = sources::permission_hint(error, || probe.grant_hint());
                self.coverage.source_failed(source, &error);
            }
        }
    }
}

/// What one read may spend. `None` if nothing is left.
fn budget_of(left: Duration) -> Option<CollectionBudget> {
    let left = u32::try_from(left.as_millis()).unwrap_or(u32::MAX);
    let whole = application_budget();
    let (statement_timeout_ms, total_timeout_ms) =
        (whole.statement_timeout_ms.min(left), whole.total_timeout_ms.min(left));
    (left > 0).then_some(CollectionBudget { statement_timeout_ms, total_timeout_ms, ..whole })
}

/// `None` for the forms that no check can take a row of in this way. The table asserts it.
type Asked<'a> = Option<Pin<Box<dyn Future<Output = Answer> + Send + 'a>>>;

struct Ask<'a, S> {
    sessions: &'a S,
    probe: &'a Probe,
    left: CollectionBudget,
}

impl<'a, S: ScanSessions> ReadVisitor for Ask<'a, S> {
    type Output = Asked<'a>;

    fn point<R: PointRead>(self) -> Self::Output {
        Some(Box::pin(one::<R>(self.sessions, self.probe, self.left)))
    }
    fn paged<R: PagedRead>(self) -> Self::Output {
        None
    }
    fn selected<R: SelectedRead>(self) -> Self::Output {
        None
    }
}

/// Approved or not: the approval is for a collector, which sends the read again and again without being asked.
pub(crate) async fn one<R: PointRead>(sessions: &impl ScanSessions, probe: &Probe, left: CollectionBudget) -> Answer {
    let (mut io, budget) = sessions.declared(R::NAME.recipe(), &left)?;
    let (host, port) = sessions.endpoint();
    let opening = Opening {
        subject: CollectionSubject::Database,
        budget,
        host: host.to_owned(),
        port,
        approval: None,
        kept_failures: Default::default(),
    };
    let answer = ask::<R>(&mut io, opening, &probe.database).await;
    finish(&mut io, answer).await
}
