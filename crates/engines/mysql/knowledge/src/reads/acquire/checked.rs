//! The reads of the table whose rows a check looks at. A scan asks each of them as a collector would, with the same
//! statements between the same two proofs of the server. So a new one needs no line here.
use crate::reads::{
    Captured, Flavor, PointRead, RowsFrame, captured,
    session::{SessionHost, confirmed_result},
};
use culprit_model::{Coverage, Error, ErrorCode, Result, Source, StateSourceCoverage};
use culprit_protocol::{CollectionBudget, CollectionStop};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

/// How long all of them together may ask, so that nobody waits much longer for a scan. Each read gets what the others left of
/// it, and the coverage names those that it was too short for. The end of each read counts too. Only the last one can end
/// later, by the provider's own limit for a stop that the server has to confirm. Without that, nothing more is asked.
pub(crate) const TIME: Duration = Duration::from_secs(10);

/// What one of them found. There are no rows on a product that doesn't have them.
pub(crate) struct Answer<Rows> {
    pub state: StateSourceCoverage,
    count: usize,
    pub rows: Option<Rows>,
}

impl<Rows> Answer<Rows> {
    pub(crate) fn map<Other>(self, rows: impl FnOnce(Rows) -> Other) -> Answer<Other> {
        Answer { state: self.state, count: self.count, rows: self.rows.map(rows) }
    }
}

/// Approved or not: the approval is for a collector, which sends the read again and again without being asked.
pub(crate) async fn one<R: PointRead>(
    host: Arc<impl SessionHost>,
    product: Flavor,
    left: CollectionBudget,
) -> Result<Answer<RowsFrame<R::Row>>> {
    if !R::PRODUCTS.contains(&product) {
        let state = StateSourceCoverage::not_applicable(R::SAVED.source.to_owned());
        return Ok(Answer { state, count: 0, rows: None });
    }
    let budget = (R::RECIPE.limit)(&left);
    let rows = budget.max_snapshot_rows as usize;
    let mut reader = host.bounded(budget);
    let found = captured::<R>(&mut reader, rows, None).await;
    let Captured { frame, .. } = confirmed_result(&mut reader, found).await?;
    Ok(Answer { state: frame.coverage.clone(), count: frame.rows.len(), rows: Some(frame) })
}

/// One after the other. Once the server is lost, nobody asks another one.
pub(crate) struct CheckedReads {
    started: Instant,
    time: Duration,
    lost: Option<Error>,
}

impl CheckedReads {
    pub(crate) fn within(time: Duration) -> Self {
        Self { started: Instant::now(), time, lost: None }
    }

    /// A read that failed has no rows, and the coverage says why. That is never an empty list.
    pub(crate) async fn read<Rows, Asked: Future<Output = Result<Answer<Rows>>>>(
        &mut self,
        source: &Source,
        ask: impl FnOnce(CollectionBudget) -> Asked,
    ) -> (Option<Rows>, Coverage) {
        let mut coverage = Coverage::default();
        let answer = match (&self.lost, self.left()) {
            (Some(lost), _) => Err(lost.clone()),
            (None, None) => Err(CollectionStop::TimedOut.error()),
            (None, Some(left)) => ask(left).await,
        };
        let answer = answer.and_then(|Answer { state, count, rows }| {
            coverage.captured(source, &state, count)?;
            Ok(rows)
        });
        let rows = answer.unwrap_or_else(|error| {
            coverage.source_failed(source, &error);
            if matches!(error.code, ErrorCode::ConnectionFailed | ErrorCode::AuthFailed) {
                self.lost = Some(error);
            }
            None
        });
        (rows, coverage)
    }

    /// What the next read may spend. `None` if nothing is left.
    fn left(&self) -> Option<CollectionBudget> {
        let left = self.time.saturating_sub(self.started.elapsed());
        let left = u32::try_from(left.as_millis()).unwrap_or(u32::MAX);
        let whole = CollectionBudget::default();
        let (statement_timeout_ms, total_timeout_ms) =
            (whole.statement_timeout_ms.min(left), whole.total_timeout_ms.min(left));
        (left > 0).then_some(CollectionBudget { statement_timeout_ms, total_timeout_ms, ..whole })
    }
}
