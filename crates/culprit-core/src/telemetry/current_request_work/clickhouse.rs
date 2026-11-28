//! A running ClickHouse query is unique per user and query ID on one server.
//! The generation identifies an instant inside its lifetime, never an inferred exact start.
use super::*;

pub fn clickhouse_running_actor(user: &str, query_id: &str, witness: &str) -> Result<ActivityKey> {
    let generation = NativeIdentity::new(query_id).qualified("witness_us", witness).key()?;
    Ok(ActivityKey {
        session: NativeActivityIdentity { id: user.into(), generation },
        request: Some(NativeActivityIdentity { id: query_id.into(), generation: witness.into() }),
        transaction: None,
    })
}

pub fn clickhouse_running_statement(actor: &ActivityKey) -> Option<NativeIdentity> {
    let request = actor.request.as_ref()?;
    if !actor.is_valid()
        || actor.transaction.is_some()
        || !positive_id(&request.generation)
        || clickhouse_running_actor(&actor.session.id, &request.id, &request.generation).ok().as_ref() != Some(actor)
    {
        return None;
    }
    Some(
        NativeIdentity::new("clickhouse-running-query")
            .qualified("user", &actor.session.id)
            .qualified("query_id", &request.id)
            .qualified("witness_us", &request.generation),
    )
}

/// Whole-second native server uptime samples bracketing the process-list read.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct ClickHouseProcessInterval {
    pub before_seconds: u32,
    pub after_seconds: u32,
}

impl ClickHouseProcessInterval {
    const SECOND: i64 = 1_000_000;
    const REQUEST_GRID: i64 = 15 * Self::SECOND;

    fn start_bounds(&self, elapsed_us: i64) -> Option<(i64, i64)> {
        let upper = (i64::from(self.after_seconds) + 1) * Self::SECOND;
        (self.before_seconds <= self.after_seconds && elapsed_us > 0 && elapsed_us <= upper)
            .then(|| (self.observed_from() - elapsed_us - 1, upper - elapsed_us + 1))
    }
    fn observed_from(&self) -> i64 {
        i64::from(self.before_seconds) * Self::SECOND
    }

    pub fn original_witness(&self, elapsed_us: i64) -> Option<String> {
        let (_, latest) = self.start_bounds(elapsed_us)?;
        let instant = (latest.div_euclid(Self::REQUEST_GRID) + 1) * Self::REQUEST_GRID;
        (instant > 0 && instant <= self.observed_from()).then(|| instant.to_string())
    }

    pub fn binding(&self, elapsed_us: i64, original: &str) -> Result<FocusedRequestBinding> {
        let at: i64 = original.parse().ok().filter(|at| *at > 0).ok_or_else(|| CollectionStop::InvalidPage.error())?;
        let (earliest, latest) =
            self.start_bounds(elapsed_us).ok_or_else(|| CollectionStop::SourceUnavailable.error())?;
        if latest < at && at <= self.observed_from() {
            Ok(FocusedRequestBinding::Matched)
        } else if earliest > at {
            Ok(FocusedRequestBinding::ParticipantChanged)
        } else {
            Err(CollectionStop::SourceUnavailable.error())
        }
    }
}
