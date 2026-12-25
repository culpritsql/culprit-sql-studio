//! Which engines answer which questions about their facts.

/// Ask a fact a question of one group: `ask!(jobs, fact, |fact| fact.is_jobs_fact(), false)`.
///
/// An engine answers a group of related questions whole or not at all. Its name in a row here makes the compiler ask it
/// for every answer of that group, and for an engine that isn't named the last argument stands: nothing, or a refusal.
/// So a new engine is one name in `every`, plus one in each group it has. A question that hides data has no last
/// argument to fall back on: it is asked of `every` engine, through
/// [`RequiredAnswers`](super::required::RequiredAnswers).
macro_rules! ask {
    (@ [$($engine:ident)+] $of:expr, |$fact:ident| $answer:expr $(, $none:expr)?) => {
        match $of {
            $($crate::facts::EngineFact::$engine($fact) => $answer,)+
            $(_ => $none,)?
        }
    };
    (every, $($ask:tt)+) => { ask!(@ [Mssql Postgres Mysql Yugabyte Clickhouse Sqlite] $($ask)+) };
    // Rows sampled again and again, each with its own time and proof.
    (samples, $($ask:tt)+) => { ask!(@ [Mssql Postgres Mysql Yugabyte Clickhouse] $($ask)+) };
    // Statements running now.
    (request_work, $($ask:tt)+) => { ask!(@ [Mssql Postgres Mysql Clickhouse] $($ask)+) };
    // Scheduled jobs and their last runs.
    (jobs, $($ask:tt)+) => { ask!(@ [Mssql Postgres Mysql] $($ask)+) };
    // Failures the engine wrote to its own log.
    (failures, $($ask:tt)+) => { ask!(@ [Mssql Postgres Mysql] $($ask)+) };
    // A question about the source that a read of the current state answers.
    (questions, $($ask:tt)+) => { ask!(@ [Mssql Postgres Mysql] $($ask)+) };
    // Counters and files whose state is a health verdict.
    (health, $($ask:tt)+) => { ask!(@ [Postgres Mysql Sqlite] $($ask)+) };
    // Progress of vacuums and index builds.
    (maintenance, $($ask:tt)+) => { ask!(@ [Postgres Yugabyte] $($ask)+) };
    // Requests canceled on a readable secondary.
    (recovery, $($ask:tt)+) => { ask!(@ [Mssql Postgres] $($ask)+) };
    // Failure files opened without a server.
    (failure_files, $($ask:tt)+) => { ask!(@ [Mssql Postgres] $($ask)+) };
    // Text recorded in one language and shown in the reader's.
    (wording, $($ask:tt)+) => { ask!(@ [Mssql Yugabyte] $($ask)+) };
    // Definitions of modules and tables.
    (definitions, $($ask:tt)+) => { ask!(@ [Mssql] $($ask)+) };
    // Reads that follow one finding, session or request.
    (investigations, $($ask:tt)+) => { ask!(@ [Mssql] $($ask)+) };
    // Replicas and their links.
    (replication, $($ask:tt)+) => { ask!(@ [Mssql] $($ask)+) };
}
pub(crate) use ask;

/// One kind of fact in a stored row, or nothing: `native_fact!(body, Mssql(MssqlFact::MssqlWorkerStarvation))`.
macro_rules! native_fact {
    ($body:expr, $engine:ident($facts:ident::$kind:ident)) => {
        match $body {
            $crate::ObservationBody::Engine($crate::facts::EngineFact::$engine($crate::facts::$facts::$kind(fact))) => {
                Some(&**fact)
            }
            _ => None,
        }
    };
}
pub(crate) use native_fact;
