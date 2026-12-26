//! Ask an engine's facts without naming the engine.

/// Ask a fact a question of one group: `ask!(jobs, fact, |fact| fact.schedule().is_some(), false)`.
///
/// Which engines answer a group is declared once in `engines.toml`. The compiler asks each of them for every answer of
/// that group, and for the others the last argument stands: nothing, or a refusal. A question that hides data has no
/// last argument to fall back on: it is asked of `every` engine, through
/// [`RequiredAnswers`](culprit_protocol::required_answers::RequiredAnswers).
macro_rules! ask {
    ($group:ident, $($ask:tt)+) => { culprit_knowledge_roster::ask_engines!($group, [$crate::facts::EngineFact], $($ask)+) };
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
