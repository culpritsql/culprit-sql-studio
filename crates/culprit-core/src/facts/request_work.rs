//! How each engine follows a running request. The engine of a capture says it, because an empty or partial read has no row
//! that could.

#[cfg(engine_answers = "request_work")]
use super::EngineFact;
use crate::{Observation, telemetry::ActivityRequestFocus};
#[cfg(engine_answers = "request_work")]
use culprit_check_kit::request_work::OwnRequestWork;
use culprit_check_kit::request_work::RequestWorkGuidance;
use culprit_model::{ActivityKey, ActivityScopeBasis, EngineId, identity::NativeIdentity, sql::leading_keyword};
#[cfg(engine_answers = "request_work")]
use culprit_protocol::own_rows::Lends;
use std::sync::LazyLock;

/// An engine that can follow a request. The generated list names them.
pub(crate) struct RequestWorkRules {
    engine: EngineId,
    /// See [`OwnRequestWork::ONLY`].
    only: Option<&'static str>,
    source: &'static str,
    identifies: fn(&ActivityKey, ActivityScopeBasis, &NativeIdentity) -> bool,
    guidance: fn(&[Observation]) -> RequestWorkGuidance,
}

static ENGINES: LazyLock<Vec<RequestWorkRules>> =
    LazyLock::new(|| culprit_knowledge_roster::each_engine!(request_work, [EngineFact], rules_of).into());

impl RequestWorkRules {
    pub(crate) fn of(engine: &EngineId) -> Option<&'static Self> {
        ENGINES.iter().find(|rules| rules.engine == *engine)
    }

    /// Whether some engine follows its requests in a source with this name.
    pub(crate) fn reads(source: &str) -> bool {
        ENGINES.iter().any(|rules| rules.source == source)
    }

    pub(crate) fn source(&self) -> &'static str {
        self.source
    }

    /// Whether the engine would find this request again, and not another one of the same session.
    pub(crate) fn accepts_focus(&self, focus: &ActivityRequestFocus) -> bool {
        let original = &focus.original;
        focus.is_valid()
            && focus.target.engine() == self.engine
            && original.key.request.is_some()
            && focus
                .statement_identity
                .as_ref()
                .is_some_and(|statement| (self.identifies)(&original.key, original.scope, statement))
    }

    /// Whether it finds a request that runs this statement.
    pub(crate) fn finds(&self, statement: Option<&str>) -> bool {
        self.only
            .is_none_or(|only| statement.and_then(leading_keyword).is_some_and(|word| word.eq_ignore_ascii_case(only)))
    }

    /// Whether the read that finds who waits for whom brings the statement, see [`OwnRequestWork::ONLY`].
    pub(crate) fn needs_the_statement_first(&self) -> bool {
        self.only.is_some()
    }

    pub(crate) fn guidance(&self, rows: &[Observation]) -> RequestWorkGuidance {
        (self.guidance)(rows)
    }
}

#[cfg(engine_answers = "request_work")]
fn rules_of<Own>(engine: EngineId, _: fn(Own) -> EngineFact) -> RequestWorkRules
where
    Own: OwnRequestWork + 'static,
    EngineFact: Lends<Own>,
{
    RequestWorkRules {
        engine,
        only: Own::ONLY,
        source: Own::request_source(),
        identifies: Own::identifies_request,
        guidance: |rows| {
            let own: Vec<&Own> = rows.iter().filter_map(|row| Lends::<Own>::lend(row.body.engine_fact()?)).collect();
            Own::request_guidance(&own)
        },
    }
}
