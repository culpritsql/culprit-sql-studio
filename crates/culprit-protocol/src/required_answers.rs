//! What every engine must say about its facts before a host reads, stores, publishes or shares one.

use crate::{
    DefinitionFields, NativeReadContext, ObservedSourceId,
    activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
    redact::{FactShareDisposition, ShareRows},
};
use culprit_model::{DatabaseIdentity, GrammarProfile, MeasurementScope, NativeIdentity, Result, redact::HiddenValues};
use serde::Serialize;
use serde_json::{Value, json};

/// No answer here has a default. An engine with nothing to hide says so itself, and a new engine doesn't compile until
/// it has answered. `Host` knows how the host's own rows and outcomes are shared.
pub trait RequiredAnswers<Host: ShareRows> {
    /// The one place this fact has in a snapshot, and the read it must come from. `None` is a fact with no place there,
    /// and nothing checks which read it came from. A kind of fact that fills several places names the one it is for.
    fn snapshot_slot(&self) -> Option<(Option<&'static str>, (&str, MeasurementScope))>;
    /// Redact a collected row before it is stored.
    fn redact_sample(&mut self, grammar: &GrammarProfile);
    /// Name each definition in a row, such as its SQL and plans. Those that aren't named are never checked.
    fn record_definitions<'a>(&'a self, fields: &mut DefinitionFields<'a, '_>);
    /// What the readers of a publication may not see, and what they get instead. A row that isn't valid is refused.
    fn replaced_parts(&self) -> Result<Vec<ReplacedPart>>;
    /// Take out of a shared report the facts it can't hold, before the rest is redacted.
    fn withdraw_for_sharing(&mut self, hidden: &mut HiddenValues) -> FactShareDisposition;
    fn redact_for_sharing(
        &mut self,
        grammar: &GrammarProfile,
        database: &DatabaseIdentity,
        source: &mut ObservedSourceId,
        host: &mut Host,
    ) -> FactShareDisposition;
    /// Hide what is private in the statement that a running maintenance command belongs to.
    fn redact_maintenance_statement(&mut self, redact: &dyn Fn(&mut NativeIdentity));
}

/// How an engine prepares an operational row for storage and puts its own references back on replay.
pub trait OwnPublication<Source: crate::own_rows::HostSource> {
    fn prepare_operational(row: &Source::Row, document: &mut Value) -> Result<()>;
    fn restore_operational(source: &Source, kind: &str, details: &mut Value) -> Result<()>;
}

/// A part of a row that a publication leaves out. Nothing below it is published, so its SQL goes with it.
#[derive(Debug, PartialEq)]
pub struct ReplacedPart {
    /// The names on the way from the fact to the part, such as `target/scope/context`.
    pub place: &'static str,
    pub instead: Value,
}

impl ReplacedPart {
    /// Readers learn that two rows are of the same read, but not on which server it ran.
    pub fn read_context(key: String, context: &NativeReadContext) -> Self {
        let instead =
            json!({"key": key, "observed_from": context.observed_from, "observed_until": context.observed_until});
        Self { place: "context", instead }
    }

    /// Readers can follow the request to the row that showed it, but they don't get a second copy of it.
    pub fn request_focus<N: RequestSession, L: ActivityLock>(
        focus: &ActivityRequestFocus<RequestPoint<N, L>>,
    ) -> Result<Self>
    where
        ActivityRequestFocus<RequestPoint<N, L>>: Serialize,
    {
        let instead =
            json!({"key": focus.key()?, "parent": focus.parent, "original_observed_at": focus.original_observed_at});
        Ok(Self { place: "focus", instead })
    }
}
