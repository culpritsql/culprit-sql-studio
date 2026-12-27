//! Statements that a server still had together with their plans when it was asked.
use crate::{own_rows::FactOwner, reports::cached_plans::CachedPlanPayload};
use culprit_model::{
    Result,
    plan::{DefinitionPayload, NativePlanFacts, PlanWire},
};

/// Such a statement, after its proofs were compared with the read that it came from.
pub trait CachedStatement {
    /// How the engine tells it from every other statement.
    type Identity;
    type PlanFacts: NativePlanFacts;

    /// The format of the plan. Without its reader nobody parses one.
    const CODEC: &'static str;

    fn identity(&self) -> Self::Identity;
    fn text(&self) -> &DefinitionPayload;
    fn plan(&self) -> (CachedPlanPayload, &DefinitionPayload);

    /// `None` if the plan is there and can't be read. An error if the read contradicts itself.
    fn parsed_plan(&self) -> Result<Option<PlanWire<Self::PlanFacts>>>;
}

/// The host's record, as an engine sees it that looks for its statements.
pub trait StatementRow {
    type Row;
    type Fact;

    /// A row of measured values, whatever they are about.
    fn measured(&self) -> Option<&Self::Row>;
    /// A definition in the form of one engine.
    fn own_definition(&self) -> Option<OwnDefinition<'_, Self::Fact>>;
}

pub struct OwnDefinition<'a, Fact> {
    pub source: &'a str,
    pub key: &'a str,
    pub fact: &'a Fact,
}

pub trait OwnCachedStatements<Source>: FactOwner {
    type Statement<'a>: CachedStatement
    where
        Self: 'a;

    /// `None` if the fact isn't one. An error if its proofs don't fit the read.
    fn cached_statement(&self, source: &Source) -> Result<Option<Self::Statement<'_>>>;
}
