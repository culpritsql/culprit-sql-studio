//! An operation's admitted engines and installed plan formats.
use culprit_core::{EngineId, EngineRefusal, Plan, PlanPolicy, ResolveResult, Roster, engines::PlanView};

use crate::PlanFormat;

#[derive(Debug)]
pub enum PlanReadError {
    Invalid(culprit_core::Error),
    Refused(EngineRefusal),
}

impl From<culprit_core::Error> for PlanReadError {
    fn from(error: culprit_core::Error) -> Self {
        Self::Invalid(error)
    }
}

impl From<EngineRefusal> for PlanReadError {
    fn from(refusal: EngineRefusal) -> Self {
        Self::Refused(refusal)
    }
}

impl PlanReadError {
    pub fn into_error(self) -> culprit_core::Error {
        use culprit_core::{Error, ErrorCode, message};
        match self {
            Self::Invalid(error) => error,
            Self::Refused(EngineRefusal::UnknownEngine { tag }) => {
                Error::invalid(message!("engine.connection.unknown_engine")).with_hint(tag.into_string())
            }
            Self::Refused(EngineRefusal::ParserNotInstalled { id } | EngineRefusal::DriverNotInstalled { id }) => {
                Error::new(ErrorCode::Unsupported, message!("engine.plans.unrecognized.json"))
                    .with_hint(culprit_core::wire_name(&id))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanReadStep {
    Codec,
    Insights,
    Presentation,
}

pub const BUILTIN_PLAN_FORMATS: &[PlanFormat] = &[
    PlanFormat::ClickHouseJson,
    PlanFormat::ShowplanXml,
    PlanFormat::PostgresJson,
    PlanFormat::YugabyteJson,
    PlanFormat::PostgresText,
    PlanFormat::MysqlJson,
    PlanFormat::MysqlTree,
    PlanFormat::SqliteText,
    PlanFormat::Culprit,
];

pub struct PlanRoster<'a> {
    roster: &'a Roster,
    installed: &'a [PlanFormat],
}

impl<'a> PlanRoster<'a> {
    /// Parse PostgreSQL JSON with admitted codec, insight and presentation policy.
    /// The other formats still enter the existing reader during this transition.
    pub fn parse(
        &self,
        text: &str,
        hint: Option<EngineId>,
        observe: impl FnMut(PlanReadStep, PlanPolicy),
    ) -> Result<Plan, PlanReadError> {
        crate::read_plan_with(text, hint, true, Some(self), observe)
    }

    pub fn new(roster: &'a Roster, installed: &'a [PlanFormat]) -> Self {
        Self { roster, installed }
    }

    pub fn resolve(&self, id: &EngineId) -> ResolveResult<PlanPolicy> {
        self.roster.resolve(id).map(|engine| engine.plan_policy())
    }

    pub fn require_parser(&self, policy: PlanPolicy, format: PlanFormat) -> ResolveResult<()> {
        self.roster.resolve(&policy.id())?;
        if !self.installed.contains(&format) {
            return Err(EngineRefusal::ParserNotInstalled { id: policy.id() });
        }
        Ok(())
    }

    pub fn open<'p>(&self, wire: &'p Plan) -> ResolveResult<PlanView<'p>> {
        PlanView::resolve(wire, self.roster)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::Engine;

    const POSTGRES_PLAN: &str =
        r#"[{"Plan":{"Node Type":"Seq Scan","Relation Name":"orders","Total Cost":12.5,"Plan Rows":100}}]"#;

    #[test]
    fn plan_admission_distinguishes_excluded_engine_missing_parser_and_wrong_owner() {
        let postgres = Roster::new([Engine::Postgres]).unwrap();
        let sqlite = Roster::new([Engine::Sqlite]).unwrap();
        let installed = PlanRoster::new(&postgres, BUILTIN_PLAN_FORMATS);
        let excluded = PlanRoster::new(&sqlite, BUILTIN_PLAN_FORMATS);
        let no_parser = PlanRoster::new(&postgres, &[]);
        let plan = crate::parse_plan(POSTGRES_PLAN).unwrap();
        let view = installed.open(&plan).unwrap();
        let policy = view.policy();
        assert_eq!(view.id(), Engine::Postgres);
        assert!(std::ptr::eq(view.wire(), &plan));
        assert_eq!(installed.require_parser(policy, PlanFormat::PostgresJson), Ok(()));
        assert_eq!(
            no_parser.require_parser(policy, PlanFormat::PostgresJson),
            Err(EngineRefusal::ParserNotInstalled { id: Engine::Postgres })
        );
        let refusal = EngineRefusal::UnknownEngine { tag: "postgres".into() };
        assert_eq!(excluded.open(&plan).err(), Some(refusal.clone()));
        assert_eq!(excluded.require_parser(policy, PlanFormat::PostgresJson), Err(refusal));
        let other = excluded.resolve(&Engine::Sqlite).unwrap();
        assert!(PlanView::open(&plan, other).is_err());
    }
}
