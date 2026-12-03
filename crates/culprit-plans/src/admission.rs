//! An operation's admitted engines and installed plan formats.
use culprit_core::{
    EngineId, EngineRefusal, Plan, PlanPolicy, ResolveResult, ResolvedEngine, Roster, engines::PlanView,
};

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
            Self::Refused(EngineRefusal::InvalidSource | EngineRefusal::DepthLimit) => {
                Error::invalid(culprit_core::t!("collection.invalid_source"))
            }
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
    /// Parse with admission before any native codec and use the admitted policy for the resulting plan.
    pub fn parse(
        &self,
        text: &str,
        hint: Option<EngineId>,
        observe: impl FnMut(PlanReadStep, PlanPolicy),
    ) -> Result<Plan, PlanReadError> {
        crate::read_plan_with(text, crate::PlanSource::hint(hint), true, Some(self), observe)
    }

    /// Interpret retained evidence only through the codecs belonging to its authenticated owner.
    pub fn parse_retained(
        &self,
        text: &str,
        owner: ResolvedEngine,
        observe: impl FnMut(PlanReadStep, PlanPolicy),
    ) -> Result<Plan, PlanReadError> {
        crate::read_plan_with(text, crate::PlanSource::Retained(owner), true, Some(self), observe)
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
    fn typed_depth_refusal_keeps_the_existing_external_invalid_source() {
        let expected = PlanReadError::from(EngineRefusal::InvalidSource).into_error();
        let actual = PlanReadError::from(EngineRefusal::DepthLimit).into_error();
        assert_eq!(serde_json::to_value(actual).unwrap(), serde_json::to_value(expected).unwrap());
    }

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

    #[test]
    fn retained_parser_rejects_foreign_native_formats_before_entering_any_codec() {
        let showplan = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple><QueryPlan><RelOp NodeId="0" PhysicalOp="Table Scan" EstimateRows="10" EstimatedTotalSubtreeCost="1" /></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;
        let malformed = "<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple><QueryPlan /></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>";
        assert!(crate::parse_plan(showplan).is_ok());
        assert!(crate::parse_plan(malformed).is_err());
        for roster in [culprit_core::builtin_roster(), Roster::new([Engine::Postgres]).unwrap()] {
            let parser = PlanRoster::new(&roster, BUILTIN_PLAN_FORMATS);
            let owner = roster.require(&Engine::Postgres).unwrap();
            for text in [showplan, malformed] {
                let error = parser.parse_retained(text, owner, |step, _| panic!("unexpected {step:?}")).unwrap_err();
                let PlanReadError::Invalid(error) = error else { panic!("foreign format should be invalid") };
                assert_eq!(error.message, culprit_core::t!("engine.plans.source_engine_mismatch"));
            }
        }
    }

    #[test]
    fn retained_portable_plan_cannot_choose_a_foreign_policy() {
        let full = culprit_core::builtin_roster();
        let plan = PlanRoster::new(&full, BUILTIN_PLAN_FORMATS).parse(POSTGRES_PLAN, None, |_, _| {}).unwrap();
        let portable = serde_json::to_string(&plan).unwrap();
        for roster in [full, Roster::new([Engine::Sqlite]).unwrap()] {
            let parser = PlanRoster::new(&roster, BUILTIN_PLAN_FORMATS);
            let owner = roster.require(&Engine::Sqlite).unwrap();
            let error = parser.parse_retained(&portable, owner, |step, _| panic!("unexpected {step:?}")).unwrap_err();
            assert!(matches!(error, PlanReadError::Invalid(_)));
        }
    }

    #[test]
    fn retained_yugabyte_owner_accepts_shared_postgres_json_shape() {
        let roster = Roster::new([Engine::Yugabyte]).unwrap();
        let parser = PlanRoster::new(&roster, BUILTIN_PLAN_FORMATS);
        let owner = roster.require(&Engine::Yugabyte).unwrap();
        let mut steps = vec![];
        let retained = parser
            .parse_retained(POSTGRES_PLAN, owner, |step, policy| {
                assert_eq!(policy.id(), Engine::Yugabyte);
                steps.push(step);
            })
            .unwrap();
        let hinted = parser.parse(POSTGRES_PLAN, Some(Engine::Yugabyte), |_, _| {}).unwrap();
        assert_eq!(serde_json::to_vec(&retained).unwrap(), serde_json::to_vec(&hinted).unwrap());
        assert_eq!(steps, [PlanReadStep::Codec, PlanReadStep::Insights, PlanReadStep::Presentation]);
    }

    #[test]
    fn decoded_plan_keeps_detection_admission_and_codec_in_order() {
        let postgres = Roster::new([Engine::Postgres]).unwrap();
        let excluded = Roster::new([]).unwrap();
        let missing_owner = PlanRoster::new(&excluded, &[]);
        let missing_parser = PlanRoster::new(&postgres, &[]);
        let installed = PlanRoster::new(&postgres, BUILTIN_PLAN_FORMATS);

        let malformed = crate::decode(br#"{"Plan":}"#).unwrap();
        let decode_error = malformed.parse().unwrap_err();
        let scoped_error = malformed.parse_in(&missing_owner).unwrap_err();
        assert_eq!(scoped_error.code, decode_error.code);
        assert_eq!(scoped_error.message, decode_error.message);

        let unreadable = crate::decode(br#"{"Plan":null}"#).unwrap();
        let owner_error = unreadable.parse_in(&missing_owner).unwrap_err();
        assert_eq!(owner_error.code, culprit_core::ErrorCode::InvalidInput);
        assert_eq!(owner_error.hint.as_deref(), Some("postgres"));
        let parser_error = unreadable.parse_in(&missing_parser).unwrap_err();
        assert_eq!(parser_error.code, culprit_core::ErrorCode::Unsupported);
        assert_eq!(parser_error.hint.as_deref(), Some("postgres"));
        let raw_error = unreadable.parse().unwrap_err();
        let scoped_error = unreadable.parse_in(&installed).unwrap_err();
        assert_eq!(scoped_error.code, raw_error.code);
        assert_eq!(scoped_error.message, raw_error.message);
        assert_eq!(scoped_error.hint, raw_error.hint);
    }
}
