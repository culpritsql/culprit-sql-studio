//! An operation's admitted engines and installed plan formats.
#[cfg(test)]
use culprit_core::engines::ids;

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
                Error::new(ErrorCode::Unsupported, message!("engine.plans.unrecognized.json")).with_hint(id.to_string())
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

/// Codec-owned raw declarations. Adding a claim to an installed codec adds a row there.
const PORTABLE_FACT_CLAIMS: &[(&[PlanFormat], &[crate::portable_shape::RawFact])] = &[
    (&[PlanFormat::ShowplanXml], crate::mssql::portable_facts::RAW_CLAIMS),
    (&[PlanFormat::MysqlJson], crate::mysql::portable_facts::RAW_CLAIMS),
    (&[PlanFormat::PostgresJson], crate::postgres::portable_facts::POSTGRES_ONLY),
    (&[PlanFormat::PostgresJson, PlanFormat::YugabyteJson], crate::postgres::portable_facts::SHARED),
];

pub(crate) fn require_portable_fact_owners(envelope: &crate::PortablePlan<'_>, owner: EngineId) -> ResolveResult<()> {
    for &(formats, claims) in PORTABLE_FACT_CLAIMS {
        let owns_facts = formats.iter().any(|&format| crate::codec_owner(format).as_ref() == Some(&owner));
        if !owns_facts && claims.iter().any(|claim| envelope.carries(*claim)) {
            return Err(EngineRefusal::InvalidSource);
        }
    }
    Ok(())
}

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
        crate::read_plan_with(text, crate::PlanSource::hint(hint), true, self, observe)
    }

    /// Interpret retained evidence only through the codecs belonging to its authenticated owner.
    pub fn parse_retained(
        &self,
        text: &str,
        owner: ResolvedEngine,
        observe: impl FnMut(PlanReadStep, PlanPolicy),
    ) -> Result<Plan, PlanReadError> {
        crate::read_plan_with(text, crate::PlanSource::Retained(owner), true, self, observe)
    }

    /// Admit and decode a portable wire plan without changing its node IDs or rendering it.
    pub fn decode_portable(
        &self,
        text: &str,
        observe: impl FnMut(PlanReadStep, PlanPolicy),
    ) -> Result<Plan, PlanReadError> {
        self.decode_preflighted(crate::PortablePlan::from_wire(text)?, observe)
    }

    /// Admit and decode one operand after the caller has checked its whole request's structure.
    pub fn decode_preflighted(
        &self,
        envelope: crate::PortablePlan<'_>,
        observe: impl FnMut(PlanReadStep, PlanPolicy),
    ) -> Result<Plan, PlanReadError> {
        crate::decode_preflighted_portable(envelope, None, self, observe, |error| error).map(|(plan, _)| plan)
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

    pub(crate) fn roster(&self) -> &Roster {
        self.roster
    }

    pub(crate) fn resolve_tag(&self, tag: &str) -> ResolveResult<PlanPolicy> {
        self.roster.resolve_tag(tag).map(|engine| engine.plan_policy())
    }

    /// Open two complete plans against this roster.
    pub fn open_pair<'p>(&self, a: &'p Plan, b: &'p Plan) -> ResolveResult<[PlanView<'p>; 2]> {
        Self::require_depth(a)?;
        Self::require_depth(b)?;
        Ok([self.open_checked(a)?, self.open_checked(b)?])
    }

    pub fn open<'p>(&self, wire: &'p Plan) -> ResolveResult<PlanView<'p>> {
        Self::require_depth(wire)?;
        self.open_checked(wire)
    }

    fn require_depth(wire: &Plan) -> ResolveResult<()> {
        crate::ingress_shape::require_portable_tree_depth(&wire.root, |node| &node.children)
    }

    fn open_checked<'p>(&self, wire: &'p Plan) -> ResolveResult<PlanView<'p>> {
        PlanView::resolve(wire, self.roster)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let postgres = culprit_portable_roster::builtin_subset(&[ids::POSTGRES]).unwrap();
        let sqlite = culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap();
        let installed = PlanRoster::new(&postgres, BUILTIN_PLAN_FORMATS);
        let excluded = PlanRoster::new(&sqlite, BUILTIN_PLAN_FORMATS);
        let no_parser = PlanRoster::new(&postgres, &[]);
        let plan = crate::parse_fixture_plan(POSTGRES_PLAN).unwrap();
        let view = installed.open(&plan).unwrap();
        let policy = view.policy();
        assert_eq!(view.id(), ids::POSTGRES);
        assert!(std::ptr::eq(view.wire(), &plan));
        assert_eq!(installed.require_parser(policy, PlanFormat::PostgresJson), Ok(()));
        assert_eq!(
            no_parser.require_parser(policy, PlanFormat::PostgresJson),
            Err(EngineRefusal::ParserNotInstalled { id: ids::POSTGRES })
        );
        let refusal = EngineRefusal::UnknownEngine { tag: "postgres".into() };
        assert_eq!(excluded.open(&plan).err(), Some(refusal.clone()));
        assert_eq!(excluded.require_parser(policy, PlanFormat::PostgresJson), Err(refusal));
        let other = excluded.resolve(&ids::SQLITE).unwrap();
        assert!(PlanView::open(&plan, other).is_err());
    }

    #[test]
    fn retained_parser_rejects_foreign_native_formats_before_entering_any_codec() {
        let showplan = r#"<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple><QueryPlan><RelOp NodeId="0" PhysicalOp="Table Scan" EstimateRows="10" EstimatedTotalSubtreeCost="1" /></QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"#;
        let malformed = "<ShowPlanXML><BatchSequence><Batch><Statements><StmtSimple><QueryPlan /></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>";
        assert!(crate::parse_fixture_plan(showplan).is_ok());
        assert!(crate::parse_fixture_plan(malformed).is_err());
        for roster in [
            culprit_portable_roster::builtin_roster(),
            culprit_portable_roster::builtin_subset(&[ids::POSTGRES]).unwrap(),
        ] {
            let parser = PlanRoster::new(&roster, BUILTIN_PLAN_FORMATS);
            let owner = roster.require(&ids::POSTGRES).unwrap();
            for text in [showplan, malformed] {
                let error = parser.parse_retained(text, owner, |step, _| panic!("unexpected {step:?}")).unwrap_err();
                let PlanReadError::Invalid(error) = error else { panic!("foreign format should be invalid") };
                assert_eq!(error.message, culprit_core::t!("engine.plans.source_engine_mismatch"));
            }
        }
    }

    #[test]
    fn retained_portable_plan_cannot_choose_a_foreign_policy() {
        let full = culprit_portable_roster::builtin_roster();
        let plan = PlanRoster::new(&full, BUILTIN_PLAN_FORMATS).parse(POSTGRES_PLAN, None, |_, _| {}).unwrap();
        let portable = serde_json::to_string(&plan).unwrap();
        for roster in [full, culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap()] {
            let parser = PlanRoster::new(&roster, BUILTIN_PLAN_FORMATS);
            let owner = roster.require(&ids::SQLITE).unwrap();
            let error = parser.parse_retained(&portable, owner, |step, _| panic!("unexpected {step:?}")).unwrap_err();
            assert!(matches!(error, PlanReadError::Invalid(_)));
        }
    }

    #[test]
    fn retained_yugabyte_owner_accepts_shared_postgres_json_shape() {
        let roster = culprit_portable_roster::builtin_subset(&[ids::YUGABYTE]).unwrap();
        let parser = PlanRoster::new(&roster, BUILTIN_PLAN_FORMATS);
        let owner = roster.require(&ids::YUGABYTE).unwrap();
        let mut steps = vec![];
        let retained = parser
            .parse_retained(POSTGRES_PLAN, owner, |step, policy| {
                assert_eq!(policy.id(), ids::YUGABYTE);
                steps.push(step);
            })
            .unwrap();
        let hinted = parser.parse(POSTGRES_PLAN, Some(ids::YUGABYTE), |_, _| {}).unwrap();
        assert_eq!(serde_json::to_vec(&retained).unwrap(), serde_json::to_vec(&hinted).unwrap());
        assert_eq!(steps, [PlanReadStep::Codec, PlanReadStep::Insights, PlanReadStep::Presentation]);
    }

    #[test]
    fn decoded_plan_keeps_detection_admission_and_codec_in_order() {
        let postgres = culprit_portable_roster::builtin_subset(&[ids::POSTGRES]).unwrap();
        let excluded = culprit_portable_roster::builtin_subset(&[]).unwrap();
        let missing_owner = PlanRoster::new(&excluded, &[]);
        let missing_parser = PlanRoster::new(&postgres, &[]);
        let installed = PlanRoster::new(&postgres, BUILTIN_PLAN_FORMATS);

        let malformed = crate::decode(br#"{"Plan":}"#).unwrap();
        let decode_error = malformed.parse_in(&crate::fixture_plan_roster()).unwrap_err();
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
        let raw_error = unreadable.parse_in(&crate::fixture_plan_roster()).unwrap_err();
        let scoped_error = unreadable.parse_in(&installed).unwrap_err();
        assert_eq!(scoped_error.code, raw_error.code);
        assert_eq!(scoped_error.message, raw_error.message);
        assert_eq!(scoped_error.hint, raw_error.hint);
    }

    #[test]
    fn portable_decoder_waits_for_the_receiving_roster_and_codec() {
        let full = culprit_portable_roster::builtin_roster();
        let owner = full.require(&ids::POSTGRES).unwrap();
        let sqlite = culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap();
        let postgres = culprit_portable_roster::builtin_subset(&[ids::POSTGRES]).unwrap();
        let plan = crate::parse_fixture_plan(POSTGRES_PLAN).unwrap();
        let text = serde_json::to_string(&plan).unwrap();
        for (roster, codecs, refusal) in [
            (&sqlite, BUILTIN_PLAN_FORMATS, EngineRefusal::UnknownEngine { tag: "postgres".into() }),
            (&postgres, &[][..], EngineRefusal::ParserNotInstalled { id: ids::POSTGRES }),
        ] {
            let parser = PlanRoster::new(roster, codecs);
            let error = parser.parse_retained(&text, owner, |step, _| panic!("unexpected {step:?}")).unwrap_err();
            assert!(matches!(&error, PlanReadError::Refused(actual) if *actual == refusal), "{error:?}");
        }
        for (field, invalid) in [("root", serde_json::Value::Null), ("total_cost", "1.0".into())] {
            let mut malformed = serde_json::to_value(&plan).unwrap();
            malformed[field] = invalid;
            let malformed = malformed.to_string();
            let mut errors = Vec::new();
            for (roster, codecs) in
                [(&full, BUILTIN_PLAN_FORMATS), (&sqlite, BUILTIN_PLAN_FORMATS), (&postgres, &[][..])]
            {
                let parser = PlanRoster::new(roster, codecs);
                let error = parser.parse_retained(&malformed, owner, |step, _| panic!("entered {step:?}")).unwrap_err();
                assert!(matches!(&error, PlanReadError::Invalid(_)));
                errors.push(serde_json::to_value(error.into_error()).unwrap());
            }
            assert!(errors.windows(2).all(|pair| pair[0] == pair[1]), "{field}: {errors:?}");
        }

        let parser = PlanRoster::new(&postgres, BUILTIN_PLAN_FORMATS);
        let mut steps = Vec::new();
        let parsed = parser
            .parse_retained(&text, owner, |step, policy| {
                assert_eq!(policy.id(), ids::POSTGRES);
                steps.push(step);
            })
            .unwrap();
        assert_eq!(steps, [PlanReadStep::Codec, PlanReadStep::Insights, PlanReadStep::Presentation]);
        assert_eq!(
            serde_json::to_vec(&parsed).unwrap(),
            serde_json::to_vec(&crate::parse_fixture_plan(&text).unwrap()).unwrap()
        );
        for malformed in
            [format!("[{text}]"), format!(r#"{{"EXPLAIN":{text}}}"#), text.replace(r#""postgres""#, "false")]
        {
            let error = parser.parse(&malformed, None, |step, _| panic!("unexpected {step:?}")).unwrap_err();
            assert!(matches!(error, PlanReadError::Invalid(_)));
        }
    }

    #[test]
    fn portable_members_refuse_identically_before_membership_and_codec() {
        let full = culprit_portable_roster::builtin_roster();
        let excluded = culprit_portable_roster::builtin_subset(&[ids::SQLITE]).unwrap();
        let owner = full.require(&ids::POSTGRES).unwrap();
        let plan = crate::parse_fixture_plan(POSTGRES_PLAN).unwrap();
        let wire = serde_json::to_string(&plan).unwrap();
        let mut missing_id = serde_json::to_value(&plan).unwrap();
        missing_id["root"].as_object_mut().unwrap().remove("id");
        for (case, input) in [
            ("node operator", wire.replace("\"op\":\"Seq Scan\"", "\"op\":17")),
            ("required node id", missing_id.to_string()),
            ("kind tag", wire.replace("\"kind\":\"estimated\"", "\"kind\":\"invalid\"")),
            ("repeated member", wire.replace("\"id\":0", "\"id\":0,\"id\":1")),
            ("root shape", wire.replace("\"root\":{", "\"root\":null,\"unused\":{")),
        ] {
            assert_ne!(input, wire, "{case}");
            let expected = crate::parse_fixture_plan(&input).unwrap_err();
            let expected = serde_json::to_value(expected).unwrap();
            let mut wire_error = None;
            for (roster, codecs) in [(&full, BUILTIN_PLAN_FORMATS), (&excluded, BUILTIN_PLAN_FORMATS), (&full, &[][..])]
            {
                let reader = PlanRoster::new(roster, codecs);
                let error = reader.parse_retained(&input, owner, |step, _| panic!("entered {step:?}")).unwrap_err();
                assert!(matches!(error, PlanReadError::Invalid(_)), "{case}: {error:?}");
                assert_eq!(serde_json::to_value(error.into_error()).unwrap(), expected, "{case}");
                let error = reader.decode_portable(&input, |step, _| panic!("entered {step:?}")).unwrap_err();
                assert!(matches!(error, PlanReadError::Invalid(_)), "{case}: {error:?}");
                let error = serde_json::to_value(error.into_error()).unwrap();
                assert_eq!(wire_error.get_or_insert_with(|| error.clone()), &error, "{case}");
            }
        }
    }

    #[test]
    fn portable_plan_refuses_foreign_type_schema_before_its_decoder() {
        use culprit_core::telemetry::{MssqlCurrentTypeSchema, MssqlCurrentTypeSchemaStatus};

        let plan = crate::parse_fixture_plan(POSTGRES_PLAN).unwrap();
        let mut wire = serde_json::to_value(&plan).unwrap();
        let schema = MssqlCurrentTypeSchema::unavailable(
            "2026-11-19T12:00:00Z".into(),
            MssqlCurrentTypeSchemaStatus::Restricted,
        );
        wire["native"] = serde_json::json!({"engine": "mssql", "facts": {"current_type_schema": schema}});
        for engine in [ids::SQLITE, ids::POSTGRES] {
            wire["engine"] = engine.as_str().into();
            let valid = wire.to_string();
            let mut invalid = wire.clone();
            invalid["native"]["facts"]["current_type_schema"]["observed_at"] = "invalid-clock".into();
            for roster in [
                culprit_portable_roster::builtin_roster(),
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&engine)).unwrap(),
            ] {
                let parser = PlanRoster::new(&roster, BUILTIN_PLAN_FORMATS);
                let owner = roster.require(&engine).unwrap();
                for text in [&valid, &invalid.to_string()] {
                    let error =
                        parser.parse_retained(text, owner, |step, _| panic!("unexpected {step:?}")).unwrap_err();
                    assert!(matches!(error, PlanReadError::Refused(EngineRefusal::InvalidSource)), "{error:?}");
                }
            }
        }
        let full = culprit_portable_roster::builtin_roster();
        let parser = PlanRoster::new(&full, BUILTIN_PLAN_FORMATS);
        wire["engine"] = "mssql".into();
        let text = wire.to_string();
        let accepted = parser.parse(&text, None, |_, _| {}).unwrap();
        assert!(crate::view::plan_type_schema_in(parser.open(&accepted).unwrap()).is_some());
    }
    #[test]
    fn portable_decoder_refuses_foreign_page_server_io_without_validating_the_counter() {
        let plan = crate::parse_fixture_plan(POSTGRES_PLAN).unwrap();
        let mut wire = serde_json::to_value(plan).unwrap();
        wire["root"]["id"] = 74.into();
        let node = wire["root"]["id"].as_u64().unwrap().to_string();
        let facts = serde_json::json!({
            "threads_observed": 1, "reads": "2", "read_aheads": "0", "lob_reads": "0", "lob_read_aheads": "0", "issues": []
        });
        for parser_roster in [
            culprit_portable_roster::builtin_roster(),
            culprit_portable_roster::builtin_subset(&[ids::POSTGRES]).unwrap(),
        ] {
            let parser = PlanRoster::new(&parser_roster, BUILTIN_PLAN_FORMATS);
            for payload in [facts.clone(), serde_json::json!({"threads_observed": 0, "reads":"private-counter"})] {
                wire["native"] =
                    serde_json::json!({"engine": "mssql", "facts": {"page_server_io": {(&node): payload}}});
                let text = wire.to_string();
                let owner = parser_roster.require(&ids::POSTGRES).unwrap();
                for error in [
                    parser.parse(&text, None, |step, _| panic!("entered {step:?}")).unwrap_err(),
                    parser.parse_retained(&text, owner, |step, _| panic!("entered {step:?}")).unwrap_err(),
                    parser.decode_portable(&text, |step, _| panic!("entered {step:?}")).unwrap_err(),
                ] {
                    assert!(matches!(error, PlanReadError::Refused(EngineRefusal::InvalidSource)));
                }
            }
        }
        let roster = culprit_portable_roster::builtin_subset(&[ids::MSSQL]).unwrap();
        let parser = PlanRoster::new(&roster, BUILTIN_PLAN_FORMATS);
        wire["engine"] = "mssql".into();
        wire["native"] = serde_json::json!({"engine": "mssql", "facts": {"page_server_io": {(&node): facts}}});
        let mut observed = Vec::new();
        let plan =
            parser.decode_portable(&wire.to_string(), |step, policy| observed.push((step, policy.id()))).unwrap();
        assert_eq!(observed, [(PlanReadStep::Codec, ids::MSSQL)]);
        assert_eq!(plan.root.id, 74);
        assert!(plan.mssql_facts().unwrap().page_server_io.contains_key(&74));

        let imported = parser.parse(&wire.to_string(), None, |_, _| {}).unwrap();
        assert_eq!(imported.root.id, 0);
        let facts = imported.mssql_facts().unwrap();
        assert_eq!(facts.page_server_io.keys().copied().collect::<Vec<_>>(), [0]);
    }

    #[test]
    fn portable_decoder_refuses_foreign_facts_that_typed_normalization_would_clear() {
        let plan = crate::parse_fixture_plan(POSTGRES_PLAN).unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let parser = PlanRoster::new(&roster, BUILTIN_PLAN_FORMATS);
        let source = serde_json::to_value(plan).unwrap();
        for (parent, field, invalid) in [
            (
                "/facts",
                "memory_grant_feedback",
                serde_json::json!({
                    "state": "unrecognized", "previous_grant_kb": "not-a-count",
                    "runtime_observed": false, "issues": []
                }),
            ),
            (
                "/root/facts",
                "relational_input",
                serde_json::json!({
                    "kind": "table-valued-parameter", "provenance": "unresolved"
                }),
            ),
        ] {
            let mut wire = source.clone();
            wire.pointer_mut(parent).unwrap()[field] = invalid;
            let text = wire.to_string();
            let decoded_without_admission: culprit_core::Plan = serde_json::from_str(&text).unwrap();
            assert!(
                serde_json::to_value(&decoded_without_admission)
                    .unwrap()
                    .pointer(&format!("{parent}/{field}"))
                    .is_none()
            );
            let error = parser.decode_portable(&text, |step, _| panic!("entered {step:?}")).unwrap_err();
            assert!(matches!(error, PlanReadError::Refused(EngineRefusal::InvalidSource)));
        }
    }

    #[test]
    fn detected_codec_cannot_return_a_different_admitted_owner() {
        let plan = crate::parse_fixture_plan(POSTGRES_PLAN).unwrap();
        let roster = culprit_portable_roster::builtin_roster();
        let policy = roster.require(&ids::SQLITE).unwrap().plan_policy();
        let error = crate::require_codec_owner(&plan, policy).unwrap_err();
        assert_eq!(error.message, culprit_core::t!("engine.plans.source_engine_mismatch"));
    }
}
