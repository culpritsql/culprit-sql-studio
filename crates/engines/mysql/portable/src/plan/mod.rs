//! MySQL and MariaDB native plan and deadlock registrations.
use culprit_model::plan::{
    Claim, CodecRegistration, DeadlockRegistration, NoNativePlanFacts, PlanContributions, Probe,
};
use culprit_model::{Result, catalog_key};

#[cfg(all(test, feature = "plan-codecs"))]
mod access_tests;
#[cfg(feature = "plan-codecs")]
pub mod deadlocks;
#[cfg(feature = "plan-codecs")]
mod decode;
#[cfg(feature = "plan-codecs")]
mod hooks;
#[cfg(feature = "plan-codecs")]
mod json;
mod json_members;
#[cfg(feature = "plan-codecs")]
mod plan_maria;
pub mod portable_facts;
pub(crate) mod redaction;
mod shape;
#[cfg(all(test, feature = "plan-codecs"))]
mod temporary_tests;
#[cfg(feature = "plan-codecs")]
mod tree;
mod tree_shape;
#[cfg(feature = "plan-codecs")]
mod v2;

#[cfg(feature = "plan-codecs")]
pub use json::parse_in as parse_json_in;
pub use portable_facts::claim_portable_plan;
pub use shape::is_mariadb;
#[cfg(feature = "plan-codecs")]
pub use tree::parse as parse_tree;

pub type OwnerFacts = NoNativePlanFacts;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MysqlPlanRule {
    JoinBuffer,
    TemporarySort,
    IndexIgnored,
}

impl MysqlPlanRule {
    pub const fn id(self) -> culprit_model::PlanRuleId {
        culprit_model::PlanRuleId::from_static(match self {
            Self::JoinBuffer => "join-buffer",
            Self::TemporarySort => "temp-table-sort",
            Self::IndexIgnored => "index-ignored",
        })
    }
}

pub const CODEC_MYSQL_JSON: CodecRegistration<OwnerFacts> = CodecRegistration {
    requires_statement_binding: false,
    tag: "mysql-json",
    label: catalog_key!("engine.plans.format.mysql_json"),
    priority: 5,
    detect: detect_json,
    preflight: preflight_json,
    #[cfg(feature = "plan-codecs")]
    codec: Some(&decode::JsonCodec),
    #[cfg(not(feature = "plan-codecs"))]
    codec: None,
};

pub const CODEC_MYSQL_TREE: CodecRegistration<OwnerFacts> = CodecRegistration {
    requires_statement_binding: false,
    tag: "mysql-tree",
    label: catalog_key!("engine.plans.format.mysql_tree"),
    priority: 6,
    detect: detect_tree,
    preflight: |probe| tree_shape::require_operator_depth(probe.text),
    #[cfg(feature = "plan-codecs")]
    codec: Some(&decode::TreeCodec),
    #[cfg(not(feature = "plan-codecs"))]
    codec: None,
};

pub const DEADLOCK_INNODB_STATUS: DeadlockRegistration = DeadlockRegistration {
    tag: "innodb-status",
    priority: 1,
    detect: detect_innodb,
    #[cfg(feature = "plan-codecs")]
    codec: Some(&deadlocks::InnodbStatus),
    #[cfg(not(feature = "plan-codecs"))]
    codec: None,
};

#[cfg(feature = "plan-codecs")]
pub const PLAN_HOOKS: Option<&'static PlanContributions<OwnerFacts>> = Some(&hooks::CONTRIBUTIONS);
#[cfg(not(feature = "plan-codecs"))]
pub const PLAN_HOOKS: Option<&'static PlanContributions<OwnerFacts>> = None;

fn detect_json(probe: &Probe<'_>) -> Result<Claim> {
    let Some(value) = probe.json() else { return Ok(Claim::NoMatch) };
    let (document, value) = (shape::first_document(value.as_value()), shape::first_plan(value.as_value()));
    Ok(
        if value.get("query_block").is_some()
            || value.get("operation").is_some() && value.get("access_type").is_some()
            || document.get(shape::QUERY_PLAN).is_some()
        {
            Claim::Match
        } else {
            Claim::NoMatch
        },
    )
}

fn preflight_json(probe: &Probe<'_>) -> Result<()> {
    if let Some(value) = probe.json() {
        shape::preflight_json(probe.document, probe.positioned, value.as_value())?;
    }
    Ok(())
}

fn detect_tree(probe: &Probe<'_>) -> Result<Claim> {
    Ok(if probe.text.lines().next().is_some_and(|line| line.trim().starts_with("-> ")) {
        Claim::Match
    } else {
        Claim::NoMatch
    })
}

fn detect_innodb(text: &str) -> Claim {
    if text.contains("LATEST DETECTED DEADLOCK") || text.contains("*** (1) TRANSACTION") {
        Claim::Match
    } else {
        Claim::NoMatch
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detectors_claim_both_json_versions_and_tree_independently_of_the_decoder() {
        for (text, registration) in [
            (r#"{"query_block":{"table":{"table_name":"orders"}}}"#, CODEC_MYSQL_JSON),
            (r#"{"operation":"Table scan on orders","access_type":"table"}"#, CODEC_MYSQL_JSON),
            (r#"{"query_plan":{"operation":"Table scan on orders","access_type":"table"}}"#, CODEC_MYSQL_JSON),
            (r#"{"query_plan":{"operation":"<not executable by iterator executor>"}}"#, CODEC_MYSQL_JSON),
            ("-> Table scan on orders  (cost=3 rows=6)", CODEC_MYSQL_TREE),
        ] {
            let probe = Probe::new(text, text, text, text, true).unwrap();
            assert!(matches!((registration.detect)(&probe), Ok(Claim::Match)));
            (registration.preflight)(&probe).unwrap();
            assert_eq!(registration.codec.is_some(), cfg!(feature = "plan-codecs"));
        }
    }

    #[test]
    fn a_document_with_only_one_of_the_two_fields_of_a_step_is_no_plan() {
        for text in [r#"{"operation":"delete","order_no":5}"#, r#"{"access_type":"table"}"#] {
            let probe = Probe::new(text, text, text, text, true).unwrap();
            assert!(matches!((CODEC_MYSQL_JSON.detect)(&probe), Ok(Claim::NoMatch)), "{text}");
        }
    }
}

#[cfg(all(test, feature = "plan-codecs"))]
mod parser_limits;
