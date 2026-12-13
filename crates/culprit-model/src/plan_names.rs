//! Decoded identifier components and portable plan decisions.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::{Error, Result, t};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(rename_all = "kebab-case")]
pub enum PlanRelationKind {
    Table,
    IndexedView,
}

/// One decoded component. Delimiters in its value are literal characters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(try_from = "String", into = "String")]
#[ts(type = "string")]
pub struct SqlIdent(String);

impl SqlIdent {
    pub fn new(decoded: impl Into<String>) -> Result<Self> {
        decoded.into().try_into()
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for SqlIdent {
    type Error = Error;

    fn try_from(decoded: String) -> Result<Self> {
        const MAX_IDENTIFIER_BYTES: usize = 1024;
        if decoded.is_empty() || decoded.len() > MAX_IDENTIFIER_BYTES || decoded.chars().any(char::is_control) {
            return Err(invalid_source());
        }
        Ok(Self(decoded))
    }
}

impl From<SqlIdent> for String {
    fn from(identifier: SqlIdent) -> Self {
        identifier.0
    }
}

impl std::fmt::Display for SqlIdent {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(deny_unknown_fields)]
pub struct PlanRelationName {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub catalog: Option<SqlIdent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub schema: Option<SqlIdent>,
    pub relation: SqlIdent,
}

impl PlanRelationName {
    /// Preserve the original position of every part, including a catalog that disclosure masks.
    pub fn qualified_parts(&self) -> Option<Vec<&str>> {
        let schema = self.schema.as_ref()?.as_str();
        let table = self.relation.as_str();
        Some(match &self.catalog {
            Some(catalog) => vec![catalog.as_str(), schema, table],
            None => vec![schema, table],
        })
    }
}

/// A parsed conversion operand and the relation identified by its original components.
/// The short label is for display only. A withheld prefix cannot authorize a catalog match.
pub struct PlanColumnReference {
    pub label: String,
    pub column: SqlIdent,
    pub relation: Option<PlanRelationName>,
    withheld_prefix: bool,
}

impl PlanColumnReference {
    pub fn resolve(plan: &crate::plan::PortablePlan, operand: &str, parts: &[String]) -> Option<Self> {
        let (column, qualifiers) = parts.split_last()?;
        let label = match qualifiers.last() {
            Some(table) => format!("{table}.{column}"),
            None => column.clone(),
        };
        let relation = match qualifiers {
            [catalog, schema, table] => Some(PlanRelationName {
                catalog: Some(SqlIdent::new(catalog.as_str()).ok()?),
                schema: Some(SqlIdent::new(schema.as_str()).ok()?),
                relation: SqlIdent::new(table.as_str()).ok()?,
            }),
            [schema, table] => Some(PlanRelationName {
                catalog: None,
                schema: Some(SqlIdent::new(schema.as_str()).ok()?),
                relation: SqlIdent::new(table.as_str()).ok()?,
            }),
            [table] => Self::resolve_alias(plan, table),
            _ => None,
        };
        Some(Self {
            label,
            column: SqlIdent::new(column.as_str()).ok()?,
            relation,
            withheld_prefix: operand.trim_start().starts_with("…."),
        })
    }

    fn resolve_alias(plan: &crate::plan::PortablePlan, table: &str) -> Option<PlanRelationName> {
        let mut aliases = plan
            .nodes()
            .into_iter()
            .filter(|node| node.names.alias.as_ref().is_some_and(|alias| alias.as_str().eq_ignore_ascii_case(table)));
        let Some(first) = aliases.next() else {
            return Some(PlanRelationName { catalog: None, schema: None, relation: SqlIdent::new(table).ok()? });
        };
        let relation = first.names.relation.as_ref()?;
        aliases.all(|node| node.names.relation.as_ref() == Some(relation)).then(|| relation.clone())
    }

    pub fn catalog_relation(&self) -> Option<&PlanRelationName> {
        self.relation.as_ref().filter(|_| !self.withheld_prefix)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(deny_unknown_fields)]
pub struct PlanNodeNames {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub relation: Option<PlanRelationName>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub index: Option<SqlIdent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub alias: Option<SqlIdent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub partition_parent: Option<PlanRelationName>,
}

impl PlanNodeNames {
    /// A shared spelling or index label cannot bind two plan steps. Both must identify
    /// the same native relation, including the alias when a query uses one.
    pub fn same_relation_binding(&self, other: &Self) -> bool {
        self.relation.is_some()
            && self.relation == other.relation
            && self.partition_parent == other.partition_parent
            && self.alias == other.alias
    }

    pub fn is_empty(&self) -> bool {
        self.relation.is_none() && self.index.is_none() && self.alias.is_none() && self.partition_parent.is_none()
    }
}

/// A saved rule key for presentation. The registry owns executable rule decisions.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(try_from = "String", into = "String")]
#[ts(rename = "PlanRule", type = "PlanRule")]
pub struct PlanRuleId(Cow<'static, str>);

impl PlanRuleId {
    pub fn parse(value: &str) -> Result<Self> {
        value.to_owned().try_into()
    }

    pub const fn from_static(value: &'static str) -> Self {
        assert!(valid_rule(value), "invalid static plan rule ID");
        Self(Cow::Borrowed(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for PlanRuleId {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        if !valid_rule(&value) {
            return Err(invalid_source());
        }
        Ok(Self(Cow::Owned(value)))
    }
}

impl From<PlanRuleId> for String {
    fn from(rule: PlanRuleId) -> Self {
        rule.0.into_owned()
    }
}

impl std::fmt::Display for PlanRuleId {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

const fn valid_rule(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 || !bytes[0].is_ascii_lowercase() {
        return false;
    }
    let mut index = 1;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'-' {
            if index + 1 == bytes.len() || bytes[index - 1] == b'-' {
                return false;
            }
        } else if !byte.is_ascii_lowercase() && !byte.is_ascii_digit() {
            return false;
        }
        index += 1;
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PortablePlanRule {
    DeepPagination,
    CrossTableOr,
    ScanFilter,
    NonSargable,
    LeadingWildcard,
    NotIn,
    ParallelSkew,
    Spill,
    Misestimate,
    RelationalInputAccess,
    ParameterContext,
    NestedLoops,
    BigSort,
    NoJoinPredicate,
    SlowCompile,
    CorrelatedSubquery,
}

impl PortablePlanRule {
    pub const fn id(self) -> PlanRuleId {
        PlanRuleId::from_static(match self {
            Self::DeepPagination => "deep-pagination",
            Self::CrossTableOr => "cross-table-or",
            Self::ScanFilter => "scan-filter",
            Self::NonSargable => "non-sargable",
            Self::LeadingWildcard => "leading-wildcard",
            Self::NotIn => "not-in",
            Self::ParallelSkew => "parallel-skew",
            Self::Spill => "spill",
            Self::Misestimate => "misestimate",
            Self::RelationalInputAccess => "relational-input-access",
            Self::ParameterContext => "parameter-context",
            Self::NestedLoops => "nested-loops",
            Self::BigSort => "big-sort",
            Self::NoJoinPredicate => "no-join-predicate",
            Self::SlowCompile => "slow-compile",
            Self::CorrelatedSubquery => "correlated-subquery",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(rename_all = "kebab-case")]
pub enum PlanJoinKind {
    Inner,
    Left,
    Right,
    Full,
    Semi,
    Anti,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, TS, crate::EngineOwners)]
#[engine_owners(api = crate)]
#[serde(rename_all = "kebab-case")]
pub enum PlanBitmapOperation {
    And,
    Or,
}

fn invalid_source() -> Error {
    Error::invalid(t!("collection.invalid_source"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoded_sql_names_preserve_delimiters_and_reject_controls_or_empty_parts() {
        for input in ["schema.with.dot", "using", "a\"b"] {
            let name = SqlIdent::new(input).unwrap();
            assert_eq!(name.as_str(), input);
            let encoded = serde_json::to_string(&name).unwrap();
            assert_eq!(serde_json::from_str::<SqlIdent>(&encoded).unwrap(), name);
        }
        assert!(SqlIdent::new("").is_err());
        assert!(SqlIdent::new("nul\0").is_err());
        assert!(SqlIdent::new("a".repeat(1025)).is_err());
    }

    #[test]
    fn rule_keys_are_validated_without_requiring_a_built_in_rule() {
        let id = PlanRuleId::parse("example-rule-2").unwrap();
        assert_eq!(serde_json::to_string(&id).unwrap(), "\"example-rule-2\"");
        for id in ["", "Bad", "-a", "a-", "a--b", "a_b", "2a"] {
            assert!(PlanRuleId::parse(id).is_err(), "{id}");
        }
        assert_eq!(PortablePlanRule::NonSargable.id().as_str(), "non-sargable");
    }
}
