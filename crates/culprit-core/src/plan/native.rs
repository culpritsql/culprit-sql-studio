//! A plan's single native attachment. Node facts are keyed within its checked tree.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Deserializer, Serialize, de};
use ts_rs::TS;

use crate::{
    EngineId, PlanPageServerIo, engine_ids as ids,
    signals::DocdbMetrics,
    telemetry::{ClickHouseOperatorShape, MssqlCurrentTypeSchema},
};

#[derive(Clone, Debug, Serialize, Deserialize, TS, crate::EngineOwners)]
#[serde(tag = "engine", content = "facts", rename_all = "lowercase", deny_unknown_fields)]
pub enum AnyNativePlan {
    Mssql(MssqlPlanFacts),
    Yugabyte(YugabytePlanFacts),
    ClickHouse(ClickHousePlanFacts),
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, TS, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(fixed = ids::MSSQL)]
pub struct MssqlPlanFacts {
    /// Type metadata from the current catalog at its own clock, independent of plan compilation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub current_type_schema: Option<Box<MssqlCurrentTypeSchema>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty", deserialize_with = "decode_node_map")]
    #[ts(as = "Option<BTreeMap<String, PlanPageServerIo>>", optional)]
    pub page_server_io: BTreeMap<u32, PlanPageServerIo>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, TS, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(fixed = ids::YUGABYTE)]
pub struct YugabytePlanFacts {
    /// Measurements for the entire execution, distinct from operator measurements per loop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub docdb: Option<DocdbMetrics>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty", deserialize_with = "decode_node_map")]
    #[ts(as = "Option<BTreeMap<String, DocdbMetrics>>", optional)]
    pub nodes: BTreeMap<u32, DocdbMetrics>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, TS, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(fixed = ids::CLICKHOUSE)]
pub struct ClickHousePlanFacts {
    /// Only an owner-qualified recorded graph supplies a shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub operator_shape: Option<ClickHouseOperatorShape>,
}

impl AnyNativePlan {
    pub fn owner(&self) -> &'static EngineId {
        match self {
            Self::Mssql(_) => &ids::MSSQL,
            Self::Yugabyte(_) => &ids::YUGABYTE,
            Self::ClickHouse(_) => &ids::CLICKHOUSE,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        match self {
            Self::Mssql(facts) => facts.current_type_schema.is_none() && facts.page_server_io.is_empty(),
            Self::Yugabyte(facts) => facts.docdb.is_none() && facts.nodes.is_empty(),
            Self::ClickHouse(facts) => facts.operator_shape.is_none(),
        }
    }

    pub(super) fn valid_for(&self, owner: &EngineId, nodes: &BTreeSet<u32>) -> bool {
        self.owner() == owner
            && !self.is_empty()
            && match self {
                Self::Mssql(facts) => {
                    facts.current_type_schema.as_ref().is_none_or(|schema| schema.is_valid())
                        && facts.page_server_io.iter().all(|(id, io)| nodes.contains(id) && io.is_valid())
                }
                Self::Yugabyte(facts) => facts.nodes.keys().all(|id| nodes.contains(id)),
                Self::ClickHouse(facts) => facts.operator_shape.as_ref().is_some_and(ClickHouseOperatorShape::is_valid),
            }
    }

    pub(super) fn rekey(&mut self, old_to_new: &BTreeMap<u32, u32>, graph_preserved: bool) {
        fn rekey<T>(nodes: &mut BTreeMap<u32, T>, old_to_new: &BTreeMap<u32, u32>) {
            *nodes = std::mem::take(nodes)
                .into_iter()
                .filter_map(|(id, value)| Some((*old_to_new.get(&id)?, value)))
                .collect();
        }
        match self {
            Self::Mssql(facts) => rekey(&mut facts.page_server_io, old_to_new),
            Self::Yugabyte(facts) => rekey(&mut facts.nodes, old_to_new),
            Self::ClickHouse(facts) if !graph_preserved => facts.operator_shape = None,
            Self::ClickHouse(_) => {}
        }
    }
}

pub(super) fn decode_node_map<'de, D: Deserializer<'de>, V: Deserialize<'de>>(
    input: D,
) -> Result<BTreeMap<u32, V>, D::Error> {
    struct Nodes<V>(std::marker::PhantomData<V>);
    impl<'de, V: Deserialize<'de>> de::Visitor<'de> for Nodes<V> {
        type Value = BTreeMap<u32, V>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a map of unique decimal operator IDs")
        }

        fn visit_map<A: de::MapAccess<'de>>(self, mut source: A) -> Result<Self::Value, A::Error> {
            let mut entries = BTreeMap::new();
            while let Some(key) = source.next_key::<String>()? {
                let id = key
                    .parse::<u32>()
                    .ok()
                    .filter(|id| id.to_string() == key)
                    .ok_or_else(|| de::Error::custom("invalid native operator ID"))?;
                match entries.entry(id) {
                    std::collections::btree_map::Entry::Vacant(slot) => {
                        slot.insert(source.next_value()?);
                    }
                    std::collections::btree_map::Entry::Occupied(_) => {
                        return Err(de::Error::custom("duplicate native operator ID"));
                    }
                }
            }
            Ok(entries)
        }
    }
    input.deserialize_map(Nodes(std::marker::PhantomData))
}
