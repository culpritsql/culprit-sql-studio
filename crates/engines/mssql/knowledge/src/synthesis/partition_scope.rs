//! One complete retained SQL Server partition population must contain a coherent, dense native
//! boundary roster per index.
use std::collections::{BTreeMap, BTreeSet};

use crate::catalog::partitions::MssqlPartitionBoundary;
use crate::facts::MssqlFact;

use super::catalog_subjects::local_timestamp;

struct Group {
    descriptor: Vec<u8>,
    fanout: u32,
    boundaries: BTreeSet<Option<u32>>,
}

impl Group {
    fn complete(&self) -> bool {
        if self.fanout == 1 {
            return self.boundaries.len() == 1 && self.boundaries.contains(&None);
        }
        self.boundaries.len() == (self.fanout - 1) as usize
            && self.boundaries.iter().enumerate().all(|(index, boundary)| *boundary == u32::try_from(index + 1).ok())
    }
}

fn function_descriptor(value: &MssqlPartitionBoundary) -> Option<Vec<u8>> {
    let created = local_timestamp(&value.function_created_without_offset)?.to_string();
    let modified = local_timestamp(&value.function_modified_without_offset)?.to_string();
    let function = (value.function_id, &value.function_name, created, modified, value.fanout, value.boundary_on_right);
    let parameter = (
        &value.parameter_type_schema,
        &value.parameter_type,
        value.parameter_system_type_id,
        value.parameter_user_type_id,
        value.parameter_maximum_bytes,
        value.parameter_precision,
        value.parameter_scale,
        &value.parameter_collation,
    );
    serde_json::to_vec(&(function, parameter)).ok()
}

fn descriptor(value: &MssqlPartitionBoundary, function: &[u8]) -> Option<Vec<u8>> {
    let scheme = (value.scheme_id, &value.scheme_name);
    let index = (&value.index_name, value.index_disabled, value.index_hypothetical);
    serde_json::to_vec(&(scheme, function, index)).ok()
}

impl<Request, Source, Row, Session> MssqlFact<Request, Source, Row, Session> {
    pub fn complete_partitions<'a>(rows: impl IntoIterator<Item = Option<&'a Self>>) -> bool
    where
        Self: 'a,
    {
        let mut checker = MssqlPartitionScopeChecker::default();
        for row in rows {
            let Some(Self::MssqlPartitionBoundary(value)) = row else {
                return false;
            };
            if !checker.observe(value) {
                return false;
            }
        }
        checker.is_complete()
    }
}

/// Accumulates retained [`MssqlPartitionBoundary`] rows and checks dense boundary completeness.
#[derive(Default)]
struct MssqlPartitionScopeChecker {
    groups: BTreeMap<(u32, u32, u32, u32, u16), Group>,
    functions: BTreeMap<(u32, u32, u16), Vec<u8>>,
}

impl MssqlPartitionScopeChecker {
    fn observe(&mut self, value: &MssqlPartitionBoundary) -> bool {
        if !value.value_identity_complete() {
            return false;
        }
        let key =
            (value.table.database_id, value.table.object_id, value.index_id, value.function_id, value.parameter_id);
        let Some(function) = function_descriptor(value) else {
            return false;
        };
        let function_key = (value.table.database_id, value.function_id, value.parameter_id);
        if self.functions.insert(function_key, function.clone()).is_some_and(|previous| previous != function) {
            return false;
        }
        let Some(descriptor) = descriptor(value, &function) else {
            return false;
        };
        let group = self.groups.entry(key).or_insert_with(|| Group {
            descriptor: descriptor.clone(),
            fanout: value.fanout,
            boundaries: BTreeSet::new(),
        });
        group.descriptor == descriptor && group.boundaries.insert(value.boundary_id)
    }

    fn is_complete(&self) -> bool {
        self.groups.values().all(Group::complete)
    }
}
