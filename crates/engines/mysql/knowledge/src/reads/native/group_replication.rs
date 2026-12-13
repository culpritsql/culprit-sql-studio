//! One native Group Replication layout/decoder for capture and explicit buffered consumers.
//! These unindexed Performance Schema tables describe the observer's group view, not an application database.
//! LIMIT bounds retained rows, not native enumeration work. No plugin/configuration mutation is issued.
//! https://dev.mysql.com/doc/refman/8.4/en/performance-schema-replication-group-members-table.html
//! https://dev.mysql.com/doc/refman/8.4/en/performance-schema-replication-group-member-stats-table.html
use super::{instance, invalid, one, text};
pub use crate::group_replication::{supported, unsupported};
use crate::reads::session::QueryRead;
use crate::reads::session::Value;
use crate::{
    group_replication::{
        CONTEXT_SQL, MYSQL_GROUP_MAX_MEMBERS, MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint,
        decode_metadata, decode_point,
    },
    operations::{GROUP_LAYOUT, GroupKind, GroupLayout},
};
use culprit_model::{ErrorCode, Result, SourceState, StateSourceCoverage};
use culprit_protocol::CollectionStop;
use std::collections::BTreeSet;

#[cfg(any(test, feature = "native-test-support"))]
const MEMBERS: &str = "replication_group_members";
#[cfg(any(test, feature = "native-test-support"))]
const STATISTICS: &str = "replication_group_member_stats";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout(GroupLayout);
impl Layout {
    async fn read(reader: &mut impl QueryRead) -> Result<Self> {
        let rows = reader.read(GROUP_LAYOUT, vec![], 65).await?;
        if rows.len() > 64 {
            return Err(CollectionStop::RowLimit.error());
        }
        let columns = rows
            .iter()
            .map(|row| Ok((text(row, "table_name")?, text(row, "column_name")?)))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self(GroupLayout::from_columns(columns.iter().map(|(table, column)| (table.as_str(), column.as_str())))?))
    }

    pub fn members(&self) -> bool {
        self.0.members()
    }

    pub fn statistics(&self) -> bool {
        self.0.statistics()
    }

    pub fn query(&self, kind: GroupKind) -> String {
        self.0.query(kind)
    }
}

#[derive(Clone, Debug)]
pub struct Context {
    pub instance: instance::Identity,
    pub metadata: MysqlGroupReplicationMetadata,
    pub layout: Layout,
}
impl Context {
    pub fn same_source(&self, other: &Self) -> bool {
        self.instance == other.instance
            && self.layout == other.layout
            && self.metadata.same_configuration(&other.metadata)
    }
    pub fn available(&self, kind: GroupKind) -> bool {
        self.metadata.available(kind.source())
    }
}
pub async fn context(reader: &mut impl QueryRead) -> Result<(Context, String)> {
    let platform = instance::platform(reader).await?;
    if !supported(platform.flavor, &platform.version, platform.performance_schema) {
        return Err(unsupported());
    }
    let configuration = one(reader, CONTEXT_SQL, vec![]).await?;
    let instance = platform.identify(reader, &configuration).await?;
    let layout = Layout::read(reader).await?;
    let metadata = decode_metadata(&configuration, layout.members(), layout.statistics())?;
    let observed_at = metadata.observed_at.clone();
    Ok((Context { instance, metadata, layout }, observed_at))
}

pub struct Observations {
    pub rows: Vec<MysqlGroupReplicationPoint>,
    pub coverage: Vec<StateSourceCoverage>,
}
pub async fn read(reader: &mut impl QueryRead, context: &Context, limit: usize) -> Result<Observations> {
    if limit == 0 || limit > MYSQL_GROUP_MAX_MEMBERS {
        return Err(CollectionStop::RowLimit.error());
    }
    let mut observations = Observations { rows: Vec::new(), coverage: Vec::new() };
    for kind in GroupKind::ALL {
        if !context.available(kind) {
            observations.coverage.push(unavailable(kind, ErrorCode::Unsupported));
            continue;
        }
        let result = reader.read(&context.layout.query(kind), vec![Value::UInt((limit + 1) as u64)], limit + 1).await;
        let mut rows = match result {
            Ok(rows) => rows,
            Err(error) if error.code == ErrorCode::PermissionDenied && error.detail.is_none() => {
                observations.coverage.push(unavailable(kind, error.code));
                continue;
            }
            Err(error) => return Err(error),
        };
        let complete = rows.len() <= limit;
        rows.truncate(limit);
        let mut keys = BTreeSet::new();
        let mut decoded = Vec::new();
        for row in rows {
            let point =
                decode_point(kind, &row, context.metadata.group_id.as_deref(), &context.instance.resource.native.id)?;
            if point.source() != kind.source() || !keys.insert(point.key()?) {
                return Err(invalid());
            }
            decoded.push(point);
        }
        let mut coverage = StateSourceCoverage::observed(kind.source().into(), decoded.len() as u32, complete);
        if !complete {
            coverage.stopped = Some(CollectionStop::RowLimit);
        }
        observations.coverage.push(coverage);
        observations.rows.extend(decoded);
    }
    Ok(observations)
}
fn unavailable(kind: GroupKind, error: ErrorCode) -> StateSourceCoverage {
    StateSourceCoverage {
        source: kind.source().into(),
        state: SourceState::Unavailable,
        records: 0,
        complete_scope: false,
        error_code: Some(error),
        stopped: None,
    }
}
#[cfg(any(test, feature = "native-test-support"))]
pub mod tests;
