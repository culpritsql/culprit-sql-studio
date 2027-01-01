//! One native Group Replication layout/decoder for capture and explicit buffered consumers.
//! These unindexed Performance Schema tables describe the observer's group view, not an application database.
//! LIMIT bounds retained rows, not native enumeration work. No plugin/configuration mutation is issued.
//!
//! Every server in the inventory is asked every five minutes, so this was measured with three members on 8.0.46 and
//! 8.4.11, without load and while 40 sessions wrote. The two statements about the group took less than 0.2 ms of CPU
//! together in all of these cases. A whole read took 16 ms, and 6 ms on a server without a group.
//!
//! https://dev.mysql.com/doc/refman/8.4/en/performance-schema-replication-group-members-table.html
//! https://dev.mysql.com/doc/refman/8.4/en/performance-schema-replication-group-member-stats-table.html
use super::{instance, invalid, one, text};
pub use crate::group_replication::{supported, unsupported};
use crate::reads::{
    ReadRow,
    capture::recipes::rights::INSTRUMENTS,
    session::{QueryRead, Value},
};
use crate::{
    group_replication::{
        CONTEXT_SQL, MYSQL_GROUP_MAX_MEMBERS, MysqlGroupReplicationMetadata, MysqlGroupReplicationPoint,
        decode_metadata, decode_point,
    },
    operations::{GROUP_LAYOUT, GroupKind, GroupLayout},
};
use culprit_model::{
    ErrorCode, Result, SourceFailure, StateSourceCoverage, coverage::SourcePart, error::SourceRefusal,
};
use culprit_protocol::CollectionStop;
use std::collections::BTreeSet;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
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

/// Which server answers and whether it has a group. A server without one, and that's most of them, gets no further
/// question.
pub async fn context(reader: &mut impl QueryRead) -> Result<(Context, String)> {
    let platform = instance::platform(reader).await?;
    if !supported(platform.flavor, &platform.version) {
        return Err(unsupported());
    }
    let configuration = one(reader, CONTEXT_SQL, vec![]).await?;
    let mut metadata = decode_metadata(&configuration)?;
    // Without it the server neither names its group nor lists the members.
    if metadata.has_the_plugin() && !platform.performance_schema {
        return Err(SourceRefusal::switched_off("performance_schema").into_error());
    }
    let instance = platform.identify(reader, &configuration).await?;
    let mut layout = Layout::default();
    if metadata.names_a_group() {
        layout = Layout::read(reader).await?;
        (metadata.members_layout, metadata.statistics_layout) = (layout.members(), layout.statistics());
    }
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
    if !context.metadata.names_a_group() {
        let coverage = GroupKind::ALL.map(|kind| StateSourceCoverage::not_applicable(kind.source().into())).into();
        return Ok(Observations { rows: Vec::new(), coverage });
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
                observations.coverage.push(unavailable(kind, SourceFailure::of(&error, INSTRUMENTS)));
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
        let coverage = StateSourceCoverage::collected(kind.source().into(), decoded.len() as u32)
            .with_part((!complete).then_some(SourcePart::FirstRows { of: None }));
        observations.coverage.push(coverage);
        observations.rows.extend(decoded);
    }
    Ok(observations)
}
fn unavailable(kind: GroupKind, failure: impl Into<SourceFailure>) -> StateSourceCoverage {
    StateSourceCoverage::unavailable(kind.source().into(), failure, None)
}
#[cfg(any(test, feature = "native-test-support"))]
pub mod tests;
