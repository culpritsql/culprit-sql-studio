//! The elastic pool member a reader is connected to.
use super::{
    MssqlPoolCurrentAuthority, MssqlPoolCurrentPoint, MssqlPoolNativeAuthority, MssqlPoolNativeLimitation,
    MssqlPoolNativeMember, MssqlPoolNativeScope,
};
use crate::resources::pool::MSSQL_POOL_OPERATIONAL_SOURCES;
use crate::row::{NativeRow, Val};
use culprit_model::{
    ErrorCode, NativeIdentity, SharedResourceIdentity, SharedResourceKind, coverage::StateSourceCoverage,
};
use culprit_protocol::{DatasetFields, StateSnapshotDescription};

pub fn identity_row() -> NativeRow {
    NativeRow::of(&[
        ("server_name", Val::Text("fixture-server".into())),
        ("database_name", Val::Text("fixture-db".into())),
        ("elastic_pool_visibility", Val::Int(0)),
        ("pool_name", Val::Text("fixture-pool".into())),
        ("incarnation", Val::Text("logical-member".into())),
        ("physical_incarnation", Val::Text("physical-member".into())),
        ("updateability", Val::Text("READ_WRITE".into())),
        ("cpu_limit", Val::Float(4.0)),
        ("dtu_limit", Val::Null),
        ("observed_at", Val::Text("2020-01-01T06:02:00Z".into())),
    ])
}

/// Two looks at the same member of a pool, at the beginning and at the end of a read.
pub fn authority(from: &str, until: &str) -> MssqlPoolCurrentAuthority {
    let point = |at: &str| MssqlPoolCurrentPoint {
        pool: SharedResourceIdentity {
            engine: crate::ID,
            kind: SharedResourceKind::Pool,
            namespace: NativeIdentity::new("server").qualified("kind", "azure-sql-logical-server"),
            native: NativeIdentity::new("pool"),
        },
        member: NativeIdentity::new("server")
            .qualified("logical_database_guid", "11111111-1111-1111-1111-111111111111")
            .qualified("physical_database_guid", "22222222-2222-2222-2222-222222222222"),
        database_id: 5,
        database_name: "shop".into(),
        engine_edition: 5,
        native_tier: Some("General Purpose".into()),
        server_performance_state: Some(true),
        database_writable: true,
        observed_at: at.into(),
    };
    MssqlPoolCurrentAuthority { before: point(from), after: point(until), native: None, process: None }
}

/// The same looks around a read of the pool's process. Without `start` the login may not see the process.
pub fn of_process(from: &str, until: &str, start: Option<&str>) -> MssqlPoolCurrentAuthority {
    let mut authority = authority(from, until);
    let before = match start {
        Some(start) => MssqlPoolNativeScope::Observed {
            process_epoch: culprit_model::plan::digest(start.as_bytes()),
            anchor_replica_id: None,
            members: vec![MssqlPoolNativeMember {
                database_id: authority.before.database_id,
                database_name: authority.before.database_name.clone(),
                identity: authority.before.member.clone(),
                workload_group_id: 3,
            }],
        },
        None => {
            authority.before.server_performance_state = Some(false);
            authority.after.server_performance_state = Some(false);
            MssqlPoolNativeScope::Unavailable { reason: MssqlPoolNativeLimitation::VisibilityUnavailable }
        }
    };
    authority.native = Some(Box::new(MssqlPoolNativeAuthority { after: before.key().expect("a small scope"), before }));
    assert!(authority.is_valid());
    authority
}

/// The poll of a pool that could read only this one of its sources.
pub fn poll_of<D>(
    pool: &MssqlPoolCurrentAuthority,
    source: &str,
    records: u32,
    is_all: bool,
) -> StateSnapshotDescription<DatasetFields<D>> {
    let others = MSSQL_POOL_OPERATIONAL_SOURCES.iter().filter(|other| **other != source);
    let unread = others.map(|other| StateSourceCoverage::unavailable((*other).into(), ErrorCode::Unsupported, None));
    StateSnapshotDescription {
        dataset: DatasetFields::Operational,
        observed_from: pool.before.observed_at.clone(),
        observed_until: pool.after.observed_at.clone(),
        records,
        sources: std::iter::once(StateSourceCoverage::observed(source.into(), records, is_all)).chain(unread).collect(),
    }
}
