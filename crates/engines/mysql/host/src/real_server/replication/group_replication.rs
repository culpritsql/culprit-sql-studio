//! Read-only Group Replication acceptance. Setup and cleanup belong to the nonce-owned supervisor.

use culprit_mysql_knowledge::{
    capture_dataset::MysqlCaptureDataset as MysqlDataset,
    group_replication::{MYSQL_GROUP_MEMBERS_SOURCE, MYSQL_GROUP_STATISTICS_SOURCE, MysqlGroupReplicationPoint},
    replication_trends::ReplicationCaptureScope,
};

use super::*;
use culprit_protocol::{CollectionStatus, CollectionTarget};
use std::collections::BTreeSet;

#[tokio::test]
#[ignore = "requires nonce-owned MySQL with an active Group Replication group and exact expected member UUIDs; supervisor owns setup"]
async fn owned_group_replication_factory_outbox_preserves_real_member_roles_and_native_transaction_statistics() {
    let server = OwnedServer::open();
    let context = support::group_replication_witness(&server.specification, &server.owner)
        .await
        .expect("original owned member and group context");
    let expected_group =
        std::env::var("CULPRIT_MYSQL_GROUP_REPLICATION_GROUP_ID").expect("owned group UUID").to_ascii_lowercase();
    assert_eq!(context.metadata.group_id.as_deref(), Some(expected_group.as_str()));
    assert!(
        context.metadata.available(MYSQL_GROUP_MEMBERS_SOURCE)
            && context.metadata.available(MYSQL_GROUP_STATISTICS_SOURCE),
        "positive native component required, unsupported is not a pass"
    );
    let expected_members = std::env::var("CULPRIT_MYSQL_GROUP_REPLICATION_MEMBER_IDS")
        .expect("exact owned group member UUIDs")
        .split(',')
        .map(|id| {
            culprit_mysql_knowledge::instance::resource(culprit_mysql_knowledge::reads::Flavor::Mysql, id)
                .unwrap()
                .native
                .id
        })
        .collect::<BTreeSet<_>>();
    assert!(!expected_members.is_empty() && expected_members.contains(&context.member.native.id));
    let mut captures = OwnedCaptures::new().unwrap();
    let capture =
        capture(&server, &mut captures, MysqlDataset::GroupReplication, &context, "owned-group-replication").await;
    assert_eq!(capture.manifest.status, CollectionStatus::Complete);
    let source = capture.manifest.description.as_ref().unwrap();
    assert_eq!(source.target, CollectionTarget::Shared(context.member.clone()));
    let (scope, retained_context) = recorded(source).unwrap();
    assert!(retained_context.has_qualified_local_owner());
    assert_eq!(retained_context.database_writable, None);
    let snapshot = source.observation.snapshot().unwrap();
    assert!(snapshot.sources.iter().all(|source| source.state == culprit_model::coverage::SourceState::Collected));
    let mut members = BTreeSet::new();
    let mut statistics = BTreeSet::new();
    for record in &capture.records {
        let TelemetryRecord::Operational(row) = &record.record else { panic!("native operational point") };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
            culprit_mysql_knowledge::facts::MysqlFact::MysqlGroupReplication(point),
        )) = &row.body
        else {
            panic!("native group point")
        };
        assert!(scope.accepts_group_point(&retained_context, point));
        assert_eq!(point.group_id(), expected_group);
        match point.as_ref() {
            MysqlGroupReplicationPoint::Member(member) => {
                assert_eq!(member.state, "ONLINE");
                assert!(matches!(member.role.as_deref(), Some("PRIMARY" | "SECONDARY")));
                assert!(member.address.as_deref().is_some_and(|address| address.contains(':')), "{:?}", member.address);
                members.insert(member.member_id.clone());
            }
            MysqlGroupReplicationPoint::Statistics(stats) => {
                assert!(stats.view_id.is_some());
                assert!(stats.checked.is_some());
                assert!(stats.conflicts.is_some());
                assert!(stats.certification_queue.is_some());
                assert!(stats.applier_queue.is_some());
                statistics.insert(stats.member_id.clone());
            }
        }
    }
    assert_eq!(members, expected_members);
    assert_eq!(statistics, expected_members);
    assert_eq!(snapshot.records, capture.records.len() as u32);
    assert!(capture.manifest.source_queries <= 23);
    assert_eq!(
        crate::recipe_catalog().into_iter().find(|recipe| recipe.id == "mysql.group-replication").unwrap().admission,
        RecipeAdmission::Unqualified
    );
    eprintln!(
        "owned Group Replication acceptance: members={} statistics={} source_queries={}; native source cost remains unqualified",
        members.len(),
        statistics.len(),
        capture.manifest.source_queries
    );
}
#[tokio::test]
#[ignore = "requires the existing nonce-owned plain MySQL fixture without an installed/configured Group Replication group"]
async fn owned_plain_mysql_preserves_qualified_unavailable_group_sources_instead_of_healthy_empty() {
    let server = OwnedServer::open();
    let context = support::group_replication_witness(&server.specification, &server.owner)
        .await
        .expect("original owned member and group context");
    assert!(
        !context.metadata.available(MYSQL_GROUP_MEMBERS_SOURCE),
        "requires a genuine absent or unconfigured native feature"
    );
    let mut captures = OwnedCaptures::new().unwrap();
    let capture =
        capture(&server, &mut captures, MysqlDataset::GroupReplication, &context, "owned-group-replication").await;
    assert_eq!(capture.manifest.status, CollectionStatus::Complete);
    let source = capture.manifest.description.as_ref().unwrap();
    assert!(matches!(recorded(source), Some((ReplicationCaptureScope::Group(..), _))));
    assert!(capture.records.is_empty());
    let snapshot = source.observation.snapshot().unwrap();
    assert!(
        snapshot
            .sources
            .iter()
            .all(|source| source.state == culprit_model::coverage::SourceState::Unavailable && !source.complete_scope)
    );
    assert!(capture.manifest.source_queries <= 23);
}
