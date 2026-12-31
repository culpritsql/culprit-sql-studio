//! A page of tempdb belongs to the instance. Its identity holds only together with the instance it was read from.
use super::*;
use crate::test_support::page_waits::{bind_target, primary_file_observation, shared_observation, writer};

#[test]
fn shared_identity_bindings_reject_changed_member_epoch_database_or_file_without_claiming_a_native_generation() {
    for change in ["member", "epoch", "database", "file-database", "unknown-member", "wrong-target", "app-scope"] {
        let mut row = shared_observation();
        let target = row.target.as_mut().unwrap();
        let PageTargetScope::SharedResource { context } = &mut target.scope else { panic!() };
        match change {
            "member" => {
                let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut context.partition else {
                    panic!()
                };
                member.native.id = "another-member".into();
                context.target = CollectionTarget::Shared(member.clone());
            }
            "epoch" => {
                let SourcePartition::InstanceLocal { epoch, .. } = &mut context.partition else { panic!() };
                *epoch = Some("another-native-process".into());
            }
            "database" => {
                target.database.qualifiers.insert("native-tempdb-epoch".into(), "recreated-tempdb".into());
            }
            "file-database" => {
                target.file.qualifiers.insert("page_target_database".into(), "wrong-database".into());
            }
            "unknown-member" => {
                context.partition =
                    SourcePartition::InstanceLocal { member: None, epoch: Some("native-process-epoch".into()) }
            }
            "wrong-target" => {
                let CollectionTarget::Shared(resource) = &mut context.target else { panic!() };
                resource.native.id = "other-resource".into();
            }
            "app-scope" => target.scope = PageTargetScope::RequestDatabase,
            _ => unreachable!(),
        }
        assert!(!row.is_valid(), "{change}");
    }
}

#[test]
fn primary_file_identity_requires_each_native_qualifier_even_after_content_rebinding() {
    for key in ["kind", "instance_epoch", "database_created_without_offset", "database_guid", "recovery_fork_guid"] {
        let mut row = primary_file_observation(PageWaitTargetKind::Pfs);
        let target = row.target.as_mut().unwrap();
        target.database.qualifiers.remove(key);
        bind_target(target);
        assert!(!target.is_valid(), "missing database {key}");
    }
    for key in ["kind", "file_type", "file_state"] {
        let mut row = primary_file_observation(PageWaitTargetKind::Pfs);
        let target = row.target.as_mut().unwrap();
        target.file.qualifiers.remove(key);
        bind_target(target);
        assert!(!target.is_valid(), "missing file {key}");
    }
    for change in [
        "database",
        "file",
        "database-kind",
        "file-kind",
        "epoch",
        "created",
        "file-type",
        "file-state",
        "file_guid",
        "create_lsn",
        "drop_lsn",
        "header-database",
        "header-file",
        "header-kind",
        "version",
    ] {
        let mut row = primary_file_observation(PageWaitTargetKind::Pfs);
        let target = row.target.as_mut().unwrap();
        match change {
            "database" => target.database.id = "5".into(),
            "file" => target.file.id = "2".into(),
            "database-kind" => {
                target.database.qualifiers.insert("kind".into(), "ordinary-database".into());
            }
            "file-kind" => {
                target.file.qualifiers.insert("kind".into(), "sql-server-database-file".into());
            }
            "epoch" => {
                target.database.qualifiers.insert("instance_epoch".into(), "another-epoch".into());
            }
            "created" => {
                target
                    .database
                    .qualifiers
                    .insert("database_created_without_offset".into(), "2026-11-13T09:00:00Z".into());
            }
            "file-type" => {
                target.file.qualifiers.insert("file_type".into(), "1".into());
            }
            "file-state" => {
                target.file.qualifiers.insert("file_state".into(), "6".into());
            }
            "file_guid" | "create_lsn" | "drop_lsn" => {
                target.file.qualifiers.insert(change.into(), "native-file-epoch-value".into());
            }
            "header-database" => target.header.database_id = 5,
            "header-file" => target.header.file_id = 2,
            "header-kind" => target.header.page_type = Some(10),
            _ => target.header.header_version = Some(2),
        }
        bind_target(target);
        assert!(!target.is_valid(), "{change}");
    }
}

/// SQL Server shows no GUID for that file, whatever a page in it belongs to.
#[test]
fn every_kind_of_page_in_the_first_file_can_be_a_target() {
    for kind in
        [PageWaitTargetKind::Pfs, PageWaitTargetKind::Gam, PageWaitTargetKind::Sgam, PageWaitTargetKind::IndexLeaf]
    {
        let row = primary_file_observation(kind);
        assert!(row.is_valid(), "{kind:?}");
        let table = row.target.unwrap().object.map(|object| object.name);
        assert_eq!(table.as_deref(), (kind == PageWaitTargetKind::IndexLeaf).then_some("orders"));
    }
    let mut unknown = primary_file_observation(PageWaitTargetKind::Pfs);
    unknown.target.as_mut().unwrap().kind = PageWaitTargetKind::Unclassified;
    assert!(unknown.is_valid());
}

#[test]
fn primary_file_witness_cannot_swap_basis_owner_scope_or_native_clock() {
    for change in [
        "database-basis",
        "file-basis",
        "app-scope",
        "engine",
        "node",
        "epoch",
        "missing-epoch",
        "clock",
        "clock-regression",
    ] {
        let mut row = primary_file_observation(PageWaitTargetKind::Pfs);
        let target = row.target.as_mut().unwrap();
        match change {
            "database-basis" => target.identity_basis = PageTargetIdentityBasis::DatabaseIncarnation,
            "file-basis" => target.identity_basis = PageTargetIdentityBasis::LocalDatabaseFileEpoch,
            "app-scope" => {
                target.scope = PageTargetScope::RequestDatabase;
                target.database.qualifiers.remove("page_target_scope");
                target.file.qualifiers.remove("page_target_scope");
                target.file.qualifiers.remove("page_target_database");
            }
            _ => {
                let PageTargetScope::SharedResource { context } = &mut target.scope else { panic!() };
                match change {
                    "engine" | "node" => {
                        let CollectionTarget::Shared(resource) = &mut context.target else { panic!() };
                        if change == "engine" {
                            resource.engine = culprit_model::EngineId::from_static("postgres");
                        } else {
                            resource.kind = SharedResourceKind::Node;
                        }
                        let SourcePartition::InstanceLocal { member, .. } = &mut context.partition else { panic!() };
                        *member = Some(resource.clone());
                    }
                    "epoch" => {
                        let SourcePartition::InstanceLocal { epoch, .. } = &mut context.partition else { panic!() };
                        *epoch = Some("replacement-process".into());
                    }
                    "missing-epoch" => {
                        let SourcePartition::InstanceLocal { epoch, .. } = &mut context.partition else { panic!() };
                        *epoch = None;
                    }
                    "clock" => context.observed_from = "2026-11-13T10:00:00".into(),
                    _ => context.observed_until = "2026-11-13T09:00:00Z".into(),
                }
            }
        }
        if target.scope.is_valid() {
            bind_target(target);
        }
        assert!(!target.is_valid(), "{change}");
    }
    let mut swapped = shared_observation();
    swapped.target.as_mut().unwrap().identity_basis = PageTargetIdentityBasis::LocalTempdbPrimaryFileEpoch;
    assert!(!swapped.is_valid(), "a GUID-based identity cannot be relabelled as a primary-file witness");
}

#[test]
fn a_page_of_tempdb_belongs_to_the_server_and_the_moment_it_was_read_from() {
    let row = shared_observation();
    let PageTargetScope::SharedResource { context } = &row.target.as_ref().unwrap().scope else { unreachable!() };
    let (from, until) = ("2026-11-13T10:00:00.1Z", "2026-11-13T10:00:00.9Z");
    let fits = |target: &_, partition: &_, from: &str, until: &str| {
        row.fits_capture(target, partition, &ObservationBounds::new(from, until).unwrap())
    };
    assert!(fits(&context.target, &context.partition, from, until));

    let mut target = context.target.clone();
    let CollectionTarget::Shared(resource) = &mut target else { unreachable!() };
    resource.native.id = "another-instance".into();
    assert!(!fits(&target, &context.partition, from, until));
    let mut partition = context.partition.clone();
    let SourcePartition::InstanceLocal { epoch, .. } = &mut partition else { unreachable!() };
    *epoch = Some("another-epoch".into());
    assert!(!fits(&context.target, &partition, from, until));

    assert!(!fits(&context.target, &context.partition, "2026-11-13T10:00:00.15Z", until), "read before the capture");
    assert!(!fits(&context.target, &context.partition, from, "2026-11-13T10:00:00.75Z"), "read after the capture");
}

/// Then only its request says where the page was seen.
#[test]
fn a_page_that_nobody_compared_belongs_to_where_a_poll_saw_its_request() {
    let (mut row, context) = (observation(), writer().1);
    (row.target, row.resolution) = (None, PageWaitResolution::OutsideDatabase);
    let bounds = ObservationBounds::new(&context.observed_from, &context.observed_until).unwrap();
    let fits = |row: &PageWaitObservation, target: &_| row.fits_capture(target, &context.partition, &bounds);
    assert!(fits(&row, &context.target));
    let CollectionTarget::Database(mut another) = context.target.clone() else { unreachable!() };
    another.database = "another".into();
    assert!(!fits(&row, &CollectionTarget::Database(another)));
    row.request.scope = ActivityScopeBasis::InstanceMember;
    assert!(row.is_valid() && !fits(&row, &context.target), "a poll of the whole server saw it");
}
