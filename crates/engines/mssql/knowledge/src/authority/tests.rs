//! What proves that a read and a database are the ones they were before.
use super::{
    AzureDatabaseAuthority, LocalDatabaseAuthority, fixture, native_clock, native_datetime, native_guid, native_id,
};
use super::{ordered, within};
use culprit_model::{DatabaseIdentity, EngineId, SharedResourceKind};
use culprit_protocol::{CollectionTarget, NativeReadContext, SourcePartition};

fn local(change: impl FnOnce(&mut NativeReadContext, &mut LocalDatabaseAuthority)) -> bool {
    let (mut context, mut authority) = fixture::local();
    change(&mut context, &mut authority);
    authority.matches(&context)
}

/// A restored or recreated database keeps its name and its number, so each part of its identity has to be there.
#[test]
fn a_local_database_is_known_by_its_files_and_its_recovery() {
    assert!(local(|_, _| {}));
    for part in [
        "kind",
        "database_created_without_offset",
        "database_file_guid",
        "database_guid",
        "recovery_fork_guid",
        "instance_epoch",
    ] {
        assert!(!local(|_, authority| drop(authority.identity.qualifiers.remove(part))), "without {part}");
        if part != "instance_epoch" {
            let changed = |_: &mut NativeReadContext, authority: &mut LocalDatabaseAuthority| {
                authority.identity.qualifiers.insert(part.into(), "another".into());
            };
            assert!(!local(changed), "another {part}");
        }
    }
    for id in ["0", "07", "-1", "2147483648", "shop"] {
        assert!(!local(|_, authority| authority.identity.id = id.into()), "{id} is no database");
    }
    assert!(local(|_, authority| authority.identity.id = "2147483647".into()));
}

#[test]
fn a_local_database_is_matched_only_on_the_instance_it_was_read_from() {
    assert!(!local(|context, _| context.partition = SourcePartition::Target));
    assert!(!local(|context, _| {
        let SourcePartition::InstanceLocal { epoch, .. } = &mut context.partition else { unreachable!() };
        *epoch = Some("b".repeat(64));
    }));
    assert!(!local(|context, _| {
        let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut context.partition else {
            unreachable!()
        };
        member.kind = SharedResourceKind::Pool;
    }));
    assert!(!local(|context, _| {
        let SourcePartition::InstanceLocal { member: Some(member), .. } = &context.partition else { unreachable!() };
        context.target = CollectionTarget::Shared(member.clone());
    }));
    assert!(!local(|context, _| {
        let other = EngineId::from_static("postgres");
        context.target = DatabaseIdentity::server(other, "shop", "example.invalid", 5432, None).into();
    }));
}

#[test]
fn an_azure_database_is_known_by_the_identity_of_its_target() {
    let matches = |incarnation: Option<&str>, change: fn(&mut NativeReadContext, &mut AzureDatabaseAuthority)| {
        let (mut context, _) = fixture::local();
        let mut database = DatabaseIdentity::server(crate::ID, "shop", "example.invalid", 1433, None);
        database.incarnation = incarnation.map(str::to_owned);
        context.target = database.into();
        context.partition = SourcePartition::Target;
        let mut authority =
            AzureDatabaseAuthority { logical_guid: fixture::GUID.into(), physical_guid: fixture::FORK.into() };
        change(&mut context, &mut authority);
        authority.matches(&context)
    };
    assert!(matches(Some(fixture::GUID), |_, _| {}));
    assert!(matches(Some(&fixture::GUID.to_uppercase()), |_, _| {}));
    assert!(!matches(Some(fixture::FORK), |_, _| {}) && !matches(None, |_, _| {}));
    assert!(!matches(Some(fixture::GUID), |context, _| context.partition = fixture::local().0.partition));
    assert!(!matches(Some(fixture::GUID), |_, authority| authority.physical_guid = "0".repeat(36)));
    assert!(!matches(Some(fixture::GUID), |context, _| context.observed_until.clear()));
}

#[test]
fn an_empty_or_misshapen_identity_is_none() {
    assert!(native_id(1) && native_id(i32::MAX as u32));
    assert!(!native_id(0) && !native_id(i32::MAX as u32 + 1));
    assert!(native_guid(fixture::GUID));
    assert!(native_guid("00000000-0000-0000-0000-000000000001"));
    assert!(!native_guid("00000000-0000-0000-0000-000000000000"));
    assert!(!native_guid(&fixture::GUID[..35]) && !native_guid(&fixture::GUID.replacen('a', "g", 1)));
    assert!(!native_guid(&fixture::GUID.replacen('-', "a", 1)));
}

/// SQL Server's datetime starts in 1753, has no second 60 and up to seven digits after the second.
#[test]
fn a_native_time_is_one_the_server_can_have_written() {
    for time in ["1753-01-01T00:00:00", "2026-10-01T12:00:59", "2026-10-01T12:00:00.1", "2026-10-01T12:00:00.1234567"] {
        assert!(native_clock(time), "{time}");
    }
    for time in [
        "1752-12-31T00:00:00",
        "2026-10-01T12:00:60",
        "2026-10-01 12:00:00",
        "2026-10-01T12:00:00.",
        "2026-10-01T12:00:00.12345678",
        "2026-10-01T12:00:00.12a",
        "2026-10-01T12:00:00Z",
        "2026-13-01T12:00:00",
        "2026-10-01T12:00",
        "",
    ] {
        assert!(!native_clock(time), "{time}");
    }
    assert!(native_datetime("0001-01-01T00:00:00.123", "0001", 3));
    assert!(!native_datetime("0001-01-01T00:00:00.1234", "0001", 3));
}

#[test]
fn a_time_belongs_to_a_read_from_its_start_to_its_end() {
    let at = fixture::point;
    assert!(ordered(&at(1), &at(1)) && ordered(&at(1), &at(2)) && !ordered(&at(2), &at(1)));
    assert!(within(&at(1), &at(1), &at(3)) && within(&at(3), &at(1), &at(3)));
    assert!(!within(&at(0), &at(1), &at(3)) && !within(&at(4), &at(1), &at(3)));
    assert!(!within(&at(2), &at(3), &at(1)), "a read that ends before it starts");
}
