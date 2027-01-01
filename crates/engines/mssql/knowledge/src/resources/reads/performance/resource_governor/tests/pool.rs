//! An elastic pool, read through one of its databases.
use super::*;
use crate::resources::{
    performance::PROFILE,
    reads::{
        history::pool::{
            fixture::{current_member, members, process_start},
            native::Context,
        },
        performance::fixture::pool_rows,
    },
};
use culprit_mssql_portable::reports::performance::PerformanceCounterFamily;

const AT: &str = "2020-01-01T12:00:00.5Z";

/// The workload group of the only database and its resource pool, with all their numbers.
fn all_places(left_out: i64) -> Vec<NativeRow> {
    let mut rows = pool_rows(AT);
    let group = rows.pop().unwrap();
    for field in PROFILE.investigation_fields {
        let named = ("native_name", Val::Text(field.native_name.into()));
        rows.push(match field.family {
            PerformanceCounterFamily::WorkloadGroup => replace(&group, &[named]),
            _ => replace(
                &group,
                &[
                    named,
                    ("native_object", Val::Text("SQLServer:Resource Pool Stats".into())),
                    ("native_instance", Val::Text("native-pool".into())),
                    ("rg_name", Val::Text("native-pool".into())),
                    ("rg_group_id", Val::Null),
                ],
            ),
        });
    }
    rows.iter().map(|row| replace(row, &[("rg_left_out", Val::Int(left_out))])).collect()
}

/// Somebody who compares the groups of a pool takes the busiest one that is listed for the busiest one of all.
#[tokio::test]
async fn the_groups_of_a_pool_are_all_there_only_if_none_was_left_out() {
    let mut reader = FakeRead::new(vec![Ok(vec![current_member(AT)]), Ok(vec![process_start(true)]), Ok(members())]);
    let owner = Context::read(&mut reader).await.unwrap();
    for (left_out, is_complete) in [(0, true), (3, false)] {
        let mut reader = FakeRead::new(vec![Ok(all_places(left_out))]);
        let read = read_pool(&mut reader, MAX_COUNTERS, &owner).await.unwrap();
        assert_eq!((read.resource_governor_complete, read.resource_governor_left_out), (is_complete, left_out as u64));
    }
}
