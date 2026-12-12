use crate::read::query;
use crate::{global, probe};
use culprit_model::{
    Result, t,
    waits::{WaitClass, WaitSample, WaitStat},
};
use culprit_pgwire_host::{Connector, ReadSession};
use std::{collections::BTreeMap, time::Duration};
use tokio::time::{Instant, sleep_until};

pub(crate) use culprit_yugabyte_knowledge::activity::wait_category as category;

const MIN_SAMPLE_SECONDS: u32 = 1;
const MAX_SAMPLE_SECONDS: u32 = 60;

fn validated_sample_seconds(requested: u32) -> Result<u32> {
    let label = format!("{requested}s");
    if requested < MIN_SAMPLE_SECONDS {
        return Err(culprit_model::Error::invalid(t!("model.window_input.empty", text = &label)));
    }
    if requested > MAX_SAMPLE_SECONDS {
        return Err(culprit_model::Error::invalid(t!("model.window_input.too_long", text = &label)));
    }
    Ok(requested)
}

pub(crate) async fn sample(connector: &Connector, requested: u32) -> Result<WaitSample> {
    let seconds = validated_sample_seconds(requested)?;
    let mut session = crate::read::application(connector.clone(), Duration::from_secs(seconds.into()));
    let result = observe(&mut session, seconds).await;
    session.finish(result).await
}
async fn observe(session: &mut ReadSession, requested: u32) -> Result<WaitSample> {
    let seconds = validated_sample_seconds(requested)?;
    let p = probe::read_from(session).await?;
    let inventory =
        if p.global { Some(Ok::<_, culprit_model::Error>(global::nodes_from(session).await?)) } else { None };
    let started = Instant::now();
    let notices = session.notices();
    let mut counts = BTreeMap::<(String, String), f64>::new();
    let mut samples = 0.0;
    let mut partial = false;
    for tick in 0..=seconds {
        if tick > 0 && started.elapsed() >= Duration::from_secs(seconds.into()) {
            break;
        }
        if tick > 0 {
            sleep_until(started + Duration::from_secs(tick.into())).await
        }
        let sql = culprit_yugabyte_knowledge::activity::wait_samples_sql(p.oid, p.global);
        let rows = query(session, &sql).await?;
        samples += 1.0;
        for row in rows {
            if row.text("state").is_none() {
                partial = true;
                continue;
            }
            let event = row.text("event").unwrap_or_else(|| t!("provider.yugabyte.wait.unknown_event"));
            let kind = category(&row.string("kind"), &event);
            if let Some(n) = row.number("n").filter(|n| *n >= 0.0) {
                *counts.entry((kind.into(), event)).or_default() += n;
            } else {
                partial = true;
            }
        }
    }
    if let Some(before) = inventory {
        let after = global::nodes_from(session).await;
        partial |= before.ok().zip(after.ok()).is_none_or(|(a, b)| a != b);
    }
    partial |= session.notices() != notices;
    let elapsed = started.elapsed().as_secs_f64();
    let active: f64 = counts.values().sum::<f64>() / samples;
    let mut categories: Vec<_> = counts
        .into_iter()
        .map(|((category, event), n)| WaitStat {
            mechanism: None,
            category: WaitClass::from_recorded_category(&category),
            wait_type: Some(event),
            wait_ms: Some(n / samples * elapsed * 1000.0),
            tasks: Some(n),
        })
        .collect();
    categories.sort_by(|a, b| b.wait_ms.partial_cmp(&a.wait_ms).unwrap_or(std::cmp::Ordering::Equal));
    let mut notes = vec![t!("provider.yugabyte.waits.weighted")];
    if partial {
        notes.push(t!("provider.yugabyte.waits.partial"));
    }
    if !p.global {
        notes.push(match p.node.as_deref() {
            Some(node) => t!("provider.yugabyte.waits.node_scope", node = node),
            None => t!("provider.yugabyte.waits.unknown_node_scope"),
        });
    }
    Ok(WaitSample {
        engine: culprit_yugabyte_portable::ID,
        taken_at: p.now,
        seconds: elapsed,
        method: if p.global {
            t!("provider.yugabyte.waits.method_cluster", seconds = seconds.to_string())
        } else {
            t!("provider.yugabyte.waits.method_node", seconds = seconds.to_string())
        },
        total_ms: active * elapsed * 1000.0,
        categories,
        signals: vec![],
        active_sessions: (!partial).then_some(active),
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_wait_classes_do_not_turn_unknown_events_into_cpu_or_rpc_time_into_client_io() {
        assert_eq!(category("Cpu", "OnCpu_Active"), "CPU");
        assert_eq!(category("RPCWait", "CatalogRead"), "RPC");
        assert_eq!(category("DiskIO", "RocksDB_WriteToFile"), "Storage");
        assert_eq!(category("DiskIO", "WAL_Read"), "Storage");
        assert_eq!(category("RPCWait", "Raft_WaitingForReplication"), "Log");
        assert_eq!(category("WaitOnCondition", "LockedBatchEntry_Lock"), "Lock");
        assert_eq!(category("", ""), "Other");
    }

    #[tokio::test]
    async fn sample_refuses_zero_and_above_ceiling_seconds_without_clamping() {
        let owner = crate::fixture_owner();
        let spec = culprit_protocol::connection::ConnectionSpec {
            engine: Some(owner.id()),
            host: "127.0.0.1".into(),
            port: Some(1),
            database: Some("app".into()),
            ..Default::default()
        };
        let connector = crate::wire::connector(&spec, owner).unwrap();
        for invalid_seconds in [0, 61, u32::MAX] {
            let err = sample(&connector, invalid_seconds)
                .await
                .expect_err("out-of-range sample duration must be refused without clamping");
            assert_eq!(err.code, culprit_model::ErrorCode::InvalidInput, "seconds={invalid_seconds}");
        }
    }
}
