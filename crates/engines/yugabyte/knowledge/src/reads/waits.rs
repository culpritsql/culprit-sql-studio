//! Node-scoped wait observations use typed native wait classes and a deadline supplied by the session owner.
use super::{global, probe};
use crate::activity::wait_class;
use culprit_model::{
    Result, format, t,
    waits::{WaitClass, WaitSample, WaitStat},
};
use culprit_protocol::text_query::{NoticeRead, query};
use std::{
    collections::BTreeMap,
    future::Future,
    time::{Duration, Instant},
};

const MIN_SAMPLE_SECONDS: u32 = 1;
const MAX_SAMPLE_SECONDS: u32 = 60;

pub struct WaitWindow {
    seconds: u32,
}

impl WaitWindow {
    pub fn new(requested: u32) -> Result<Self> {
        let label = format!("{requested}s");
        if requested < MIN_SAMPLE_SECONDS {
            return Err(culprit_model::Error::invalid(t!("model.window_input.empty", text = &label)));
        }
        if requested > MAX_SAMPLE_SECONDS {
            return Err(culprit_model::Error::invalid(t!("model.window_input.too_long", text = &label)));
        }

        Ok(Self { seconds: requested })
    }

    pub fn duration(&self) -> Duration {
        Duration::from_secs(self.seconds.into())
    }

    pub async fn observe<F: Future<Output = ()>>(
        &self,
        session: &mut impl NoticeRead,
        now: impl Fn() -> Instant,
        sleep_until: impl Fn(Instant) -> F,
    ) -> Result<WaitSample> {
        let seconds = self.seconds;
        let p = probe::read_from(session).await?;
        let inventory = if p.global { Some(global::nodes_from(session).await?) } else { None };
        let started = now();
        let notices = session.notices();
        let mut counts = BTreeMap::<(WaitClass, Option<String>), f64>::new();
        let mut samples = 0.0;
        let mut partial = false;
        let sql = crate::activity::wait_samples_sql(p.oid, p.global);
        for tick in 0..=seconds {
            if tick > 0 && now().duration_since(started) >= self.duration() {
                break;
            }
            if tick > 0 {
                sleep_until(started + Duration::from_secs(tick.into())).await
            }
            let rows = query(session, &sql).await?;
            samples += 1.0;
            for row in rows {
                if row.text("state").is_none() {
                    partial = true;
                    continue;
                }
                let event = row.text("event");
                let kind = wait_class(&row.string("kind"), event.as_deref().unwrap_or_default());
                if let Some(n) = row.number("n").filter(|n| *n >= 0.0) {
                    *counts.entry((kind, event)).or_default() += n;
                } else {
                    partial = true;
                }
            }
        }
        if let Some(before) = inventory {
            let after = global::nodes_from(session).await;
            partial |= match after {
                Ok(nodes) => before != nodes,
                Err(error) if error.detail.is_none() => true,
                Err(error) => return Err(error),
            };
        }
        partial |= session.notices() != notices;
        let elapsed = now().duration_since(started).as_secs_f64();
        let active: f64 = counts.values().sum::<f64>() / samples;
        let mut categories: Vec<_> = counts
            .into_iter()
            .map(|((category, event), n)| WaitStat {
                mechanism: None,
                category: Some(category),
                wait_type: Some(event.unwrap_or_else(|| t!("provider.yugabyte.wait.unknown_event"))),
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
                t!("provider.yugabyte.waits.method_cluster", seconds = format::digits(seconds.to_string()))
            } else {
                t!("provider.yugabyte.waits.method_node", seconds = format::digits(seconds.to_string()))
            },
            total_ms: active * elapsed * 1000.0,
            categories,
            signals: vec![],
            active_sessions: (!partial).then_some(active),
            notes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_wait_classes_do_not_turn_unknown_events_into_cpu_or_rpc_time_into_client_io() {
        assert_eq!(wait_class("Cpu", "OnCpu_Active"), WaitClass::Cpu);
        assert_eq!(wait_class("RPCWait", "CatalogRead"), WaitClass::Rpc);
        assert_eq!(wait_class("DiskIO", "RocksDB_WriteToFile"), WaitClass::Storage);
        assert_eq!(wait_class("DiskIO", "WAL_Read"), WaitClass::Storage);
        assert_eq!(wait_class("RPCWait", "Raft_WaitingForReplication"), WaitClass::Log);
        assert_eq!(wait_class("WaitOnCondition", "LockedBatchEntry_Lock"), WaitClass::Lock);
        assert_eq!(wait_class("", ""), WaitClass::Other);
    }
}
