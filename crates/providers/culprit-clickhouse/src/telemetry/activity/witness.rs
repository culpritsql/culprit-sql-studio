//! ClickHouse serializes executions of the same (user, query_id) on a server. A clock
//! instant strictly inside both observed lifetimes proves overlap even when clients reuse IDs.
use super::*;
const SECOND: i64 = 1_000_000;
const SERVER_GRID: i64 = 30 * SECOND;

#[derive(Clone, Copy)]
struct Bounds {
    earliest: i64,
    latest: i64,
}

impl Bounds {
    // Choose a boundary strictly after every possible start. Later reads verify that same instant.
    fn first_witness(self, grid: i64, observed: i64) -> Option<i64> {
        let witness = self.latest.div_euclid(grid).checked_add(1)?.checked_mul(grid)?;
        self.contains_witness(witness, observed).then_some(witness)
    }
    fn contains_witness(self, witness: i64, observed: i64) -> bool {
        witness > 0 && self.latest < witness && witness <= observed
    }
}

pub(super) struct Clocks {
    wall_from: i64,
    pub processes: ClickHouseProcessInterval,
    boot: Bounds,
}

impl Clocks {
    pub fn read(before: &Identity, after: &Identity) -> Result<Self> {
        let wall_from = before.clock()?.timestamp_micros();
        let wall_until = after.clock()?.timestamp_micros();
        // uptime() truncates native server uptime to whole seconds.
        let uptime_from = i64::from(before.uptime_s) * SECOND;
        let uptime_until = (i64::from(after.uptime_s) + 1) * SECOND;
        let boot = Bounds {
            earliest: (wall_from - uptime_from - SECOND).max(wall_until - uptime_until),
            latest: (wall_from - uptime_from).min(wall_until - uptime_until + SECOND),
        };
        if before.server_uuid != after.server_uuid
            || before.uptime_s > after.uptime_s
            || wall_until < wall_from
            || boot.earliest > boot.latest
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(Self {
            wall_from,
            processes: ClickHouseProcessInterval { before_seconds: before.uptime_s, after_seconds: after.uptime_s },
            boot,
        })
    }
    pub fn server_witness(&self, original: Option<&str>) -> Option<String> {
        let witness = if let Some(original) = original {
            let at = original.parse().ok()?;
            self.boot.contains_witness(at, self.wall_from).then_some(at)?
        } else {
            self.boot.first_witness(SERVER_GRID, self.wall_from)?
        };
        Some(witness.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_point_inside_both_runs_can_bind_the_second_read() {
        let clocks = Clocks {
            wall_from: 500 * SECOND,
            processes: ClickHouseProcessInterval { before_seconds: 100, after_seconds: 100 },
            boot: Bounds { earliest: 399 * SECOND, latest: 400 * SECOND },
        };
        let original = clocks.processes.original_witness(30 * SECOND).unwrap();
        assert_eq!(original, (75 * SECOND).to_string());
        assert_eq!(clocks.processes.binding(30 * SECOND, &original).unwrap(), FocusedRequestBinding::Matched);
        assert_eq!(clocks.processes.binding(2 * SECOND, &original).unwrap(), FocusedRequestBinding::ParticipantChanged);
        assert!(clocks.processes.binding(26 * SECOND, &original).is_err());
        assert!(clocks.server_witness(Some("300000000")).is_none());
    }
}
