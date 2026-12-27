//! What the local disks of a node took to answer, from the counters of its closed minutes.
use super::ClickHouseActivityMinute;
use culprit_model::{
    FileKind, Result, UtcInstant,
    error_detail::DeliveryProblem,
    resources::{FileIo, FileIoContext, FileScope, IoAccounting, Pressure},
};

impl ClickHouseActivityMinute {
    /// Every read of these minutes that had to wait for a local disk. `None` without a minute.
    ///
    /// ClickHouse first asks the page cache of the operating system. Only a read that it couldn't answer goes to a thread
    /// that waits for the disk, and that one is counted here. `DiskReadElapsedMicroseconds` also counts threads that wait
    /// for something else: an idle server spent as much time there as the clock.
    pub fn disk_reads<'a>(minutes: impl Iterator<Item = &'a Self> + Clone) -> Result<Option<Pressure>> {
        let Some(first) = minutes.clone().map(|minute| minute.minute).min() else { return Ok(None) };
        let invalid = || DeliveryProblem::Integrity.error();
        let first = first.checked_mul(1000).ok_or_else(invalid)?;
        let total = |count: fn(&Self) -> u64| {
            minutes.clone().map(count).try_fold(0, u64::checked_add).map(|total| total as f64).ok_or_else(invalid)
        };
        let context = FileIoContext { write: IoAccounting::Unknown, ..FileIoContext::STORAGE };
        let file = FileIo {
            name: "local disks".into(),
            kind: FileKind::Data,
            context,
            database: None,
            reads: total(|minute| minute.disk_reads)?,
            read_ms: Some(total(|minute| minute.disk_read_us)? / 1000.0),
            queued_read_ms: None,
            read_bytes: Some(total(|minute| minute.disk_read_bytes)?),
            writes: 0.0,
            write_ms: None,
            queued_write_ms: None,
            write_bytes: None,
            logical_size: None,
            maximum_size: None,
            scope: Some(FileScope::Server),
            stats_reset: Some(UtcInstant::from_millis(first)?.to_string()),
            write_operation: None,
        };
        Ok(Some(Pressure { files: vec![file], ..Default::default() }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minute(at: i64, disk_reads: u64, disk_read_us: u64) -> ClickHouseActivityMinute {
        ClickHouseActivityMinute {
            node: "node-a".into(),
            database: "analytics".into(),
            minute: at,
            running_queries: 1,
            merges: 0,
            mutations: 0,
            replica_fetches: 0,
            disk_reads,
            disk_read_us,
            disk_read_bytes: disk_reads * 4096,
        }
    }

    #[test]
    fn inconsistent_minutes_never_become_saturated_measurements() {
        let overflows = [minute(120, 1, u64::MAX), minute(180, 1, 1)];
        assert!(ClickHouseActivityMinute::disk_reads(overflows.iter()).is_err());
        assert!(ClickHouseActivityMinute::disk_reads([minute(i64::MAX, 1, 1)].iter()).is_err());
    }

    #[test]
    fn the_minutes_of_a_node_add_up_since_the_first_one() {
        let minutes = [minute(1_800_000_060, 400, 8_000_000), minute(1_800_000_000, 200, 4_600_000)];
        let pressure = ClickHouseActivityMinute::disk_reads(minutes.iter()).unwrap().unwrap();
        let [disks] = pressure.files.as_slice() else { panic!("{pressure:?}") };
        assert_eq!((disks.reads, disks.read_ms, disks.read_bytes), (600.0, Some(12_600.0), Some(2_457_600.0)));
        assert_eq!(disks.avg_read_ms(), Some(21.0));
        assert_eq!(disks.stats_reset.as_deref(), Some("2027-01-15T08:00:00Z"));
        assert!(disks.context.is_valid() && disks.scope == Some(FileScope::Server));
        assert!(ClickHouseActivityMinute::disk_reads([].iter()).unwrap().is_none(), "nobody looked");
    }
}
