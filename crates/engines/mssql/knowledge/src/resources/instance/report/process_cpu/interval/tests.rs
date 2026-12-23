//! The share of the server's processors that all pools used between two reads, or the reason there is none.
use super::*;
use crate::test_support::cpu_pools::{context, pool};
use culprit_model::{CaptureIdentity, plan::digest, runtime_measurement::MeasurementValue};
use culprit_protocol::canonical_time;

/// One saved read of the pools, `second` seconds after six o'clock.
struct Read {
    capture: DiagnosticCaptureRef,
    context: NativeReadContext,
    coverage: StateSourceCoverage,
    complete: bool,
    pools: Vec<NativeCounterSet>,
}

impl Read {
    fn at(second: u32, cpu_ms: &[u64]) -> Self {
        let pools = (2..).zip(cpu_ms).map(|(id, used)| {
            let mut sample = pool();
            sample.identity.id = id.to_string();
            sample
                .properties
                .insert("observed_at".into(), canonical_time(&format!("2020-01-01T06:00:{second:02}Z")).unwrap());
            sample.properties.insert("sample_ms_ticks".into(), (500 + second * 1000).to_string());
            sample.counters[0].native_instance = Some(id.to_string());
            sample.counters[0].value = MeasurementValue::count(*used);
            sample
        });
        Self {
            capture: DiagnosticCaptureRef {
                capture: CaptureIdentity { observation_id: format!("pools-{second}"), revision: None },
                manifest_sha256: digest(b"manifest"),
                source_scope_id: digest(b"scope"),
            },
            context: NativeReadContext {
                observed_from: format!("2020-01-01T06:00:{second:02}Z"),
                observed_until: format!("2020-01-01T06:00:{second:02}Z"),
                ..context()
            },
            coverage: StateSourceCoverage::collected(MSSQL_CPU_POOLS_SOURCE.into(), cpu_ms.len() as u32),
            complete: true,
            pools: pools.collect(),
        }
    }

    fn original(&self) -> CpuPoolOriginal<'_> {
        CpuPoolOriginal {
            capture: &self.capture,
            context: self.context.clone(),
            coverage: Some(&self.coverage),
            read_complete: self.complete,
            pool_samples: Some(self.pools.iter().collect()),
        }
    }

    fn every_pool(&mut self, property: &str, value: &str) {
        for pool in &mut self.pools {
            pool.properties.insert(property.into(), value.into());
        }
    }
}

/// Ten seconds on 64 processors leave room for 640,000 ms of processor time.
fn between(change: impl FnOnce(&mut Read, &mut Read)) -> ProcessCpuIntervalReport {
    let mut first = Read::at(1, &[1_000, 2_000]);
    let mut second = Read::at(11, &[65_000, 98_000]);
    change(&mut first, &mut second);
    explain(&first.original(), &second.original()).unwrap()
}

#[track_caller]
fn assert_refused(reason: CpuIntervalUnavailableReason, change: impl FnOnce(&mut Read, &mut Read)) {
    let report = between(change);
    assert!(!report.available && report.fields.is_empty(), "{reason:?}");
    assert_eq!(report.summary, reason_text(reason));
}

#[test]
fn the_pools_together_used_a_quarter_of_the_processors() {
    let report = between(|_, _| {});
    assert!(report.available);
    assert_eq!(
        report.summary,
        t!(
            "view.process_cpu.interval.recorded",
            percent = format::percent_value(25.0),
            processors = format::digits("64".into()),
            elapsed = format::digits("10000".into())
        )
    );
    let value = |key: &str| report.fields.iter().find(|field| field.key == key).unwrap().value.clone().unwrap();
    assert_eq!(value("engine_cpu_delta_ms"), "160000");
    assert_eq!(value("capacity_processor_ms"), "640000");
}

#[test]
fn idle_and_full_processors_are_both_a_reading() {
    assert!(between(|_, second| *second = Read::at(11, &[1_000, 2_000])).available);
    assert!(between(|_, second| *second = Read::at(11, &[1_000, 642_000])).available);
    assert_refused(CpuIntervalUnavailableReason::Counter, |_, second| *second = Read::at(11, &[1_000, 642_001]));
}

#[test]
fn a_counter_that_went_down_or_is_missing_gives_no_share() {
    assert_refused(CpuIntervalUnavailableReason::Counter, |_, second| *second = Read::at(11, &[999, 98_000]));
    assert_refused(CpuIntervalUnavailableReason::Counter, |first, _| first.pools[1].counters.clear());
}

#[test]
fn a_restarted_statistic_gives_no_share() {
    assert_refused(CpuIntervalUnavailableReason::Reset, |_, second| {
        let restarted = "2020-01-01T05:59:00.0000000".to_owned();
        second.pools[1].properties.insert("statistics_started_without_offset".into(), restarted);
    });
}

#[test]
fn two_reads_that_are_not_of_the_same_server_give_no_share() {
    let owner = CpuIntervalUnavailableReason::Owner;
    let restarted = |read: &mut Read| {
        let culprit_protocol::SourcePartition::InstanceLocal { epoch, .. } = &mut read.context.partition else {
            panic!("the pools belong to one server")
        };
        *epoch = Some(digest(b"after a restart"));
    };
    let unknown = |read: &mut Read| read.context.partition = culprit_protocol::SourcePartition::Target;
    assert_refused(owner, |_, second| restarted(second));
    assert_refused(owner, |_, second| unknown(second));
    assert_refused(owner, |first, second| {
        unknown(first);
        unknown(second);
    });
}

#[test]
fn reads_that_do_not_follow_each_other_give_no_share() {
    assert_refused(CpuIntervalUnavailableReason::SameOriginal, |first, second| {
        second.capture = first.capture.clone();
    });
    assert_refused(CpuIntervalUnavailableReason::Clock, |first, second| std::mem::swap(first, second));
    assert_refused(CpuIntervalUnavailableReason::Clock, |_, second| second.every_pool("sample_ms_ticks", "1500"));
}

#[test]
fn a_changed_set_of_pools_or_processors_gives_no_share() {
    assert_refused(CpuIntervalUnavailableReason::Roster, |_, second| *second = Read::at(11, &[65_000]));
    assert_refused(CpuIntervalUnavailableReason::Capacity, |_, second| {
        second.every_pool("host_logical_processors", "32");
    });
}

#[test]
fn a_read_that_missed_pools_gives_no_share() {
    let incomplete = CpuIntervalUnavailableReason::Incomplete;
    assert_refused(incomplete, |first, _| first.complete = false);
    assert_refused(incomplete, |first, _| first.coverage.state = SourceState::Partial);
    assert_refused(incomplete, |first, _| first.coverage.complete_scope = false);
    assert_refused(incomplete, |_, second| second.coverage.records = 3);
    assert_refused(incomplete, |_, second| {
        second.pools.clear();
        second.coverage.records = 0;
    });
    assert_refused(incomplete, |_, second| second.pools[1] = second.pools[0].clone());
}
