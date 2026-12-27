use super::fixture::{counters, signal};
use crate::resources::scan_pressure::signals::{counter_signals, resource_signals, sampled_signals, scheduling_share};
use culprit_model::SignalScope;
use culprit_model::resources::SignalStatus;

#[test]
fn a_short_page_life_is_recorded_without_a_driver_grade() {
    let signals = counter_signals(&counters(44.0), false, None);
    let life = signal(&signals, "page-life");
    assert_eq!((life.label.as_str(), life.status), ("Page life expectancy", SignalStatus::Info));
    assert!(life.healthy.as_ref().unwrap().starts_with("how long a page stays in memory once read"));
    assert_eq!(signal(&signals, "compiles-per-batch").status, SignalStatus::Info);
    assert!(signal(&signals, "compiles-per-batch").healthy.as_ref().unwrap().contains("counter lifetime is unknown"));
}

/// Only a server that says when it started has a rate, and then the ratio isn't of an unknown time.
#[test]
fn batches_a_second_need_the_start_of_the_server() {
    let rate = |seconds| {
        let signals = counter_signals(&counters(44.0), false, seconds);
        let unknown = signal(&signals, "compiles-per-batch").healthy.is_some();
        (signals.iter().find(|signal| signal.key == "batch-requests").map(|signal| signal.value), unknown)
    };
    assert_eq!(rate(None), (None, true));
    assert_eq!(rate(Some(0.0)), (None, true));
    assert_eq!(rate(Some(36_000.0)), (Some(200.0), false));
}

// On Azure SQL Database the counters are the server process's, shared by the elastic pool: context, never graded.
#[test]
fn azure_counters_are_the_whole_servers_and_never_graded() {
    let signals = counter_signals(&counters(44.0), true, Some(3_600.0));
    for key in ["page-life", "batch-requests", "compiles-per-batch", "recompiles-per-batch"] {
        let s = signal(&signals, key);
        assert_eq!(s.status, SignalStatus::Info, "{key}");
        assert!(s.label.ends_with("(whole server)"), "{}", s.label);
        assert!(s.healthy.as_ref().unwrap().contains("every database on the server"), "{key}");
    }
}

// SQL Compilations/sec counts recompiles too: plan reuse is judged on first compiles only.
#[test]
fn recompiles_are_not_counted_as_new_plans() {
    let mut c = counters(400.0);
    c.insert("SQL Re-Compilations/sec".into(), 1_800_000.0);
    let signals = counter_signals(&c, false, None);
    assert_eq!(signal(&signals, "compiles-per-batch").value, 25.0);
    assert_eq!(signal(&signals, "recompiles-per-batch").value, 25.0);
}
#[test]
fn unknown_recompile_counts_cannot_be_substituted_with_zero_for_compile_ratios() {
    let mut counts = counters(400.0);
    counts.remove("SQL Re-Compilations/sec");
    let signals = counter_signals(&counts, false, None);
    assert!(!signals.iter().any(|signal| matches!(signal.key.as_str(), "compiles-per-batch" | "recompiles-per-batch")));
    let signals = sampled_signals(|name| counts.get(name).copied(), 0.0, 0.0, false);
    assert!(!signals.iter().any(|signal| signal.key == "compiles-per-batch"));
}

#[test]
fn aggregate_resource_counters_need_individual_samples_before_a_pressure_verdict() {
    let calm = resource_signals(&crate::resources::reads::history::Summary {
        data_io_accounting: culprit_model::resources::DataIoAccounting::DataFiles,
        data_io: Some(0.0),
        data_io_peak: Some(3.0),
        memory: Some(0.4),
    });
    assert_eq!(signal(&calm, "data-io").status, SignalStatus::Info);
    assert!(signal(&calm, "data-io").healthy.as_ref().unwrap().contains("peak 3.0%"));
    assert_eq!(signal(&calm, "memory-use").status, SignalStatus::Info);
    assert_eq!(
        signal(
            &resource_signals(&crate::resources::reads::history::Summary {
                data_io_accounting: culprit_model::resources::DataIoAccounting::DataFiles,
                data_io: Some(85.0),
                data_io_peak: Some(100.0),
                memory: Some(90.0)
            }),
            "data-io"
        )
        .status,
        SignalStatus::Info
    );
}

#[test]
fn scheduling_share_alone_never_claims_cpu_pressure() {
    for scope in [SignalScope::SinceStartup, SignalScope::Sampled] {
        assert_eq!(scheduling_share(99.0, 100.0, scope).status, SignalStatus::Info);
    }
}
