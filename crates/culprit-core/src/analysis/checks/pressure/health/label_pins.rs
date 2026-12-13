use super::grade_on_evidence;
use crate::Pressure;
use culprit_model::resources::{Signal, SignalStatus, SignalUnit};
use culprit_model::{MeasurementScope, SignalScope};

#[test]
fn scoped_pressure_labels_keep_sampled_native_labels_and_qualified_source_labels() {
    culprit_model::i18n::scope("en", || {
        for (engine, key, sampled, historical) in [
            (
                culprit_portable_roster::engine_ids::MSSQL,
                "compiles-per-batch",
                "Plans compiled (whole instance)",
                "Plans compiled (whole server)",
            ),
            (
                culprit_portable_roster::engine_ids::MYSQL,
                "row-lock-waits",
                "Row-lock waits during sample (whole server)",
                "Original counter (whole server)",
            ),
        ] {
            let mut snapshot = crate::analysis::waits::snapshot_with(engine.clone());
            {
                let server = &mut snapshot.server;
                let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&server.engine)).unwrap();
                let owner = roster.require(&server.engine).unwrap();
                server.set_platform_in(None, owner).unwrap()
            };
            let mut recorded = Signal::new(key, "Qualified source label", 9.0, SignalUnit::Count, SignalScope::Sampled);
            recorded.measurement_scope = Some(MeasurementScope::Server);
            snapshot.pressure = Some(Pressure {
                base: culprit_model::resources::Pressure {
                    signals: vec![
                        Signal::new(key, "Original counter", 9.0, SignalUnit::Count, SignalScope::Sampled),
                        Signal::new(key, "Original counter", 9.0, SignalUnit::Count, SignalScope::SinceStartup),
                        recorded,
                    ],
                    ..Default::default()
                },
                ..Default::default()
            });

            grade_on_evidence(&mut snapshot);
            let signals = &snapshot.pressure.as_ref().unwrap().signals;
            assert_eq!(
                signals.iter().map(|signal| signal.label.as_str()).collect::<Vec<_>>(),
                [sampled, historical, "Qualified source label"],
                "{engine:?}"
            );
            assert!(signals.iter().all(|signal| {
                signal.measurement_scope == Some(MeasurementScope::Server) && signal.status == SignalStatus::Info
            }));
        }
    });
}
