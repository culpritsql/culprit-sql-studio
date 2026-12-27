//! Display the same qualified native measurements used for tier findings.

use super::{Dimension, ResourceUsage, WATCH_SHARE};
use culprit_check_kit::evidence::{LIMIT_MEASURED_SECONDS, LIMIT_REACHED_PERCENT};
use culprit_model::i18n::{Message, recipe};
use culprit_model::resources::{DataIoAccounting, LimitUse, ResourceSample, Signal, SignalStatus, SignalUnit};
use culprit_model::{Severity, SignalScope, format, t};

/// Retire previously derived gauges even when this selection has no usable samples.
pub fn refresh<M>(samples: &[ResourceSample<M>], taken_at: &str, selected: Option<u32>, signals: &mut Vec<Signal>) {
    use Dimension::{Cpu, DataIo, LogWrite, Memory, Workers};
    let accounting = ResourceSample::common_data_io_accounting(samples);
    for dimension in [Cpu, DataIo, LogWrite, Workers, Memory] {
        signals.retain(|s| s.key != dimension.key());
        let data_io = if matches!(dimension, DataIo) {
            let Some(common) = accounting else { continue };
            Some(common)
        } else {
            None
        };
        if let Some(usage) = dimension.measure(samples) {
            signals.push(dimension.signal(data_io, &usage, selected, taken_at));
        }
    }
}

impl Dimension {
    fn key(self) -> &'static str {
        match self {
            Self::Cpu => "cpu-use",
            Self::DataIo => "data-io",
            Self::LogWrite => "log-write-use",
            Self::Workers => "workers-use",
            Self::Memory => "memory-use",
        }
    }

    fn status(self, data_io: Option<DataIoAccounting>, usage: &ResourceUsage) -> SignalStatus {
        if self.resource(data_io).is_none() || !usage.reached.measured {
            return SignalStatus::Info;
        }
        match usage.reached.alert() {
            Some(Severity::High) => SignalStatus::Bad,
            Some(_) => SignalStatus::Watch,
            None => SignalStatus::Good,
        }
    }

    fn signal(
        self,
        data_io: Option<DataIoAccounting>,
        usage: &ResourceUsage,
        selected: Option<u32>,
        taken_at: &str,
    ) -> Signal {
        let label = match self {
            Self::Cpu => t!("health.resource.label.cpu_use"),
            Self::DataIo => data_io.unwrap_or_default().label(),
            Self::LogWrite => t!("health.resource.label.log_write_use"),
            Self::Workers => t!("health.resource.label.workers_use"),
            Self::Memory => t!("health.resource.label.memory_use"),
        };
        let limit = LimitUse { from: LIMIT_REACHED_PERCENT, share: usage.reached.at_limit };
        let used = recipe(|| {
            let span = culprit_model::span::span_words(usage.reached.hours);
            let coverage = selected
                .map(|m| t!("health.resource.selected", window = culprit_model::window::window_label(m), span = &span));
            let said = [
                t!("health.resource.average", span = &span, peak = format::percent_value(usage.reached.peak)),
                t!(
                    "health.resource.at_limit",
                    limit = format::percent(limit.from / 100.0),
                    share = format::percent(limit.share)
                ),
                if matches!(self, Self::Memory) {
                    t!("health.resource.memory")
                } else if usage.reached.measured {
                    t!("health.resource.warning", share = format::percent(WATCH_SHARE))
                } else {
                    t!(
                        "health.resource.coverage",
                        span = culprit_model::span::span_words(LIMIT_MEASURED_SECONDS / 3600.0)
                    )
                },
            ];
            coverage.into_iter().chain(said).collect::<Vec<_>>().join(" ")
        });
        let healthy = match data_io {
            Some(accounting) => Message::append_paragraph(accounting.meaning_message(), used),
            None => used,
        };
        Signal {
            healthy: Some(healthy.into()),
            status: self.status(data_io, usage),
            limit: Some(limit),
            ..Signal::new(
                self.key(),
                &label,
                usage.average,
                SignalUnit::Percent,
                if usage.covers_selection(selected, taken_at) { SignalScope::Window } else { SignalScope::LastHour },
            )
        }
    }
}
