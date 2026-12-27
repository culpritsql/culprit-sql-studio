use super::*;
use culprit_model::LimitedResource::{self, Cpu, DataReads, LogWrites, MemoryGrants, ServerMemory, Workers};
use culprit_model::MeasurementScope::{Database, Server};

const NOTHING: ReadUse =
    ReadUse { workers: false, data_reads: false, log_writes: false, memory_grants: false, may_run_at_high_cpu: false };
/// The collector asks it while the others wait for a busy processor. That's no answer to this check.
const EXPLAINS_CPU: ReadUse = ReadUse { may_run_at_high_cpu: true, ..NOTHING };
const EVERY: [LimitedResource; 6] = [Cpu, ServerMemory, Workers, DataReads, LogWrites, MemoryGrants];

fn admit(uses: ReadUse, readings: &[Reading], age: u32) -> Result<Vec<MeasuredLoad>, PressureReading> {
    let checked = check(uses, readings, age);
    assert!(checked.measured.is_valid());
    match checked.refused_by {
        Some(pressure) => Err(pressure),
        None => Ok(checked.measured.passed),
    }
}

fn load(resource: LimitedResource) -> MeasuredLoad {
    MeasuredLoad { scope: Database, resource }
}
fn reading(load: MeasuredLoad, value: Option<f64>) -> Reading {
    Reading { load, metric: "a_number", value, limit: Limit::At(80.0) }
}
/// Every load at 10, but this one.
fn all_idle_but(busy: LimitedResource, value: Option<f64>) -> Vec<Reading> {
    let value_of = |resource| if resource == busy { value } else { Some(10.0) };
    EVERY.map(|resource| reading(load(resource), value_of(resource))).into()
}

#[test]
fn a_limit_stops_only_the_reads_that_add_to_what_it_measures() {
    for busy in EVERY {
        for uses in [NOTHING, EXPLAINS_CPU, ReadUse::EVERYTHING] {
            assert_eq!(admit(uses, &all_idle_but(busy, Some(79.9)), 3).unwrap(), EVERY.map(load));
            let answer = admit(uses, &all_idle_but(busy, Some(80.0)), 3);
            if uses.adds_to(busy) {
                let refused = answer.unwrap_err();
                assert_eq!((refused.load(), refused.value), (Some(load(busy)), Some(80.0)));
                assert_eq!((refused.limit, refused.sample_age_seconds), (Some(80.0), Some(3)));
            } else {
                let others: Vec<_> = EVERY.into_iter().filter(|resource| *resource != busy).map(load).collect();
                assert_eq!(answer.unwrap(), others, "the others still wait for it");
            }
        }
    }
}

#[test]
fn a_number_that_nobody_knows_stops_every_read_and_names_no_resource() {
    for unknown in EVERY {
        for uses in [NOTHING, ReadUse::EVERYTHING] {
            let mut readings = all_idle_but(unknown, None);
            let refused = admit(uses, &readings, 3).unwrap_err();
            assert_eq!((refused.load(), refused.resource, refused.value), (None, None, None));
            assert_eq!(refused.metric.as_deref(), Some("a_number"));
            // Too much of something else doesn't hide it, or the reads that don't use that would take it for the cause.
            readings.insert(0, reading(MeasuredLoad { scope: Server, resource: Cpu }, Some(100.0)));
            assert_eq!(admit(uses, &readings, 3).unwrap_err().resource, None);
        }
    }
}

#[test]
fn a_flag_of_the_server_stops_a_read_and_has_no_limit_of_culprits() {
    let flag = |value| [Reading { metric: "a_flag", limit: Limit::Reported, ..reading(load(ServerMemory), value) }];
    assert_eq!(admit(NOTHING, &flag(Some(0.0)), 0).unwrap(), [load(ServerMemory)]);
    let refused = admit(NOTHING, &flag(Some(1.0)), 0).unwrap_err();
    assert_eq!((refused.load(), refused.limit), (Some(load(ServerMemory)), None));
    assert!(refused.is_known());
    assert!(!admit(NOTHING, &flag(None), 0).unwrap_err().is_known());
}

#[test]
fn a_load_with_two_numbers_has_room_only_if_both_are_low() {
    let of_server = MeasuredLoad { scope: Server, resource: Workers };
    let two = |first, second| {
        let numbers = [(load(Workers), first), (of_server, 0.0), (load(Workers), second)];
        admit(NOTHING, &numbers.map(|(load, value)| reading(load, Some(value))), 0).unwrap()
    };
    assert_eq!(two(1.0, 1.0), [load(Workers), of_server]);
    assert_eq!(two(90.0, 1.0), [of_server]);
    assert_eq!(two(1.0, 90.0), [of_server]);
}

#[test]
fn an_unknown_measurement_wins_the_refusal_but_never_fabricates_another_shortage() {
    let mut readings = all_idle_but(Workers, None);
    readings.extend([reading(load(DataReads), Some(84.0)), reading(load(DataReads), Some(82.0))]);
    let checked = check(NOTHING, &readings, 4);
    assert!(!checked.refused_by.unwrap().is_known());
    assert!(checked.measured.passed.is_empty());
    assert_eq!(checked.measured.high.len(), 1);
    assert_eq!(checked.measured.high[0].load(), Some(load(DataReads)));
}
