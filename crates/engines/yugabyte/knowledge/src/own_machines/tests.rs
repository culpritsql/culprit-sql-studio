use super::*;
use crate::{
    evidence::{root_tracker, unavailable_node},
    reads::resources::reading,
};
use culprit_model::LocalizedText;

type Fact = YugabyteFact<()>;

const GB: f64 = 1024.0 * 1024.0 * 1024.0;

fn node(name: &str, available: f64, cpu: f64, process: f64) -> NodeResource {
    NodeResource {
        available: true,
        cpu_user_fraction: Some(cpu),
        cpu_system_fraction: Some(0.0),
        host_memory_total_bytes: Some(16.0 * GB),
        host_memory_available_bytes: Some(available * GB),
        process_memory: Some(root_tracker(Some(process * GB), Some(MemoryLimit::Bytes(8.0 * GB)), None)),
        ..unavailable_node(name.into())
    }
}

fn read(minute: u32, nodes: Vec<NodeResource>) -> Fact {
    let at = format!("2026-03-04T10:{minute:02}:00Z");
    Fact::NodeResources(Box::new(reading(at.clone(), at, nodes)))
}

fn said(facts: &[Fact]) -> Vec<String> {
    Fact::over_time(&facts.iter().collect::<Vec<_>>()).iter().map(Message::render).collect()
}

#[test]
fn a_period_names_the_worst_moment_of_every_node_and_of_every_measurement() {
    let unlimited = NodeResource {
        process_memory: Some(root_tracker(Some(GB), Some(MemoryLimit::Unlimited), None)),
        cpu_user_fraction: None,
        ..node("n2", 9.0, 0.5, 1.0)
    };
    let said = said(&[
        read(1, vec![node("n1", 4.0, 0.25, 7.0), unlimited]),
        read(2, vec![node("n1", 1.0, 0.5, 2.0), unavailable_node("n2".into())]),
        read(3, vec![node("n1", 1.0, 0.97, 2.0)]),
    ]);
    let [period, first, second] = &said[..] else { panic!("{said:#?}") };
    assert!(period.contains("3 times") && period.contains("10:01:00") && period.contains("10:03:00"), "{period}");
    assert_eq!(
        first,
        "Node n1 had the least memory left at 2026-03-04T10:02:00Z: 1.0 GB of its 16.0 GB were available. Its CPU was \
         busiest at 2026-03-04T10:03:00Z, with 97% in use. YB-TServer came closest to its own memory limit there at \
         2026-03-04T10:01:00Z: it kept 7.0 GB of 8.0 GB."
    );
    assert!(second.contains("How busy its CPU was isn't known."), "{second}");
    assert!(!second.contains("YB-TServer"), "without a limit it can't come close to it: {second}");
    assert!(second.ends_with("The node gave no numbers once."), "{second}");
}

#[test]
fn a_period_says_how_often_nobody_knew_and_why() {
    let refused = |minute| {
        let Fact::NodeResources(mut empty) = read(minute, Vec::new()) else { unreachable!() };
        empty.notes = vec![LocalizedText::new(message!("machines.yugabyte.refused"))];
        Fact::NodeResources(empty)
    };
    let facts = [read(1, vec![node("n1", 4.0, 0.25, 7.0)]), refused(2), refused(3)];
    let last = said(&facts).pop().unwrap();
    assert!(last.starts_with("2 of these reads found no node, the last one at 2026-03-04T10:03:00Z."), "{last}");
    assert!(last.ends_with("what the nodes had left isn't known."), "{last}");
    assert!(said(&[]).is_empty(), "nobody asked");
}
