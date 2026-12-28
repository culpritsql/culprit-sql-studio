use super::{Written, is_of_one_engine, shipped};

#[test]
fn projecting_a_scan_requires_a_writer_outside_the_test_fixture() {
    let source = r#"
        fn bind(read: Read, fields: &mut Fields) {
            (fields.workload, native.workload) = split(read)?;
            fields.events.push(read.event);
            fields.options.as_ref();
            fields.settings = read.settings.clone();
        }
        #[cfg(test)]
        fn example(fields: &mut Fields) {
            fields.options = Some(sample());
        }
    "#;
    let mut written = Written::default();
    written.read(&shipped(source.parse().unwrap()));
    let fills = |field| written.fills(field, |_| true);
    assert!(fills("workload"));
    assert!(fills("events"));
    assert!(!fills("options"), "reading a field or setting it only in a fixture is insufficient");
    assert!(!fills("settings"), "copying settings requires a writer upstream");
}

#[test]
fn only_engine_evidence_is_removed_when_changing_the_engine_of_a_scan() {
    for pointer in ["/tables/0/native", "/indexes/0/advice_engine", "/fixes/0/sql"] {
        assert!(is_of_one_engine(pointer), "{pointer}");
        assert!(!is_of_one_engine(&format!("/message/arguments{pointer}")), "{pointer}");
    }
    for pointer in ["/workload/queries/0/sql", "/fixes/0/title", "/tables/0/name"] {
        assert!(!is_of_one_engine(pointer), "{pointer}");
    }
}
