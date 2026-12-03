#[path = "../../../dev/test_workspace.rs"]
mod isolation;

pub(crate) use isolation::{Home, home};

pub(crate) fn cli(home: &Home) -> std::process::Command {
    home.command(env!("CARGO_BIN_EXE_culprit"))
}

#[test]
fn fixtures_with_the_same_tag_own_distinct_directories() {
    let first = home("identical-test-tag");
    let sentinel = first.0.join("sentinel");
    std::fs::write(&sentinel, b"belongs to the first fixture").unwrap();
    let second = home("identical-test-tag");
    assert_ne!(first.0, second.0);
    let second_path = second.0.clone();
    drop(second);
    assert!(!second_path.exists());
    assert_eq!(std::fs::read(sentinel).unwrap(), b"belongs to the first fixture");
}
