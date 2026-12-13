use super::{FIXTURE_TIMEOUT, Fixture, home};
use std::ffi::OsStr;
use std::io;
use std::time::Duration;

fn child(mode: &str) -> Fixture {
    Fixture::test("tests::child_fixture").env("CULPRIT_TEST_PROCESS_CHILD", mode)
}

#[test]
fn programs_and_reentered_tests_use_the_same_isolated_workspace() {
    let home = home("child-environment");
    let program = home.command(std::env::current_exe().unwrap());
    for command in [program.0, home.test_process_command("tests::child_fixture")] {
        let vars = command.get_envs().collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(vars[OsStr::new("CULPRIT_HOME")], Some(home.path().as_os_str()));
        assert_eq!(vars[OsStr::new("CULPRIT_KEYCHAIN")], Some(OsStr::new("off")));
        assert!(vars.keys().all(|key| {
            let name = key.to_string_lossy();
            !name.starts_with("CULPRIT_") || matches!(name.as_ref(), "CULPRIT_HOME" | "CULPRIT_KEYCHAIN")
        }));
    }
}

#[tokio::test]
async fn closing_input_returns_the_unread_response_and_the_other_pipe() {
    let ((), output) = child("interactive")
        .interact(FIXTURE_TIMEOUT, async |channel| {
            let mut line = String::new();
            loop {
                line.clear();
                assert_ne!(channel.read_line(&mut line).await?, 0, "helper did not request input");
                if line.trim_end() == "AWAITING_INPUT" {
                    break;
                }
            }
            channel.send(b"fixture input").await
        })
        .await
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("INPUT_CONFIRMED"));
    assert!(!stdout.contains("AWAITING_INPUT"));
    assert!(String::from_utf8(output.stderr).unwrap().contains("fixture diagnostic"));
}

#[tokio::test]
async fn synchronous_fixtures_close_or_hold_input_even_inside_a_runtime() {
    let output = child("interactive").output_with_input(b"fixture input").unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8(output.stdout).unwrap().contains("INPUT_CONFIRMED"));
    let stalled = child("interactive").output_with_open_input(Duration::from_millis(150)).unwrap_err();
    assert_eq!(stalled.kind(), io::ErrorKind::TimedOut);
}

#[tokio::test]
async fn an_interactive_helper_cannot_overrun_either_output_limit() {
    for mode in ["large", "large-stderr"] {
        let error = child(mode).interact(FIXTURE_TIMEOUT, async |_| Ok(())).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert!(!error.to_string().contains("private-cli-diagnostic"));
    }
}
