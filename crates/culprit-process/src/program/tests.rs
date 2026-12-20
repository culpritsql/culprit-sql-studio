use super::*;
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "culprit-cli-path-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn cli(&self, dir: &str, name: &str) -> PathBuf {
        let path = self.0.join(dir).join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, b"test CLI").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        path
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn child_path(command: &Command) -> OsString {
    command.get_envs().find(|(key, _)| *key == "PATH").unwrap().1.unwrap().into()
}

#[test]
fn windows_openssh_is_found_without_relying_on_the_gui_path() {
    let temp = Temp::new();
    let chosen = temp.cli("Windows/System32/OpenSSH", "ssh.exe");
    let paths = locations(Cli::Ssh, Platform::Windows, None, |key| {
        (key == "SystemRoot").then(|| temp.0.join("Windows").into_os_string())
    });
    assert_eq!(build(Cli::Ssh, Platform::Windows, None, &paths).unwrap().get_program(), chosen);
}

#[test]
fn relative_path_entries_and_missing_tools_cannot_fall_back_to_the_current_directory() {
    let temp = Temp::new();
    let inherited = std::env::join_paths([PathBuf::from("."), PathBuf::from("relative-tools")]).unwrap();
    assert!(build(Cli::Ssh, Platform::Windows, Some(&inherited), &[]).is_err());
    let chosen = temp.cli("absolute-tools", "ssh.exe");
    assert_eq!(
        build(Cli::Ssh, Platform::Windows, Some(&inherited), &[temp.0.join("absolute-tools")]).unwrap().get_program(),
        chosen
    );
}

#[test]
fn inherited_path_precedes_fallbacks_and_is_extended_only_for_the_child() {
    let temp = Temp::new();
    let chosen = temp.cli("custom", "az");
    temp.cli("fallback", "az");
    let inherited = std::env::join_paths([temp.0.join("custom")]).unwrap();
    let original = std::env::var_os("PATH");
    let command = build(Cli::Azure, Platform::Linux, Some(&inherited), &[temp.0.join("fallback")]).unwrap();
    assert_eq!(command.get_program(), chosen);
    assert_eq!(
        std::env::split_paths(&child_path(&command)).collect::<Vec<_>>(),
        vec![temp.0.join("custom"), temp.0.join("fallback")]
    );
    assert_eq!(std::env::var_os("PATH"), original);
}

#[test]
fn gui_paths_find_user_installs() {
    for platform in [Platform::Macos, Platform::Linux] {
        let temp = Temp::new();
        let chosen = temp.cli(".local/bin", "aws");
        let paths = locations(Cli::Aws, platform, Some(&temp.0), |_| None);
        let command = build(Cli::Aws, platform, None, &paths).unwrap();
        assert_eq!(command.get_program(), chosen);
    }
}

#[cfg(unix)]
#[test]
fn macos_locations_include_both_homebrew_install_prefixes() {
    let paths = locations(Cli::Azure, Platform::Macos, None, |_| None);
    assert!(paths.contains(&PathBuf::from("/opt/homebrew/bin")) && paths.contains(&PathBuf::from("/usr/local/bin")));
}

#[test]
fn windows_installer_locations_include_batch_launchers_and_per_user_aws() {
    let temp = Temp::new();
    let az = temp.cli("Program Files/Microsoft SDKs/Azure/CLI2/wbin", "az.cmd");
    let aws = temp.cli("Local AppData/Programs/Amazon/AWSCLIV2", "aws.exe");
    let env = |key: &str| match key {
        "ProgramFiles" => Some(temp.0.join("Program Files").into_os_string()),
        "LOCALAPPDATA" => Some(temp.0.join("Local AppData").into_os_string()),
        _ => None,
    };
    for (cli, expected) in [(Cli::Azure, az), (Cli::Aws, aws)] {
        let paths = locations(cli, Platform::Windows, None, env);
        assert_eq!(build(cli, Platform::Windows, None, &paths).unwrap().get_program(), expected);
    }
}

#[test]
fn windows_path_executables_override_installer_defaults() {
    let temp = Temp::new();
    let chosen = temp.cli("portable tools", "az.exe");
    temp.cli("system", "az.cmd");
    let path = std::env::join_paths([temp.0.join("portable tools")]).unwrap();
    assert_eq!(
        build(Cli::Azure, Platform::Windows, Some(&path), &[temp.0.join("system")]).unwrap().get_program(),
        chosen
    );
}

#[test]
fn xdg_bin_home_and_windows_system_installers_are_found() {
    let temp = Temp::new();
    let aws = temp.cli("xdg bin", "aws");
    let paths = locations(Cli::Aws, Platform::Linux, None, |key| {
        (key == "XDG_BIN_HOME").then(|| temp.0.join("xdg bin").into_os_string())
    });
    assert_eq!(build(Cli::Aws, Platform::Linux, None, &paths).unwrap().get_program(), aws);

    for (cli, variable, dir, name) in [
        (Cli::Azure, "ProgramFiles(x86)", "Program Files (x86)/Microsoft SDKs/Azure/CLI2/wbin", "az.cmd"),
        (Cli::Aws, "ProgramW6432", "Program Files/Amazon/AWSCLIV2", "aws.exe"),
    ] {
        let expected = temp.cli(dir, name);
        let paths = locations(cli, Platform::Windows, None, |key| {
            (key == variable).then(|| {
                temp.0
                    .join(if variable == "ProgramFiles(x86)" { "Program Files (x86)" } else { "Program Files" })
                    .into_os_string()
            })
        });
        assert_eq!(build(cli, Platform::Windows, None, &paths).unwrap().get_program(), expected);
    }
}

#[cfg(any(unix, windows))]
#[tokio::test]
async fn resolved_launchers_run_from_paths_with_spaces_and_preserve_arguments() {
    let temp = Temp::new();
    let directory = temp.0.join("tools & spaces");
    std::fs::create_dir(&directory).unwrap();
    #[cfg(unix)]
    let (path, expected) = {
        // A concurrent fork can retain a writable handle to a newly written script until exec.
        // Link the checked-in fixture. System utilities can reject an alias such as `az`.
        let path = directory.join("az");
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/argv.sh");
        std::os::unix::fs::symlink(fixture, &path).unwrap();
        (path, "alpha beta\nnext\n")
    };
    #[cfg(windows)]
    let (path, expected) = {
        let path = directory.join("az.cmd");
        std::fs::write(
            &path,
            "@echo off\r\nif not \"%~1\"==\"alpha beta\" exit /b 7\r\nif not \"%~2\"==\"next\" exit /b 8\r\necho fixture ok\r\n",
        )
        .unwrap();
        (path, "fixture ok\r\n")
    };
    let mut command = build(Cli::Azure, Platform::current(), None, &[directory]).unwrap();
    assert_eq!(command.get_program(), path);
    command.args(["alpha beta", "next"]);
    let output = crate::run_output(command).await.unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(String::from_utf8(output.stdout).unwrap(), expected);
}

#[test]
fn a_new_install_is_found_without_restarting_or_loading_shell_profiles() {
    let temp = Temp::new();
    let paths = vec![temp.0.join("tools")];
    assert!(build(Cli::Azure, Platform::Linux, None, &paths).is_err());
    let installed = temp.cli("tools", "az");
    assert_eq!(build(Cli::Azure, Platform::Linux, None, &paths).unwrap().get_program(), installed);
}

#[cfg(unix)]
#[test]
fn nonexecutable_files_do_not_hide_a_working_fallback() {
    use std::os::unix::fs::PermissionsExt;
    let temp = Temp::new();
    let invalid = temp.cli("bad", "az");
    let chosen = temp.cli("good", "az");
    std::fs::set_permissions(&invalid, std::fs::Permissions::from_mode(0o644)).unwrap();
    let path = std::env::join_paths([temp.0.join("bad")]).unwrap();
    assert_eq!(build(Cli::Azure, Platform::Linux, Some(&path), &[temp.0.join("good")]).unwrap().get_program(), chosen);
}

#[tokio::test]
async fn plain_ssh_omits_aws_cli_environment() {
    const CHILD: &str = "CULPRIT_TEST_PLAIN_SSH_ENV";
    if std::env::var_os(CHILD).is_none() {
        let mut child = crate::fixture::test_process_command("program::tests::plain_ssh_omits_aws_cli_environment");
        child
            .env(CHILD, "1")
            .env("AWS_PROFILE", "canary-profile")
            .env("AWS_SHARED_CREDENTIALS_FILE", "/tmp/canary-aws-credentials")
            .env("AWS_CONFIG_FILE", "/tmp/canary-aws-config");
        let output = crate::run_output(child).await.unwrap();
        assert!(output.status.success(), "plain SSH child test failed: {}", String::from_utf8_lossy(&output.stderr));
        return;
    }
    let temp = Temp::new();
    temp.cli("bin", "ssh");
    let command = build(Cli::Ssh, Platform::Linux, None, &[temp.0.join("bin")]).unwrap();
    let leaked: Vec<_> = command
        .get_envs()
        .filter_map(|(key, value)| {
            let name = key.to_str()?;
            (value.is_some() && AWS_CLI_ENV.contains(&name)).then_some(name.to_owned())
        })
        .collect();
    assert!(leaked.is_empty(), "plain SSH must not inherit AWS_CLI_ENV variables: {leaked:?}");
}

#[tokio::test]
async fn ssm_ssh_forwards_aws_cli_environment_only_when_enabled() {
    const CHILD: &str = "CULPRIT_TEST_SSM_SSH_ENV";
    if std::env::var_os(CHILD).is_none() {
        let mut child = crate::fixture::test_process_command(
            "program::tests::ssm_ssh_forwards_aws_cli_environment_only_when_enabled",
        );
        child
            .env(CHILD, "1")
            .env("AWS_PROFILE", "ssm-profile")
            .env("AWS_SHARED_CREDENTIALS_FILE", "/tmp/ssm-aws-credentials");
        let output = crate::run_output(child).await.unwrap();
        assert!(output.status.success(), "SSM SSH child test failed: {}", String::from_utf8_lossy(&output.stderr));
        return;
    }
    let temp = Temp::new();
    temp.cli("bin", "ssh");
    let ssm = build(Cli::SshViaSessionManager, Platform::Linux, None, &[temp.0.join("bin")]).unwrap();
    assert!(ssm.get_envs().any(|(k, v)| k == "AWS_PROFILE" && v == Some(OsStr::new("ssm-profile"))));
    assert!(
        ssm.get_envs()
            .any(|(k, v)| k == "AWS_SHARED_CREDENTIALS_FILE" && v == Some(OsStr::new("/tmp/ssm-aws-credentials")))
    );
    let plain = build(Cli::Ssh, Platform::Linux, None, &[temp.0.join("bin")]).unwrap();
    assert!(plain.get_envs().all(|(k, _)| !AWS_CLI_ENV.contains(&k.to_str().unwrap_or(""))));
}

#[test]
fn aws_command_resolves_absolute_executable_and_drops_relative_path_entries() {
    let temp = Temp::new();
    let platform = Platform::current();
    let chosen = temp.cli("aws-cli", Cli::Aws.names(platform)[0]);
    let relative = std::env::join_paths([PathBuf::from("."), PathBuf::from("rel-bin")]).unwrap();
    assert!(build(Cli::Aws, platform, Some(&relative), &[]).is_err());
    let dir = temp.0.join("aws-cli");
    let command = build(Cli::Aws, platform, Some(&relative), std::slice::from_ref(&dir)).unwrap();
    assert_eq!(command.get_program(), chosen);
    assert_eq!(std::env::split_paths(&child_path(&command)).collect::<Vec<_>>(), vec![dir]);
}

#[test]
fn windows_aws_package_managers_use_configured_or_default_directories() {
    for (variable, directory, install) in [
        ("SCOOP", "scoop-root", "scoop-root/shims"),
        ("ChocolateyInstall", "choco-root", "choco-root/bin"),
        ("ProgramData", "shared", "shared/chocolatey/bin"),
        ("", "", "scoop/shims"),
    ] {
        let temp = Temp::new();
        let chosen = temp.cli(install, "aws.exe");
        let paths = locations(Cli::Aws, Platform::Windows, Some(&temp.0), |key| {
            (key == variable).then(|| temp.0.join(directory).into_os_string())
        });
        assert_eq!(build(Cli::Aws, Platform::Windows, None, &paths).unwrap().get_program(), chosen);
    }
}
