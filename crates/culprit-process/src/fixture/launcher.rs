//! Standalone launcher for development scripts compiled with rustc and no Cargo dependencies.
#[path = "../base_env.rs"]
mod base_env;
#[path = "isolation.rs"]
mod isolation;

use std::io;

// The Python tools supply only fixture passwords and build settings. User CLI
// configuration, keychain switches and unrelated credentials stay outside.
const DEVELOPMENT_ENV: &[&str] = &[
    "CULPRIT_FIXTURE_READER",
    "CULPRIT_SOURCE_PASSWORD",
    "CARGO_HOME",
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_JOBS",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "RUSTFLAGS",
    "LLVM_PROFILE_FILE",
    "SDKROOT",
    "MACOSX_DEPLOYMENT_TARGET",
];

#[allow(clippy::disallowed_types, reason = "culprit-process owns the standalone launcher")]
pub fn run() -> io::Result<()> {
    let mut arguments = std::env::args_os().skip(1);
    let program = arguments.next().ok_or_else(|| io::Error::other("expected a program to run"))?;
    let home = std::env::current_exe()?.with_file_name("workspace");
    if !std::fs::symlink_metadata(&home).is_ok_and(|entry| entry.is_dir()) {
        return Err(io::Error::other("expected a private fixture workspace next to the launcher"));
    }
    let mut command = std::process::Command::new(program);
    command.args(arguments).env_clear();
    for &name in base_env::BASE_ENV.iter().chain(isolation::TEST_RUNTIME_ENV).chain(DEVELOPMENT_ENV) {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command.envs(isolation::workspace_environment(&home));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Python owns this PID and its deadline.
        Err(command.exec())
    }
    #[cfg(not(unix))]
    {
        let status = command.status()?;
        std::process::exit(status.code().unwrap_or(1));
    }
}
