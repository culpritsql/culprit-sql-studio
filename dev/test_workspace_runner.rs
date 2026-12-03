//! Standalone entry used by Python development scripts. It has no Cargo dependencies.
#[allow(dead_code)] // Python owns this runner's temporary directory across calls.
mod test_workspace;

fn main() -> std::io::Result<()> {
    let mut arguments = std::env::args_os().skip(1);
    let program = arguments.next().ok_or_else(|| std::io::Error::other("expected a program to run"))?;
    let home = std::env::current_exe()?.with_file_name("workspace");
    if !home.is_dir() {
        return Err(std::io::Error::other("expected a private fixture workspace next to the launcher"));
    }
    let mut command = test_workspace::isolated_command(program, &home);
    command.args(arguments);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // The caller's timeout owns this PID. Replace it with the command being timed.
        Err(command.exec())
    }
    #[cfg(not(unix))]
    {
        let status = command.status()?;
        std::process::exit(status.code().unwrap_or(1));
    }
}
