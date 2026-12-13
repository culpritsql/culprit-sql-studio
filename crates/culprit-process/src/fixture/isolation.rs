//! Pure std workspace settings shared with the stand-alone development launcher.
use std::ffi::OsStr;
use std::path::Path;

pub const TEST_RUNTIME_ENV: &[&str] =
    &["PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "DYLD_FALLBACK_LIBRARY_PATH", "LLVM_PROFILE_FILE"];

pub fn workspace_environment(home: &Path) -> [(&'static str, &OsStr); 2] {
    [("CULPRIT_HOME", home.as_os_str()), ("CULPRIT_KEYCHAIN", OsStr::new("off"))]
}
