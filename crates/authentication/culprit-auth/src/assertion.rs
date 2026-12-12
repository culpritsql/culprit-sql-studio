//! A workload assertion is a rotating projection. Static credentials and configuration
//! have separate readers and never use this link policy.
use crate::Secret;
#[cfg(not(unix))]
use std::fs::File;
use std::{io::Read, path::Path};
use zeroize::Zeroizing;

#[cfg(unix)]
mod projection;
#[cfg(unix)]
use projection::open;

const MAX_ASSERTION_BYTES: u64 = 32 * 1024;

/// No path, token or operating system diagnostic crosses the provider boundary.
#[derive(Debug)]
pub struct AssertionUnavailable;

/// Reopen on every refresh to observe an atomic volume update. Read and verify the same handle.
pub fn read_workload_assertion(path: &Path) -> Result<Secret, AssertionUnavailable> {
    if !path.is_absolute() {
        return Err(AssertionUnavailable);
    }
    let file = open(path).ok_or(AssertionUnavailable)?;
    let metadata = file.metadata().map_err(|_| AssertionUnavailable)?;
    if !metadata.is_file() || metadata.len() > MAX_ASSERTION_BYTES {
        return Err(AssertionUnavailable);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_ASSERTION_BYTES as usize + 1));
    file.take(MAX_ASSERTION_BYTES + 1).read_to_end(&mut bytes).map_err(|_| AssertionUnavailable)?;
    if bytes.len() as u64 > MAX_ASSERTION_BYTES {
        return Err(AssertionUnavailable);
    }
    let token = std::str::from_utf8(&bytes).map_err(|_| AssertionUnavailable)?.trim_ascii();
    if token.is_empty() || !token.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(AssertionUnavailable);
    }
    Ok(Secret::from(token))
}

#[cfg(windows)]
fn open(path: &Path) -> Option<File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let file = File::options().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path).ok()?;
    (file.metadata().ok()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0).then_some(file)
}

#[cfg(not(any(unix, windows)))]
fn open(_path: &Path) -> Option<File> {
    None
}

#[cfg(test)]
mod tests;
