//! Private experimental receipts do not constitute source cost approval.
use std::path::{Path, PathBuf};

const MAX_RECEIPT_BYTES: usize = 4 * 1024 * 1024;

pub fn receipt_directory() -> PathBuf {
    let path =
        PathBuf::from(std::env::var("CULPRIT_NATIVE_COST_RECEIPT_DIR").expect("explicit private receipt directory"));
    assert!(path.is_absolute() && path.is_dir() && !path.symlink_metadata().unwrap().file_type().is_symlink());
    path
}

pub fn save_cost_receipt(directory: &Path, name: &str, value: &serde_json::Value) -> culprit_model::Result<()> {
    use std::io::Write;
    let path = directory.join(format!("{name}.json"));
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    // Whoever reads the log of a job sees that the server isn't at fault.
    let failed = |why: String| culprit_model::Error::invalid(format!("the receipt {name} can't be written: {why}"));
    let mut output = options.open(path).map_err(|error| failed(error.to_string()))?;
    let bytes = serde_json::to_vec_pretty(value).map_err(|error| failed(error.to_string()))?;
    if bytes.len() > MAX_RECEIPT_BYTES {
        return Err(failed(format!("it has {} bytes", bytes.len())));
    }
    output.write_all(&bytes).and_then(|_| output.sync_all()).map_err(|error| failed(error.to_string()))
}
