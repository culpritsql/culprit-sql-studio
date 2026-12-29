//! `dev/generated_bindings.py` gets the workspace's types from here. In the workspace itself the writer would be one of
//! its unit tests, and all of those would have to be compiled for it.

#[cfg(test)]
#[ts_rs::writer]
#[test]
fn export_types() {
    if let Some(folder) = std::env::var_os("TS_RS_EXPORT_DIR") {
        culprit_workspace::export_types(&ts_rs::Config::new().with_out_dir(folder)).unwrap();
    }
}
