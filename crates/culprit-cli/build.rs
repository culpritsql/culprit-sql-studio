fn main() {
    // Both updaters pin the same release key. Read the desktop config at build time so the CLI ships only the key.
    let config = "../../app/src-tauri/tauri.conf.json";
    println!("cargo:rerun-if-changed={config}");
    let config: serde_json::Value =
        serde_json::from_slice(&std::fs::read(config).expect("desktop config")).expect("valid desktop config");
    let key = config["plugins"]["updater"]["pubkey"].as_str().expect("desktop updater public key");
    println!("cargo:rustc-env=CULPRIT_UPDATER_PUBLIC_KEY={key}");
}
