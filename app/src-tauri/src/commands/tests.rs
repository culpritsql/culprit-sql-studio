//! A name can move to another server while a window is open. A command takes the connection as it was shown
//! (`SavedConnectionTarget`), or the exact report on screen, which belongs to one server.

/// Saved queries and files have names of their own.
const NOT_A_CONNECTION: &[&str] = &["delete_saved_query", "saved_query_ran", "save_file"];

/// Every command the app registers, as (module, command).
fn registered(app: &str) -> Vec<(&str, &str)> {
    let list = app.split_once("generate_handler![").unwrap().1.split_once(']').unwrap().0;
    list.split(',').filter_map(|path| path.trim().rsplit_once("::")).collect()
}

fn takes_a_bare_name(module: &str, command: &str) -> bool {
    let declared = module.split("#[tauri::command").skip(1).find_map(|declared| {
        let signature = declared.split_once("fn ")?.1.split(['{', ';']).next()?;
        signature.strip_prefix(command)?.strip_prefix('(')
    });
    let parameters = declared.unwrap_or_else(|| panic!("{command} is registered, and its declaration wasn't found"));
    let kind = |wanted: &str| {
        let mut all = parameters.split(',').filter_map(|parameter| parameter.split_once(':'));
        all.find(|(name, _)| name.trim() == wanted).map(|(_, kind)| kind)
    };
    let names_one = ["name", "connection", "alias", "connection_name"]
        .into_iter()
        .filter_map(kind)
        .any(|kind| kind.contains("String") || kind.contains("str"));
    names_one && !NOT_A_CONNECTION.contains(&command)
}

fn chooses_by_name(module: &str) -> bool {
    let code: String = module.split("#[cfg(test)]\nmod ").next().unwrap().split_whitespace().collect();
    code.contains("connections().select(") || code.contains("connections.select(")
}

#[test]
fn every_command_acts_on_the_connection_that_was_shown() {
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let app = std::fs::read_to_string(source.join("lib.rs")).unwrap();
    let mut found = Vec::new();
    for (module, command) in registered(&app) {
        let text = std::fs::read_to_string(source.join(module.replace("::", "/")).with_extension("rs")).unwrap();
        if takes_a_bare_name(&text, command) {
            found.push(format!("{module}::{command} takes a bare connection name"));
        }
        if chooses_by_name(&text) {
            found.push(format!("{module} chooses a connection by its name alone"));
        }
    }
    assert_eq!(found, Vec::<String>::new());
}

#[test]
fn a_command_that_takes_only_a_name_is_reported() {
    let read = |parameters: &str| {
        let helper = "#[cfg(test)]\nfn shown() {}\n";
        format!("{helper}#[tauri::command]\npub(crate) async fn read(ws: Ws<'_>, {parameters}) -> Result<()> {{}}")
    };
    for bad in
        ["name: String", "connection: String", "name: Option<String>, limit: u32", "name: String, report_id: String"]
    {
        assert!(takes_a_bare_name(&read(bad), "read"), "{bad}");
    }
    for good in [
        "target: SavedConnectionTarget",
        "target: SavedConnectionTarget, report_id: String",
        "connection: WarehouseConnectionRef",
    ] {
        assert!(!takes_a_bare_name(&read(good), "read"), "{good}");
    }
    assert!(chooses_by_name("ws.connections()\n    .select(&statement.name)?;"));
    assert_eq!(registered("generate_handler![\n a::b::read,\n c::write\n]"), [("a::b", "read"), ("c", "write")]);
}

#[test]
#[should_panic(expected = "write is registered")]
fn a_command_the_guard_cannot_find_is_a_failure() {
    takes_a_bare_name("#[tauri::command]\nfn read(name: String) {}", "write");
}
