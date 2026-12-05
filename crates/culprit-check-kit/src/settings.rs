use culprit_model::{Profile, ServerInfo, SettingChange, format, t};

pub fn setting_change(server: &crate::ServerInfo, name: &str, value: &str, profile: &crate::Profile) -> SettingChange {
    // A managed service changes server settings in its own control, not with SQL (`Platform::settings_control`).
    let policy = profile.server_policy(server);
    if let Some(control) = server.platform().and_then(|p| p.settings_control()) {
        if let Some(mut database) = profile.database_setting(policy, name, value) {
            database.how.push(' ');
            database.how.push_str(&t!("support.setting.every_database", control = control));
            return database;
        }
        return SettingChange {
            how: t!("support.setting.in_control", name = name, value = value, control = control),
            sql: None,
        };
    }
    profile.change_setting(policy, name, value)
}

/// Several settings changed together, worded the way [`setting_change`] words one: one sentence naming them all, and
/// the statements, on a server where they run.
pub fn settings_change(server: &ServerInfo, changes: &[(&str, &str)], profile: &crate::Profile) -> SettingChange {
    let Some(((last, last_value), lead)) = changes.split_last() else {
        return SettingChange { how: String::new(), sql: None };
    };
    let each: Vec<SettingChange> = changes.iter().map(|(n, v)| setting_change(server, n, v, profile)).collect();
    let sql: Vec<String> = each.iter().filter_map(|c| c.sql.clone()).collect();
    // On a managed service a setting kept per database is set with SQL, the others in the platform's control: one
    // sentence can't say both, so each says its own.
    let per_database = server.platform().is_some_and(|p| p.settings_control().is_some())
        && changes.iter().any(|(n, v)| profile.database_setting(profile.server_policy(server), n, v).is_some());
    if per_database {
        let how: Vec<String> = each.into_iter().map(|c| c.how).collect();
        return SettingChange { how: how.join(" "), sql: (!sql.is_empty()).then(|| sql.join("\n")) };
    }
    // "a to 1, b to 2 and c": every setting but the last with its value, the last one's said by `setting_change`.
    let mut names: Vec<String> =
        lead.iter().map(|(n, v)| t!("check.config.setting_to", setting = *n, value = *v)).collect();
    names.push(last.to_string());
    let mut change = setting_change(server, &format::list(&names), last_value, profile);
    change.sql = (!sql.is_empty()).then(|| sql.join("\n"));
    change
}
