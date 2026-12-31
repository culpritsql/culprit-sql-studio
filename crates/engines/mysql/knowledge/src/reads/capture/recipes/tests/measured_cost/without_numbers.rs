//! The approved reads whose cost nobody can look up, with the reason. `dev/budgets.toml` counts them, and that number only
//! goes down.

pub(super) const WITHOUT_NUMBERS: &[(&str, &[&str])] = &[(
    "It asks about a member that has left its group, and no group has been measured with one yet.",
    &["mysql.group-member-log"],
)];
