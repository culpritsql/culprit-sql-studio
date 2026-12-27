//! SQL Server and Azure SQL operational report preparation.

pub(super) mod operational_sections;

// These go through Core's whole preparation. The rules themselves are tested where SQL Server keeps them.
#[cfg(test)]
mod change_capture {
    mod tests;
}
#[cfg(test)]
mod completed_spills {
    mod tests;
}
#[cfg(test)]
mod counter_ratios {
    mod tests;
}
#[cfg(test)]
mod database_properties {
    mod tests;
}
