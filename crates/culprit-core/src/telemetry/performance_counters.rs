//! Backend-native counter vocabulary and selection live once; a name never substitutes for its native type.
#[cfg(test)]
mod mssql {
    mod database {
        mod tests;
    }
    mod resource_governor {
        mod tests;
    }
}

#[cfg(test)]
mod tests;
