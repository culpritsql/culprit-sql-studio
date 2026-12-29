//! The log formats that a person can choose. The engines' own lists are the only place that names them.
use culprit_core::supplied_logs::{LogInput, inputs};
use culprit_model::EngineId;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::fmt;

/// A format that one of the engines reads. A saved name that no engine lists is refused.
#[derive(Clone, Copy)]
pub struct NativeLogFormat(&'static LogInput);

impl NativeLogFormat {
    pub fn all() -> impl Iterator<Item = Self> {
        inputs().iter().map(Self)
    }

    pub fn named(name: &str) -> Option<Self> {
        Self::all().find(|format| format.name() == name)
    }

    /// The one format whose files have this extension.
    pub fn for_extension(extension: &str) -> Option<Self> {
        Self::all().find(|format| format.0.names.extension.is_some_and(|own| own.eq_ignore_ascii_case(extension)))
    }

    pub fn extensions() -> impl Iterator<Item = &'static str> {
        inputs().iter().filter_map(|input| input.names.extension)
    }

    pub fn name(self) -> &'static str {
        self.0.names.format
    }

    /// What a person types to choose it.
    pub fn option(self) -> &'static str {
        self.0.names.option
    }

    pub fn engine(self) -> &'static EngineId {
        &self.0.engine
    }

    pub(super) fn input(self) -> &'static LogInput {
        self.0
    }
}

impl fmt::Debug for NativeLogFormat {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(self.name())
    }
}

impl PartialEq for NativeLogFormat {
    fn eq(&self, other: &Self) -> bool {
        self.name() == other.name()
    }
}

impl Eq for NativeLogFormat {}

impl Serialize for NativeLogFormat {
    fn serialize<S: Serializer>(&self, out: S) -> Result<S::Ok, S::Error> {
        out.serialize_str(self.name())
    }
}

impl<'de> Deserialize<'de> for NativeLogFormat {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        let name = String::deserialize(input)?;
        Self::named(&name)
            .ok_or_else(|| de::Error::invalid_value(de::Unexpected::Str(&name), &"a log format that an engine reads"))
    }
}

#[ts_rs::writer]
impl ts_rs::TS for NativeLogFormat {
    type WithoutGenerics = Self;
    type OptionInnerType = Self;
    const IS_ENUM: bool = true;

    fn name(_: &ts_rs::Config) -> String {
        "NativeLogFormat".into()
    }

    fn inline(_: &ts_rs::Config) -> String {
        Self::all().map(|format| format!("{:?}", format.name())).collect::<Vec<_>>().join(" | ")
    }

    fn decl(config: &ts_rs::Config) -> String {
        format!("type NativeLogFormat = {};", Self::inline(config))
    }

    fn decl_concrete(config: &ts_rs::Config) -> String {
        Self::decl(config)
    }

    fn output_path() -> Option<std::path::PathBuf> {
        Some("NativeLogFormat.ts".into())
    }
}
