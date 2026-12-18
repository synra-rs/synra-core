/// Both templates export one component. Only native projects implement a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum TemplateKind {
    /// Wasm only. No interface.
    Headless,
    /// Stateful Wasm with controls rendered by the host.
    Native,
}

impl TemplateKind {
    /// The word a user types and the manifest does not use.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Headless => "headless",
            Self::Native => "native",
        }
    }

    /// Every kind, for a table-driven test.
    #[must_use]
    pub const fn all() -> [Self; 2] {
        [Self::Headless, Self::Native]
    }

    /// Runtime artifacts declared by this supported template.
    pub(super) const fn blocks(self) -> &'static str {
        match self {
            Self::Headless => {
                r#""runtime": {
    "headless": {
      "artifact": "plugin.wasm",
      "stateful": false
    }
  }"#
            }
            Self::Native => {
                r#""runtime": {
    "headless": {
      "artifact": "plugin.wasm",
      "stateful": true
    },
    "view": {
      "protocol": 1,
      "entry": "overview",
      "bindings": ["increment"]
    }
  }"#
            }
        }
    }
}
