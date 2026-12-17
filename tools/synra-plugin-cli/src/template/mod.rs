//! Pure project descriptions shared by preview, project creation and the authoring tests.
//! Both projects use the same lifecycle, Cargo workspace and package layout.
//! Native projects add a stateful guest page. The host owns rendering and permissions.

mod files;
mod kind;
mod scaffold;

pub use kind::TemplateKind;
pub use scaffold::{Scaffold, ScaffoldError, ScaffoldFile};

#[cfg(test)]
mod tests;
