use rusqlite::params;

use crate::records::{PluginActionRow, PluginGrantRow, PluginRow, RowError};

use super::{DbError, SynraDb};

mod actions;
mod backup;
mod catalog;
pub use catalog::PluginCatalogEntry;
mod grants;
mod state;
