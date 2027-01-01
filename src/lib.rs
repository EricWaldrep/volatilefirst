//! VolatileFirst library: platform-independent forensic core plus host collectors.

pub mod cli;
pub mod core;
pub mod error;
pub mod platform;
pub mod version;

pub use core::runner::{run_collection, CollectionConfig, CollectionReport};
pub use error::{Result, VfError};
