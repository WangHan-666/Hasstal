//! Pages of the application. Every page receives the application state and draws itself;
//! pages never read the registry or the file system directly, they use the services.
#![allow(clippy::too_many_arguments)]

pub mod about;
pub mod cleanup;
pub mod components;
pub mod dashboard;
pub mod deep;
pub mod history;
pub mod installed;
pub mod leftovers;
pub mod quarantine;
pub mod settings;
