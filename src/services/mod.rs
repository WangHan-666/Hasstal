//! Services orchestrate the core: detection, scanning, uninstalling, cleanup, quarantine
//! and history. Long operations run as background jobs through [`task::TaskRunner`].

pub mod platform;
pub mod task;

pub use platform::Platform;
pub use task::{JobHandle, JobState, ProgressSender, TaskRunner};
pub mod app_service;
pub mod cleanup_service;
pub mod component_service;
pub mod history_service;
pub mod quarantine_service;
pub mod scanner_service;
pub mod uninstall_service;
