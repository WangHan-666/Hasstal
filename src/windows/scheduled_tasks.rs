//! Scheduled task enumeration and management through the Task Scheduler 2.0 COM API.
//!
//! Only the task metadata that matters for ownership analysis is extracted (action
//! executable, arguments, working directory, author); the full XML can be exported as
//! a backup before a task is disabled or deleted.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::utils::Result;

/// Describes one registered scheduled task.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskInfo {
    /// Task name (last path component).
    pub name: String,
    /// Full task path, e.g. `\Microsoft\Windows\Application Experience\MicrosoftCompatibilityAppraiser`.
    pub path: String,
    pub enabled: bool,
    /// Human-readable state (`Ready`, `Running`, `Disabled`, ...).
    pub state: String,
    pub executable: Option<String>,
    pub arguments: Option<String>,
    pub working_directory: Option<String>,
    pub author: Option<String>,
    pub description: Option<String>,
}

/// Task Scheduler operations.
pub trait TaskController: Send + Sync {
    fn list(&self) -> Result<Vec<TaskInfo>>;
    fn set_enabled(&self, path: &str, enabled: bool) -> Result<()>;
    fn delete(&self, path: &str) -> Result<()>;
    /// Export the task definition XML (used as a backup).
    fn export_xml(&self, path: &str) -> Result<String>;
}

/// Action/identity fields extracted from a task definition XML.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TaskExec {
    pub executable: Option<String>,
    pub arguments: Option<String>,
    pub working_directory: Option<String>,
    pub author: Option<String>,
    pub description: Option<String>,
}

/// Extract the `<Exec>` action and descriptive fields from Task Scheduler XML.
///
/// A small hand-written scanner is used on purpose: task XML is machine generated and
/// well formed, and avoiding a general XML parser keeps the dependency surface small.
/// Malformed input simply yields `None` fields.
pub fn parse_task_xml(xml: &str) -> TaskExec {
    let first_exec = xml.find("<Exec").map(|start| {
        let end = xml[start..]
            .find("</Exec>")
            .map_or(xml.len(), |offset| start + offset + "</Exec>".len());
        &xml[start..end]
    });
    let exec = first_exec.unwrap_or("");
    TaskExec {
        executable: inner_tag(exec, "Command"),
        arguments: inner_tag(exec, "Arguments"),
        working_directory: inner_tag(exec, "WorkingDirectory"),
        author: inner_tag(xml, "Author"),
        description: inner_tag(xml, "Description"),
    }
}

fn inner_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let start = xml.find(&open)? + open.len();
    let close = format!("</{tag}>");
    let end = xml[start..]
        .find(&close)
        .map_or(xml.len(), |offset| start + offset);
    decode_entities(&xml[start..end]).filter(|text| !text.trim().is_empty())
}

/// Decode the five predefined XML entities and drop surrounding whitespace.
pub fn decode_entities(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if !trimmed.contains('&') {
        return Some(trimmed.to_string());
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut rest = trimmed;
    while let Some(index) = rest.find('&') {
        out.push_str(&rest[..index]);
        rest = &rest[index..];
        let entity_end = rest.find(';').filter(|end| *end <= 10);
        let Some(end) = entity_end else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let entity = &rest[1..end];
        let replacement = match entity {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                out.push('&');
                rest = &rest[1..];
                continue;
            }
        };
        out.push(replacement);
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    Some(out)
}

/// The platform task controller.
pub fn system_task_controller() -> Arc<dyn TaskController> {
    #[cfg(windows)]
    {
        Arc::new(win32::Win32TaskController)
    }
    #[cfg(not(windows))]
    {
        Arc::new(crate::windows::mock::MemoryTaskController::empty())
    }
}

/// Split a full task path into parent folder and leaf name (`\A\B\Name` -> (`\A\B`, `Name`)).
pub fn split_task_path(path: &str) -> (String, String) {
    let trimmed = path.trim_start_matches('\\');
    match trimmed.rfind('\\') {
        Some(index) => (
            format!("\\{}", &trimmed[..index]),
            trimmed[index + 1..].to_string(),
        ),
        None => ("\\".to_string(), trimmed.to_string()),
    }
}

#[cfg(windows)]
pub mod win32 {
    use super::*;
    use crate::utils::Error;
    use windows::core::BSTR;
    use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, VARIANT_FALSE, VARIANT_TRUE};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_MULTITHREADED,
    };
    use windows::Win32::System::TaskScheduler::{ITaskFolder, ITaskService, TaskScheduler};
    use windows::Win32::System::Variant::{VARIANT, VARIANT_0_0, VT_I4};

    const MAX_DEPTH: usize = 10;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn to_string(value: &BSTR) -> String {
        value.display().to_string()
    }

    fn variant_i4(value: i32) -> VARIANT {
        let mut variant = VARIANT::default();
        unsafe {
            // Write through a raw pointer: the union fields of `VARIANT` are wrapped in
            // `ManuallyDrop`, which must not be assigned through a deref.
            let inner = core::ptr::addr_of_mut!(variant.Anonymous).cast::<VARIANT_0_0>();
            (*inner).vt = VT_I4;
            (*inner).Anonymous.lVal = value;
        }
        variant
    }

    fn state_label(code: u32) -> &'static str {
        match code {
            0 => "Unknown",
            1 => "Disabled",
            2 => "Queued",
            3 => "Ready",
            4 => "Running",
            _ => "Other",
        }
    }

    /// Run `work` with an initialized COM apartment and a connected task service.
    /// COM is only uninitialized when this call initialized it in MTA mode.
    fn with_service<R>(work: impl FnOnce(&ITaskService) -> Result<R>) -> Result<R> {
        unsafe {
            let hr = CoInitializeEx(None, COINIT_MULTITHREADED);
            let already_other_mode = hr == RPC_E_CHANGED_MODE;
            if hr.0 < 0 && !already_other_mode {
                return Err(Error::windows(
                    "CoInitializeEx",
                    hr.0 as u32,
                    windows::core::Error::from_hresult(hr).message(),
                ));
            }
            let service: ITaskService = match CoCreateInstance(
                &TaskScheduler,
                None::<&windows::core::IUnknown>,
                CLSCTX_INPROC_SERVER,
            ) {
                Ok(service) => service,
                Err(error) => {
                    if hr.0 >= 0 {
                        CoUninitialize();
                    }
                    return Err(super::super::services::win32::win_error(
                        "CoCreateInstance(TaskScheduler)",
                        error,
                    ));
                }
            };
            let connected = service
                .Connect(
                    &VARIANT::default(),
                    &VARIANT::default(),
                    &VARIANT::default(),
                    &VARIANT::default(),
                )
                .map_err(|error| {
                    super::super::services::win32::win_error("ITaskService::Connect", error)
                });
            let outcome = match connected {
                Err(error) => Err(error),
                Ok(()) => work(&service),
            };
            drop(service);
            if hr.0 >= 0 {
                CoUninitialize();
            }
            outcome
        }
    }

    fn folder(service: &ITaskService, path: &str) -> Result<ITaskFolder> {
        unsafe { service.GetFolder(&BSTR::from_wide(&wide(path))) }.map_err(|error| {
            super::super::services::win32::win_error("ITaskService::GetFolder", error)
        })
    }

    fn task_info(
        task: &windows::Win32::System::TaskScheduler::IRegisteredTask,
    ) -> Result<TaskInfo> {
        unsafe {
            let xml = to_string(&task.Xml().map_err(|error| {
                super::super::services::win32::win_error("IRegisteredTask::Xml", error)
            })?);
            let exec = parse_task_xml(&xml);
            Ok(TaskInfo {
                name: to_string(&task.Name().map_err(|error| {
                    super::super::services::win32::win_error("IRegisteredTask::Name", error)
                })?),
                path: to_string(&task.Path().map_err(|error| {
                    super::super::services::win32::win_error("IRegisteredTask::Path", error)
                })?),
                enabled: task.Enabled().map(|v| v.as_bool()).unwrap_or(false),
                state: task
                    .State()
                    .map(|s| state_label(s.0 as u32))
                    .unwrap_or("Unknown")
                    .to_string(),
                executable: exec.executable,
                arguments: exec.arguments,
                working_directory: exec.working_directory,
                author: exec.author,
                description: exec.description,
            })
        }
    }

    fn walk(dir: &ITaskFolder, depth: usize, out: &mut Vec<TaskInfo>) -> Result<()> {
        unsafe {
            let tasks = dir.GetTasks(0).map_err(|error| {
                super::super::services::win32::win_error("ITaskFolder::GetTasks", error)
            })?;
            let count = tasks.Count().map_err(|error| {
                super::super::services::win32::win_error("IRegisteredTaskCollection::Count", error)
            })?;
            for index in 1..=count {
                let task = tasks.get_Item(&variant_i4(index)).map_err(|error| {
                    super::super::services::win32::win_error(
                        "IRegisteredTaskCollection::get_Item",
                        error,
                    )
                })?;
                match task_info(&task) {
                    Ok(info) => out.push(info),
                    // A task that cannot be read (ACL) is skipped instead of failing the whole listing.
                    Err(error) if error.is_access_denied() => continue,
                    Err(error) => return Err(error),
                }
            }
            if depth >= MAX_DEPTH {
                return Ok(());
            }
            let folders = dir.GetFolders(0).map_err(|error| {
                super::super::services::win32::win_error("ITaskFolder::GetFolders", error)
            })?;
            let count = folders.Count().map_err(|error| {
                super::super::services::win32::win_error("ITaskFolderCollection::Count", error)
            })?;
            for index in 1..=count {
                let sub = folders.get_Item(&variant_i4(index)).map_err(|error| {
                    super::super::services::win32::win_error(
                        "ITaskFolderCollection::get_Item",
                        error,
                    )
                })?;
                walk(&sub, depth + 1, out)?;
            }
        }
        Ok(())
    }

    #[derive(Debug, Default, Clone, Copy)]
    pub struct Win32TaskController;

    impl TaskController for Win32TaskController {
        fn list(&self) -> Result<Vec<TaskInfo>> {
            with_service(|service| {
                let root = folder(service, "\\")?;
                let mut out = Vec::new();
                walk(&root, 0, &mut out)?;
                out.sort_by_key(|task| task.path.to_lowercase());
                Ok(out)
            })
        }

        fn set_enabled(&self, path: &str, enabled: bool) -> Result<()> {
            let (parent, _) = split_task_path(path);
            with_service(|service| {
                let dir = folder(service, &parent)?;
                let task =
                    unsafe { dir.GetTask(&BSTR::from_wide(&wide(path))) }.map_err(|error| {
                        super::super::services::win32::win_error("ITaskFolder::GetTask", error)
                    })?;
                unsafe { task.SetEnabled(if enabled { VARIANT_TRUE } else { VARIANT_FALSE }) }
                    .map_err(|error| {
                        super::super::services::win32::win_error(
                            "IRegisteredTask::SetEnabled",
                            error,
                        )
                    })
            })
        }

        fn delete(&self, path: &str) -> Result<()> {
            let (parent, leaf) = split_task_path(path);
            with_service(|service| {
                let dir = folder(service, &parent)?;
                unsafe { dir.DeleteTask(&BSTR::from_wide(&wide(&leaf)), 0) }.map_err(|error| {
                    super::super::services::win32::win_error("ITaskFolder::DeleteTask", error)
                })
            })
        }

        fn export_xml(&self, path: &str) -> Result<String> {
            let (parent, _) = split_task_path(path);
            with_service(|service| {
                let dir = folder(service, &parent)?;
                let task =
                    unsafe { dir.GetTask(&BSTR::from_wide(&wide(path))) }.map_err(|error| {
                        super::super::services::win32::win_error("ITaskFolder::GetTask", error)
                    })?;
                unsafe { task.Xml() }
                    .map(|xml| to_string(&xml))
                    .map_err(|error| {
                        super::super::services::win32::win_error("IRegisteredTask::Xml", error)
                    })
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML: &str = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>Example &amp; Co</Author>
    <Description>Updates &quot;Example&quot; &lt;app&gt;</Description>
  </RegistrationInfo>
  <Triggers />
  <Settings />
  <Actions Context="Author">
    <Exec>
      <Command>&quot;C:\Program Files\Example\updater.exe&quot;</Command>
      <Arguments>--silent --data &quot;D:\Work Dir&quot;</Arguments>
      <WorkingDirectory>C:\Program Files\Example</WorkingDirectory>
    </Exec>
  </Actions>
</Task>"#;

    #[test]
    fn parses_exec_action() {
        let exec = parse_task_xml(XML);
        assert_eq!(
            exec.executable.as_deref(),
            Some(r#""C:\Program Files\Example\updater.exe""#)
        );
        assert_eq!(
            exec.arguments.as_deref(),
            Some(r#"--silent --data "D:\Work Dir""#)
        );
        assert_eq!(
            exec.working_directory.as_deref(),
            Some(r"C:\Program Files\Example")
        );
        assert_eq!(exec.author.as_deref(), Some("Example & Co"));
        assert_eq!(
            exec.description.as_deref(),
            Some("Updates \"Example\" <app>")
        );
    }

    #[test]
    fn tolerates_malformed_xml() {
        let exec = parse_task_xml("<Task><Actions><Exec><Command>broken");
        assert_eq!(exec.executable.as_deref(), Some("broken"));
        assert_eq!(parse_task_xml("").executable, None);
        assert_eq!(
            decode_entities("&#38; numeric"),
            Some("&#38; numeric".to_string()),
            "numeric refs are left alone"
        );
        assert_eq!(decode_entities("  "), None);
        assert_eq!(
            split_task_path(r"\Microsoft\Windows\App X"),
            (r"\Microsoft\Windows".to_string(), "App X".to_string())
        );
        assert_eq!(
            split_task_path("Root"),
            ("\\".to_string(), "Root".to_string())
        );
    }
}
