//! In-memory implementations of the Windows-facing traits.
//!
//! They back the non-Windows build of the platform factories (which is only used for
//! tests and diagnostics) and let the core logic be exercised end-to-end without
//! touching a real registry, service database or task scheduler.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::utils::error::{Error, Result};
use crate::windows::permissions::Privileges;
use crate::windows::registry::{
    RegAccess, RegKeyInfo, RegRoot, RegValue, RegValueData, RegView, Registry, RegistryKey,
};
use crate::windows::scheduled_tasks::{TaskController, TaskInfo};
use crate::windows::services::{ServiceController, ServiceInfo, ServiceStartType, ServiceState};

type StoreKey = (RegRoot, RegView);

#[derive(Default, Clone)]
struct MemKey {
    name: String,
    values: BTreeMap<String, RegValue>,
    /// Sub keys keyed by their lower-cased name.
    subkeys: BTreeMap<String, MemKey>,
}

#[derive(Default)]
struct MemStore {
    roots: HashMap<StoreKey, MemKey>,
}

impl MemStore {
    fn root_key(&mut self, root: RegRoot, view: RegView) -> &mut MemKey {
        self.roots.entry((root, view)).or_insert_with(|| MemKey {
            name: root.display().to_string(),
            ..MemKey::default()
        })
    }

    /// Navigate to a key, creating intermediate levels when `create` is set.
    fn navigate(
        &mut self,
        root: RegRoot,
        view: RegView,
        path: &str,
        create: bool,
    ) -> Result<&mut MemKey> {
        let key = self.root_key(root, view);
        let mut current: &mut MemKey = key;
        for component in path
            .trim_matches(['\\'])
            .split(['\\'])
            .filter(|c| !c.is_empty())
        {
            let lowered = component.to_lowercase();
            if !current.subkeys.contains_key(&lowered) {
                if !create {
                    return Err(Error::RegistryNotFound(root.full_path(path)));
                }
                current.subkeys.insert(
                    lowered.clone(),
                    MemKey {
                        name: component.to_string(),
                        ..MemKey::default()
                    },
                );
            }
            current = current.subkeys.get_mut(&lowered).expect("present");
        }
        Ok(current)
    }
}

/// A fully in-memory registry with Windows-like case-insensitive, per-view storage.
#[derive(Default, Clone)]
pub struct MemoryRegistry {
    store: Arc<Mutex<MemStore>>,
}

/// Handle to an in-memory key.
pub struct MemoryKey {
    registry: MemoryRegistry,
    root: RegRoot,
    view: RegView,
    path: String,
    writable: bool,
}

impl MemoryRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create (when missing) a key and set one value (`""` = default value).
    pub fn set(
        &self,
        root: RegRoot,
        view: RegView,
        path: &str,
        name: &str,
        data: RegValueData,
    ) -> &Self {
        let mut store = self
            .store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let key = store.navigate(root, view, path, true).expect("create");
        key.values
            .insert(name.to_lowercase(), RegValue::new(name, data));
        self
    }

    /// Create (when missing) a key and set several values.
    pub fn seed<I>(&self, root: RegRoot, view: RegView, path: &str, values: I) -> &Self
    where
        I: IntoIterator<Item = (&'static str, RegValueData)>,
    {
        for (name, data) in values {
            self.set(root, view, path, name, data);
        }
        self
    }

    pub fn create(&self, root: RegRoot, view: RegView, path: &str) -> &Self {
        let mut store = self
            .store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        store.navigate(root, view, path, true).expect("create");
        self
    }

    pub fn get(
        &self,
        root: RegRoot,
        view: RegView,
        path: &str,
        name: &str,
    ) -> Option<RegValueData> {
        let mut store = self
            .store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        store
            .navigate(root, view, path, false)
            .ok()?
            .values
            .get(&name.to_lowercase())
            .map(|v| v.data.clone())
    }

    pub fn contains(&self, root: RegRoot, view: RegView, path: &str) -> bool {
        self.store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .navigate(root, view, path, false)
            .is_ok()
    }

    /// Values of a key as `(name, data)` pairs, sorted by name.
    pub fn values(&self, root: RegRoot, view: RegView, path: &str) -> Vec<(String, RegValueData)> {
        let mut store = self
            .store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match store.navigate(root, view, path, false) {
            Ok(key) => key
                .values
                .values()
                .map(|v| (v.name.clone(), v.data.clone()))
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// All values below a key as `(relative path, name, data)`.
    pub fn dump(
        &self,
        root: RegRoot,
        view: RegView,
        path: &str,
    ) -> Vec<(String, String, RegValueData)> {
        fn walk(key: &MemKey, prefix: &str, out: &mut Vec<(String, String, RegValueData)>) {
            for value in key.values.values() {
                out.push((prefix.to_string(), value.name.clone(), value.data.clone()));
            }
            for child in key.subkeys.values() {
                let child_path = if prefix.is_empty() {
                    child.name.clone()
                } else {
                    format!("{prefix}\\{}", child.name)
                };
                walk(child, &child_path, out);
            }
        }
        let mut store = self
            .store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut out = Vec::new();
        if let Ok(key) = store.navigate(root, view, path, false) {
            walk(key, path, &mut out);
        }
        out
    }

    fn open(
        &self,
        root: RegRoot,
        path: &str,
        view: RegView,
        writable: bool,
    ) -> Result<Box<dyn RegistryKey>> {
        let mut store = self
            .store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        store.navigate(root, view, path, false)?;
        Ok(Box::new(MemoryKey {
            registry: self.clone(),
            root,
            view,
            path: path.trim_matches('\\').to_string(),
            writable,
        }))
    }
}

impl Registry for MemoryRegistry {
    fn open_key(
        &self,
        root: RegRoot,
        path: &str,
        view: RegView,
        access: RegAccess,
    ) -> Result<Box<dyn RegistryKey>> {
        self.open(root, path, view, access == RegAccess::Write)
    }

    fn create_key(&self, root: RegRoot, path: &str, view: RegView) -> Result<Box<dyn RegistryKey>> {
        self.store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .navigate(root, view, path, true)?;
        Ok(Box::new(MemoryKey {
            registry: self.clone(),
            root,
            view,
            path: path.trim_matches('\\').to_string(),
            writable: true,
        }))
    }

    fn delete_key(&self, root: RegRoot, path: &str, view: RegView) -> Result<()> {
        let trimmed = path.trim_matches('\\');
        let (parent, leaf) = match trimmed.rfind('\\') {
            Some(index) => (&trimmed[..index], &trimmed[index + 1..]),
            None => {
                return Err(Error::InvalidPath(format!(
                    "\"{}\" is a top-level key",
                    root.full_path(path)
                )))
            }
        };
        let mut store = self
            .store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let parent_key = store.navigate(root, view, parent, false)?;
        if parent_key.subkeys.remove(&leaf.to_lowercase()).is_none() {
            return Err(Error::RegistryNotFound(root.full_path(path)));
        }
        Ok(())
    }
}

impl MemoryKey {
    fn with<T>(&self, f: impl FnOnce(&mut MemStore) -> Result<T>) -> Result<T> {
        let mut store = self
            .registry
            .store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        f(&mut store)
    }
}

impl RegistryKey for MemoryKey {
    fn value(&self, name: &str) -> Result<Option<RegValueData>> {
        self.with(|store| {
            Ok(store
                .navigate(self.root, self.view, &self.path, false)?
                .values
                .get(&name.to_lowercase())
                .map(|v| v.data.clone()))
        })
    }

    fn values(&self) -> Result<Vec<RegValue>> {
        self.with(|store| {
            Ok(store
                .navigate(self.root, self.view, &self.path, false)?
                .values
                .values()
                .cloned()
                .collect())
        })
    }

    fn subkeys(&self) -> Result<Vec<String>> {
        self.with(|store| {
            Ok(store
                .navigate(self.root, self.view, &self.path, false)?
                .subkeys
                .values()
                .map(|k| k.name.clone())
                .collect())
        })
    }

    fn open_subkey(&self, path: &str) -> Result<Option<Box<dyn RegistryKey>>> {
        let full = if self.path.is_empty() {
            path.to_string()
        } else {
            format!("{}\\{path}", self.path)
        };
        match self.registry.open_key(
            self.root,
            &full,
            self.view,
            if self.writable {
                RegAccess::Write
            } else {
                RegAccess::Read
            },
        ) {
            Ok(key) => Ok(Some(key)),
            Err(error) if error.is_not_found() => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn info(&self) -> Result<RegKeyInfo> {
        self.with(|store| {
            let key = store.navigate(self.root, self.view, &self.path, false)?;
            Ok(RegKeyInfo {
                subkey_count: key.subkeys.len() as u32,
                value_count: key.values.len() as u32,
                max_subkey_name_len: key
                    .subkeys
                    .keys()
                    .map(|k| k.len() as u32)
                    .max()
                    .unwrap_or(0),
                max_value_name_len: key.values.keys().map(|k| k.len() as u32).max().unwrap_or(0),
                max_value_len: 0,
                last_write: None,
            })
        })
    }

    fn path(&self) -> String {
        self.root.full_path(&self.path)
    }

    fn is_writable(&self) -> bool {
        self.writable
    }

    fn set_value(&self, name: Option<&str>, data: &RegValueData) -> Result<()> {
        if !self.writable {
            return Err(Error::AccessDenied(self.path()));
        }
        let name = name.unwrap_or("");
        self.with(|store| {
            let key = store.navigate(self.root, self.view, &self.path, false)?;
            key.values
                .insert(name.to_lowercase(), RegValue::new(name, data.clone()));
            Ok(())
        })
    }

    fn delete_value(&self, name: &str) -> Result<()> {
        if !self.writable {
            return Err(Error::AccessDenied(self.path()));
        }
        self.with(|store| {
            let key = store.navigate(self.root, self.view, &self.path, false)?;
            key.values
                .remove(&name.to_lowercase())
                .map(|_| ())
                .ok_or_else(|| Error::RegistryNotFound(format!("{}\\{}", self.path(), name)))
        })
    }
}

/// In-memory service database.
#[derive(Default, Clone)]
pub struct MemoryServiceController {
    services: Arc<Mutex<Vec<ServiceInfo>>>,
    log: Arc<Mutex<Vec<String>>>,
}

impl MemoryServiceController {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn with(services: Vec<ServiceInfo>) -> Self {
        MemoryServiceController {
            services: Arc::new(Mutex::new(services)),
            log: Arc::default(),
        }
    }

    pub fn operations(&self) -> Vec<String> {
        self.log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn edit(
        &self,
        name: &str,
        f: impl FnOnce(&mut ServiceInfo) -> Result<()>,
        label: &str,
    ) -> Result<()> {
        let mut services = self
            .services
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let service = services
            .iter_mut()
            .find(|s| s.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| Error::Component(format!("service \"{name}\" not found")))?;
        f(service)?;
        self.log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(format!("{label}:{name}"));
        Ok(())
    }
}

impl ServiceController for MemoryServiceController {
    fn list(&self) -> Result<Vec<ServiceInfo>> {
        Ok(self
            .services
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone())
    }

    fn set_start_type(&self, name: &str, start_type: ServiceStartType) -> Result<()> {
        self.edit(
            name,
            |service| {
                service.start_type = start_type;
                Ok(())
            },
            "set_start_type",
        )
    }

    fn stop(&self, name: &str, _timeout: Duration) -> Result<()> {
        self.edit(
            name,
            |service| {
                service.state = ServiceState::Stopped;
                Ok(())
            },
            "stop",
        )
    }

    fn start(&self, name: &str) -> Result<()> {
        self.edit(
            name,
            |service| {
                service.state = ServiceState::Running;
                Ok(())
            },
            "start",
        )
    }

    fn delete(&self, name: &str) -> Result<()> {
        let mut services = self
            .services
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let index = services
            .iter()
            .position(|s| s.name.eq_ignore_ascii_case(name))
            .ok_or_else(|| Error::Component(format!("service \"{name}\" not found")))?;
        if services[index].state != ServiceState::Stopped {
            return Err(Error::Validation(
                "the service must be stopped before it can be deleted".to_string(),
            ));
        }
        services.remove(index);
        self.log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(format!("delete:{name}"));
        Ok(())
    }
}

/// In-memory task scheduler.
#[derive(Default, Clone)]
pub struct MemoryTaskController {
    tasks: Arc<Mutex<Vec<TaskInfo>>>,
    xml: Arc<Mutex<HashMap<String, String>>>,
    log: Arc<Mutex<Vec<String>>>,
}

impl MemoryTaskController {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn with(tasks: Vec<TaskInfo>) -> Self {
        MemoryTaskController {
            tasks: Arc::new(Mutex::new(tasks)),
            ..Self::default()
        }
    }

    pub fn operations(&self) -> Vec<String> {
        self.log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub fn with_xml(self, path: &str, xml: &str) -> Self {
        self.xml
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(path.to_string(), xml.to_string());
        self
    }

    fn edit(
        &self,
        path: &str,
        f: impl FnOnce(&mut TaskInfo) -> Result<()>,
        label: &str,
    ) -> Result<()> {
        let mut tasks = self
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let task = tasks
            .iter_mut()
            .find(|t| t.path.eq_ignore_ascii_case(path))
            .ok_or_else(|| Error::Component(format!("task \"{path}\" not found")))?;
        f(task)?;
        self.log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(format!("{label}:{path}"));
        Ok(())
    }
}

impl TaskController for MemoryTaskController {
    fn list(&self) -> Result<Vec<TaskInfo>> {
        Ok(self
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone())
    }

    fn set_enabled(&self, path: &str, enabled: bool) -> Result<()> {
        self.edit(
            path,
            |task| {
                task.enabled = enabled;
                Ok(())
            },
            "set_enabled",
        )
    }

    fn delete(&self, path: &str) -> Result<()> {
        let mut tasks = self
            .tasks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let index = tasks
            .iter()
            .position(|t| t.path.eq_ignore_ascii_case(path))
            .ok_or_else(|| Error::Component(format!("task \"{path}\" not found")))?;
        tasks.remove(index);
        self.log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(format!("delete:{path}"));
        Ok(())
    }

    fn export_xml(&self, path: &str) -> Result<String> {
        self.xml
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(path)
            .cloned()
            .ok_or_else(|| Error::Component(format!("no XML for task \"{path}\"")))
    }
}

/// Privileges with a fixed elevation state (non-Windows builds).
pub struct StaticPrivileges(pub bool);

impl Privileges for StaticPrivileges {
    fn is_elevated(&self) -> Result<bool> {
        Ok(self.0)
    }

    fn relaunch_elevated(&self, _arguments: &[String]) -> Result<()> {
        Err(Error::Unsupported(
            "elevation is only available on Windows".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_is_case_insensitive_and_per_view() {
        let registry = MemoryRegistry::new();
        registry.seed(
            RegRoot::Hkcu,
            RegView::System64,
            r"Software\Zoom",
            [
                ("DisplayName", RegValueData::String("Zoom".into())),
                ("", RegValueData::String("default".into())),
            ],
        );
        assert!(registry.contains(RegRoot::Hkcu, RegView::System64, r"software\zoom"));
        assert!(
            !registry.contains(RegRoot::Hkcu, RegView::System32, r"Software\Zoom"),
            "views are separate stores"
        );
        assert!(!registry.contains(RegRoot::Hklm, RegView::System64, r"Software\Zoom"));
        assert_eq!(
            registry.get(
                RegRoot::Hkcu,
                RegView::System64,
                r"SOFTWARE\Zoom",
                "displayname"
            ),
            Some(RegValueData::String("Zoom".into()))
        );
        let key = registry
            .open_key_optional(RegRoot::Hkcu, r"Software\Zoom", RegView::System64)
            .unwrap()
            .unwrap();
        assert_eq!(key.path(), r"HKCU\Software\Zoom");
        let values = key.values().unwrap();
        assert_eq!(values.len(), 2);
        assert_eq!(values[0].name, "", "default value sorts first");
        registry.create(RegRoot::Hkcu, RegView::System64, r"Software\Zoom\Sub");
        assert_eq!(key.subkeys().unwrap(), vec!["Sub"]);
        assert!(key.open_subkey("Sub").unwrap().is_some());
        assert!(registry
            .open_key(
                RegRoot::Hkcu,
                r"Software\Nope",
                RegView::System64,
                RegAccess::Read
            )
            .err()
            .unwrap()
            .is_not_found());
        let write_key = registry
            .open_key(
                RegRoot::Hkcu,
                r"Software\Zoom",
                RegView::System64,
                RegAccess::Write,
            )
            .unwrap();
        write_key
            .set_value(Some("New"), &RegValueData::Dword(7))
            .unwrap();
        assert_eq!(
            registry.get(RegRoot::Hkcu, RegView::System64, r"Software\Zoom", "new"),
            Some(RegValueData::Dword(7))
        );
        assert!(
            key.set_value(Some("x"), &RegValueData::None).is_err(),
            "read-only handles refuse writes"
        );
        write_key.delete_value("DisplayName").unwrap();
        assert!(registry
            .get(
                RegRoot::Hkcu,
                RegView::System64,
                r"Software\Zoom",
                "DisplayName"
            )
            .is_none());
        assert_eq!(
            registry
                .dump(RegRoot::Hkcu, RegView::System64, r"Software\Zoom")
                .len(),
            2
        );
        registry
            .delete_key(RegRoot::Hkcu, r"Software\Zoom\Sub", RegView::System64)
            .unwrap();
        assert!(!registry.contains(RegRoot::Hkcu, RegView::System64, r"Software\Zoom\Sub"));
        assert!(
            registry
                .delete_key(RegRoot::Hkcu, r"Software", RegView::System64)
                .is_err(),
            "top-level keys cannot be deleted"
        );
        assert!(registry
            .delete_key(RegRoot::Hkcu, "Top", RegView::System64)
            .is_err());
        let info = registry
            .open_key_optional(RegRoot::Hklm, "Other", RegView::System64)
            .unwrap();
        assert!(info.is_none());
    }

    fn service(name: &str, state: ServiceState) -> ServiceInfo {
        ServiceInfo {
            name: name.into(),
            display_name: name.into(),
            raw_binary_path: None,
            binary_path: None,
            arguments: None,
            state,
            start_type: ServiceStartType::Auto,
            account: None,
        }
    }

    #[test]
    fn services_and_tasks_edit_in_memory() {
        let services = MemoryServiceController::with(vec![
            service("a", ServiceState::Running),
            service("b", ServiceState::Stopped),
        ]);
        assert_eq!(services.list().unwrap().len(), 2);
        assert!(services
            .set_start_type("a", ServiceStartType::Disabled)
            .is_ok());
        assert_eq!(
            services.list().unwrap()[0].start_type,
            ServiceStartType::Disabled
        );
        assert!(services.stop("a", Duration::from_secs(1)).is_ok());
        assert!(services.delete("a").is_ok());
        assert!(services.delete("missing").is_err());
        assert_eq!(
            services.operations(),
            vec!["set_start_type:a", "stop:a", "delete:a"]
        );
        let tasks = MemoryTaskController::with(vec![TaskInfo {
            name: "t".into(),
            path: "\\t".into(),
            enabled: true,
            state: "Ready".into(),
            executable: None,
            arguments: None,
            working_directory: None,
            author: None,
            description: None,
        }])
        .with_xml("\\t", "<Task/>");
        assert!(tasks.set_enabled("\\t", false).is_ok());
        assert_eq!(tasks.export_xml("\\t").unwrap(), "<Task/>");
        assert!(tasks.delete("\\t").is_ok());
        assert!(tasks.list().unwrap().is_empty());
        assert!(StaticPrivileges(true).is_elevated().unwrap());
    }
}
