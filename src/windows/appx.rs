//! MSIX/AppX package discovery through the registry ("where supported").
//!
//! Packages are enumerated from the per-user repository and the all-user store and
//! identified from their `AppxManifest.xml`. Display names stored as resource references
//! (`ms-resource:...`) cannot be resolved without the package runtime and fall back to
//! the identity name. Removal is delegated to the Windows package manager cmdlet.

use std::path::Path;

use crate::models::application::{AppWarning, Architecture, InstallType, InstalledApp};
use crate::utils::validator;
use crate::windows::registry::{RegRoot, RegView, Registry};

/// Per-user package repository.
pub const REPOSITORY_PACKAGES: &str = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
/// All-user package store.
pub const ALL_USER_APPLICATIONS: &str =
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications";

/// Identity fields from an `AppxManifest.xml`.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AppxManifest {
    pub name: String,
    pub publisher: Option<String>,
    pub version: Option<String>,
    pub architecture: Option<String>,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub is_framework: bool,
}

/// Read an attribute from the first tag named `tag`.
fn attribute(xml: &str, tag: &str, attribute_name: &str) -> Option<String> {
    let start = xml.find(&format!("<{tag}"))?;
    let end = xml[start..].find('>')? + start;
    let element = &xml[start..end];
    let needle = format!("{attribute_name}=\"");
    let at = element.find(&needle)? + needle.len();
    let value = &element[at..];
    let stop = value.find('"')?;
    decode(value[..stop].to_string()).filter(|v| !v.trim().is_empty())
}

/// Read the inner text of the first `<tag>` element.
fn element_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}");
    let start = xml.find(&open)?;
    let content = xml[start..].find('>')? + start + 1;
    let end = xml[content..].find(&format!("</{tag}>"))? + content;
    decode(xml[content..end].to_string()).filter(|v| !v.trim().is_empty())
}

fn decode(text: String) -> Option<String> {
    let text = text
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'");
    (!text.trim().is_empty()).then(|| text.trim().to_string())
}

/// Extract the identity of an Appx manifest.
pub fn parse_appx_manifest(xml: &str) -> Option<AppxManifest> {
    if !xml.contains("<Identity") {
        return None;
    }
    let display_name =
        element_text(xml, "DisplayName").filter(|name| !name.starts_with("ms-resource:"));
    Some(AppxManifest {
        name: attribute(xml, "Identity", "Name")?,
        publisher: attribute(xml, "Identity", "Publisher"),
        version: attribute(xml, "Identity", "Version"),
        architecture: attribute(xml, "Identity", "ProcessorArchitecture"),
        display_name,
        description: element_text(xml, "Description").filter(|d| !d.starts_with("ms-resource:")),
        is_framework: xml.contains("<Framework"),
    })
}

/// Split a package full name into (name, version, architecture).
pub fn parse_package_full_name(full_name: &str) -> Option<(String, String, String)> {
    if !validator::is_valid_package_full_name(full_name) {
        return None;
    }
    let mut parts = full_name.split('_');
    let name = parts.next()?.to_string();
    let version = parts.next()?.to_string();
    let architecture = parts.next()?.to_string();
    Some((name, version, architecture))
}

/// Whether the package full name denotes a framework (runtime library) package.
pub fn is_framework_name(full_name: &str) -> bool {
    full_name.starts_with("Microsoft.VCLibs")
        || full_name.starts_with("Microsoft.NET.Native")
        || full_name.starts_with("Microsoft.UI.Xaml")
}

fn architecture_from(text: Option<&str>) -> Architecture {
    match text.map(str::to_ascii_lowercase).as_deref() {
        Some("x64") | Some("arm64") => Architecture::X64,
        Some("x86") => Architecture::X86,
        Some("neutral") => Architecture::Neutral,
        _ => Architecture::Unknown,
    }
}

/// List packages from the registry and their manifests.
pub fn detect_appx_packages(
    registry: &dyn Registry,
    file_exists: impl Fn(&str) -> bool,
) -> Vec<InstalledApp> {
    let mut apps = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (root, path) in [
        (RegRoot::Hkcu, REPOSITORY_PACKAGES),
        (RegRoot::Hklm, ALL_USER_APPLICATIONS),
    ] {
        let Ok(Some(key)) = registry.open_key_optional(root, path, RegView::System64) else {
            continue;
        };
        let Ok(subkeys) = key.subkeys() else { continue };
        for subkey in subkeys {
            let Ok(Some(package_key)) = key.open_subkey(&subkey) else {
                continue;
            };
            let path_value = package_key
                .value("Path")
                .ok()
                .flatten()
                .and_then(|v| v.as_str().map(str::to_string))
                .or_else(|| {
                    package_key
                        .value("ManifestPath")
                        .ok()
                        .flatten()
                        .and_then(|v| v.as_str().map(str::to_string))
                });
            let manifest_path = path_value.as_ref().map(|p| {
                Path::new(p.trim_end_matches(['\\', '/']))
                    .join("AppxManifest.xml")
                    .to_string_lossy()
                    .to_string()
            });
            let full_name = manifest_path
                .as_deref()
                .and_then(|manifest| {
                    Path::new(manifest)
                        .parent()
                        .and_then(Path::file_name)
                        .map(|name| name.to_string_lossy().to_string())
                })
                .filter(|name| validator::is_valid_package_full_name(name))
                .or_else(|| validator::is_valid_package_full_name(&subkey).then(|| subkey.clone()));
            let Some(full_name) = full_name else { continue };
            if !seen.insert(full_name.to_lowercase()) {
                continue;
            }
            let manifest = manifest_path
                .as_deref()
                .filter(|manifest| file_exists(manifest))
                .and_then(|manifest| std::fs::read_to_string(manifest).ok())
                .and_then(|xml| parse_appx_manifest(&xml));
            let (fallback_name, fallback_version, fallback_arch) =
                parse_package_full_name(&full_name).unwrap_or_default();
            let name = manifest
                .as_ref()
                .and_then(|m| m.display_name.clone())
                .unwrap_or_else(|| {
                    manifest
                        .as_ref()
                        .map(|m| m.name.clone())
                        .unwrap_or(fallback_name.clone())
                });
            let mut app = InstalledApp::new(name, full_name.clone(), root, RegView::System64);
            app.publisher = manifest.as_ref().and_then(|m| m.publisher.clone());
            app.version = manifest
                .as_ref()
                .and_then(|m| m.version.clone())
                .or_else(|| (!fallback_version.is_empty()).then_some(fallback_version.clone()));
            app.architecture = architecture_from(
                manifest
                    .as_ref()
                    .and_then(|m| m.architecture.as_deref())
                    .or(Some(fallback_arch.as_str())),
            );
            app.install_type = InstallType::Msix;
            app.package_full_name = Some(full_name.clone());
            app.install_location = path_value.as_deref().map(std::path::PathBuf::from);
            app.registry_key = format!(
                "{}\\{}",
                root.display(),
                path_value.as_deref().unwrap_or(&subkey)
            );
            let framework =
                manifest.as_ref().is_some_and(|m| m.is_framework) || is_framework_name(&full_name);
            if framework {
                app.warnings.push(AppWarning::SharedRuntime);
            }
            apps.push(app);
        }
    }
    apps.sort_by_key(|a| a.name.to_lowercase());
    apps
}

/// Whether a path names a readable manifest file.
pub fn manifest_exists(path: &str) -> bool {
    Path::new(path).is_file()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::mock::MemoryRegistry;
    use crate::windows::registry::RegValueData;

    const MANIFEST: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10" xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10">
  <Identity Name="Microsoft.WindowsCalculator" Publisher="CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US" Version="11.2309.2.0" ProcessorArchitecture="neutral" />
  <Properties>
    <DisplayName>ms-resource:AppStoreName</DisplayName>
    <PublisherDisplayName>Microsoft Corporation</PublisherDisplayName>
    <Description>Calculator &amp; more</Description>
  </Properties>
</Package>"#;

    #[test]
    fn parses_manifest() {
        let manifest = parse_appx_manifest(MANIFEST).unwrap();
        assert_eq!(manifest.name, "Microsoft.WindowsCalculator");
        assert_eq!(manifest.version.as_deref(), Some("11.2309.2.0"));
        assert_eq!(manifest.architecture.as_deref(), Some("neutral"));
        assert_eq!(manifest.description.as_deref(), Some("Calculator & more"));
        assert!(
            manifest.display_name.is_none(),
            "resource references are not resolvable"
        );
        assert!(!manifest.is_framework);
        assert!(parse_appx_manifest("<Package/>").is_none());
        assert!(
            parse_appx_manifest(
                "<Identity Name=\"X\" Version=\"1\"/><Framework Type=\"windows\"/>"
            )
            .unwrap()
            .is_framework
        );
        assert_eq!(attribute("<a x=\"y\"/>", "a", "x").as_deref(), Some("y"));
        assert_eq!(attribute("<a x=\"\"/>", "a", "x"), None);
    }

    #[test]
    fn package_names() {
        assert_eq!(
            parse_package_full_name(
                "Microsoft.WindowsCalculator_11.2309.2.0_neutral_~_8wekyb3d8bbwe"
            ),
            Some((
                String::from("Microsoft.WindowsCalculator"),
                String::from("11.2309.2.0"),
                String::from("neutral")
            ))
        );
        assert_eq!(parse_package_full_name("bad"), None);
        assert!(is_framework_name(
            "Microsoft.VCLibs.140.00_14.0.33519.0_x64__8wekyb3d8bbwe"
        ));
    }

    #[test]
    fn detects_packages_from_registry() {
        let dir = tempfile::tempdir().unwrap();
        let package_dir = dir
            .path()
            .join("Microsoft.WindowsCalculator_11.2309.2.0_neutral_~_8wekyb3d8bbwe");
        std::fs::create_dir_all(&package_dir).unwrap();
        std::fs::write(package_dir.join("AppxManifest.xml"), MANIFEST).unwrap();
        let registry = MemoryRegistry::new();
        let path = package_dir.to_string_lossy().to_string();
        registry.set(RegRoot::Hkcu, RegView::System64, &format!("{REPOSITORY_PACKAGES}\\Microsoft.WindowsCalculator_11.2309.2.0_neutral_~_8wekyb3d8bbwe"), "Path", RegValueData::String(path.clone()));
        registry.set(
            RegRoot::Hklm,
            RegView::System64,
            &format!("{ALL_USER_APPLICATIONS}\\OpenJS.NodeJSLTS_20.11.0.0_x64__8wekyb3d8bbwe"),
            "Path",
            RegValueData::String(
                r"C:\Program Files\WindowsApps\OpenJS.NodeJSLTS_20.11.0.0_x64__8wekyb3d8bbwe"
                    .into(),
            ),
        );
        let apps = detect_appx_packages(&registry, manifest_exists);
        assert_eq!(apps.len(), 2);
        let calculator = apps
            .iter()
            .find(|a| {
                a.package_full_name
                    .as_deref()
                    .unwrap()
                    .contains("Calculator")
            })
            .unwrap();
        assert_eq!(
            calculator.name, "Microsoft.WindowsCalculator",
            "falls back to the identity name"
        );
        assert_eq!(calculator.version.as_deref(), Some("11.2309.2.0"));
        assert_eq!(calculator.install_type, InstallType::Msix);
        assert_eq!(calculator.architecture, Architecture::Neutral);
        assert!(calculator.has_uninstaller() && calculator.is_uninstallable());
        let node = apps
            .iter()
            .find(|a| a.package_full_name.as_deref().unwrap().contains("NodeJS"))
            .unwrap();
        assert_eq!(
            node.architecture,
            Architecture::X64,
            "derived from the package name"
        );
        assert_eq!(node.version.as_deref(), Some("20.11.0.0"));
        assert_eq!(node.name, "OpenJS.NodeJSLTS");
    }
}
