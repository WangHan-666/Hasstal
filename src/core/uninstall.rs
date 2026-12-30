//! Uninstallation engine: parsing and validating registered uninstall commands,
//! building a safe [`UninstallPlan`], running the official uninstaller and verifying
//! that the application really disappeared.
//!
//! Safety principles:
//! * uninstallers are launched directly by path, never through a shell;
//! * a registered command is never modified or "completed" - only re-issued as-is
//!   (MSI commands are rebuilt from the product code with fixed, documented switches);
//! * script hosts (`cmd`, `powershell`, `wscript`, ...) are classified untrusted and are
//!   never executed by the application;
//! * success is determined from the exit code *and* from the actual state afterwards.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::models::application::{AppWarning, InstalledApp};
use crate::models::history::UninstallMethod;
use crate::utils::validator;
use crate::utils::{expand_env, winpath};
use crate::windows::processes::{
    monitor, LaunchSpec, LaunchedProcess, MonitorOptions, ProcessOutcome,
};
use crate::windows::registry::{RegRoot, Registry};

/// Executable names that are script interpreters; never launched automatically.
const SCRIPT_HOSTS: [&str; 9] = [
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "reg.exe",
    "regsvr32.exe",
    "installutil.exe",
];

/// Extensions that identify scripts rather than programs.
const SCRIPT_EXTENSIONS: [&str; 6] = ["bat", "cmd", "vbs", "vbe", "js", "wsf"];

/// Executable/script extensions used to find the end of an unquoted program path.
const PROGRAM_EXTENSIONS: [&str; 12] = [
    "exe", "com", "bat", "cmd", "msi", "tmp", "dll", "jar", "vbs", "vbe", "js", "wsf",
];

/// MSI switches that install or modify instead of removing.
const MSI_INSTALL_SWITCHES: [&str; 8] = ["/i", "/package", "/j", "/ju", "/jm", "/a", "/y", "/z"];

/// Classification of a registered uninstall command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandTrust {
    /// A plain executable: launched as registered.
    Trusted,
    /// Unusual but plausible (e.g. `rundll32`); needs explicit user confirmation.
    NeedsReview,
    /// Script interpreter or unparsable: never launched by the application.
    Untrusted,
}

/// Kind of the registered command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandKind {
    Msi,
    Exe,
    Rundll32,
    Script,
    Unknown,
}

/// Result of parsing an uninstall command.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedCommand {
    pub raw: String,
    /// Program path (environment expanded); a bare name when the registry only gave one.
    pub program: Option<String>,
    /// Verbatim argument text following the program.
    pub arguments: Option<String>,
    /// Tokenized arguments (Windows `CommandLineToArgvW` semantics).
    pub args: Vec<String>,
    pub kind: CommandKind,
    pub product_code: Option<String>,
    pub trust: CommandTrust,
    /// Why the command cannot be executed, when it cannot.
    pub problem: Option<String>,
}

/// Tokenize a command line the way `CommandLineToArgvW` does.
pub fn tokenize_command_line(line: &str) -> Vec<String> {
    let chars: Vec<char> = line.chars().collect();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < chars.len() {
        while index < chars.len() && chars[index].is_whitespace() {
            index += 1;
        }
        if index >= chars.len() {
            break;
        }
        let mut token = String::new();
        let mut in_quotes = false;
        while index < chars.len() {
            let ch = chars[index];
            if ch == '\\' {
                // Backslash run before a quote: two backslashes make one, one escapes the quote.
                let mut backslashes = 0;
                while index < chars.len() && chars[index] == '\\' {
                    backslashes += 1;
                    index += 1;
                }
                if index < chars.len() && chars[index] == '"' {
                    token.extend(std::iter::repeat_n('\\', backslashes / 2));
                    if backslashes % 2 == 1 {
                        token.push('"');
                        index += 1;
                        continue;
                    }
                    in_quotes = !in_quotes;
                    index += 1;
                } else {
                    token.extend(std::iter::repeat_n('\\', backslashes));
                }
                continue;
            }
            if ch == '"' {
                in_quotes = !in_quotes;
                index += 1;
                continue;
            }
            if !in_quotes && ch.is_whitespace() {
                break;
            }
            token.push(ch);
            index += 1;
        }
        tokens.push(token);
    }
    tokens
}

/// Quote one argument following the MS C runtime rules.
pub fn quote_argument(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '\\'))
    {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
            continue;
        }
        if ch == '"' {
            out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
            out.push('"');
            backslashes = 0;
            continue;
        }
        out.extend(std::iter::repeat_n('\\', backslashes));
        backslashes = 0;
        out.push(ch);
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// Expand environment variables in a path string.
pub fn expand_env_path(text: &str) -> String {
    let (expanded, _) = expand_env(text);
    expanded.trim().to_string()
}

/// Split a command into `(program, raw arguments)`.
///
/// Quoted programs are taken literally. For unquoted programs, progressively longer
/// prefixes are tried: the first prefix that names an existing file (via `file_exists`)
/// wins; otherwise the first prefix ending in a program extension (`.exe`, `.bat`, ...)
/// followed by whitespace is used; otherwise only the first token. Well-known bare
/// system programs (`msiexec.exe`, `rundll32.exe`, anything below `System32`) are never
/// extended past their first token.
pub fn split_command_line_with(
    command: &str,
    file_exists: &dyn Fn(&str) -> bool,
) -> (Option<String>, Option<String>) {
    let text = command.trim();
    if text.is_empty() {
        return (None, None);
    }
    if let Some(stripped) = text.strip_prefix('"') {
        if let Some(end) = stripped.find('"') {
            return (
                clean(stripped[..end].trim()),
                non_empty(stripped[end + 1..].trim()),
            );
        }
    }
    let lower = text.to_lowercase();
    let first_space = text.find(char::is_whitespace).unwrap_or(text.len());
    if is_system_program(&lower[..first_space]) {
        let arguments = (first_space < text.len())
            .then(|| text[first_space..].trim())
            .map(str::to_string);
        return (clean(&text[..first_space]), arguments);
    }
    let mut candidates = extension_boundaries(&lower);
    candidates.extend(
        text.char_indices()
            .filter(|(_, ch)| ch.is_whitespace())
            .map(|(index, _)| index),
    );
    candidates.sort_unstable();
    candidates.dedup();
    for position in candidates {
        let candidate = text[..position].trim();
        if candidate.is_empty() {
            continue;
        }
        if file_exists(&expand_env_path(candidate)) {
            return (clean(candidate), non_empty(text[position..].trim()));
        }
        let is_program = winpath::extension(candidate)
            .is_some_and(|ext| PROGRAM_EXTENSIONS.contains(&ext.as_str()));
        if is_program {
            return (clean(candidate), non_empty(text[position..].trim()));
        }
    }
    let head_arguments = (first_space < text.len())
        .then(|| text[first_space..].trim())
        .map(str::to_string);
    (clean(&text[..first_space]), head_arguments)
}

/// Byte offsets (valid char boundaries) just behind a program extension that is
/// followed by whitespace or the end of the string.
fn extension_boundaries(lower: &str) -> Vec<usize> {
    let mut positions = Vec::new();
    for extension in PROGRAM_EXTENSIONS {
        let needle = format!(".{extension}");
        let mut from = 0;
        while let Some(offset) = lower[from..].find(&needle) {
            let end = from + offset + needle.len();
            if lower[end..].chars().next().is_none_or(char::is_whitespace) {
                positions.push(end);
            }
            from = end;
        }
    }
    positions
}

fn is_system_program(token_lower: &str) -> bool {
    matches!(
        token_lower,
        "msiexec.exe"
            | "msiexec"
            | "rundll32.exe"
            | "rundll32"
            | "runonce.exe"
            | "runonce"
            | "explorer.exe"
            | "cmd.exe"
            | "cmd"
            | "powershell.exe"
            | "powershell"
    ) || token_lower.contains(r"\system32\")
        || token_lower.contains(r"\syswow64\")
        || token_lower.contains(r"\sysnative\")
}

fn non_empty(text: &str) -> Option<String> {
    (!text.is_empty()).then(|| text.to_string())
}

fn clean(program: &str) -> Option<String> {
    let expanded = expand_env_path(program);
    (!expanded.is_empty()).then_some(expanded)
}

/// Simple splitter without file-system access (used for startup commands and previews).
pub fn split_command_line(command: &str) -> (Option<String>, Option<String>) {
    split_command_line_with(command, &|_| false)
}

/// Whether `program` is a bare name without any directory component.
pub fn is_bare_name(program: &str) -> bool {
    !program.contains(['\\', '/', ':']) && !winpath::is_absolute(program)
}

/// Parse and classify an uninstall command.
pub fn parse_command_line(command: &str) -> ParsedCommand {
    let raw = command.trim().to_string();
    let (program, arguments) = split_command_line_with(&raw, &|path| Path::new(path).is_file());
    let args_text = arguments.clone().unwrap_or_default();
    let args = tokenize_command_line(&args_text);
    let program_name = program
        .as_deref()
        .map(|p| winpath::file_name(p).to_lowercase());
    let product_code = extract_product_code(&args_text).or_else(|| extract_product_code(&raw));
    let extension = program.as_deref().and_then(winpath::extension);

    let mut parsed = ParsedCommand {
        raw,
        program,
        arguments,
        args,
        kind: CommandKind::Unknown,
        product_code,
        trust: CommandTrust::Trusted,
        problem: None,
    };

    let Some(program) = parsed.program.clone() else {
        parsed.trust = CommandTrust::Untrusted;
        parsed.problem = Some("the uninstall command is empty".to_string());
        return parsed;
    };

    match program_name.as_deref() {
        Some("msiexec.exe") | Some("msiexec") => {
            parsed.kind = CommandKind::Msi;
            if parsed.product_code.is_none() {
                parsed.trust = CommandTrust::Untrusted;
                parsed.problem =
                    Some("msiexec is invoked without a valid product code".to_string());
            } else if parsed.args.iter().any(|a| {
                MSI_INSTALL_SWITCHES.contains(&a.to_ascii_lowercase().as_str())
                    || a.to_ascii_lowercase().starts_with("/i{")
            }) {
                parsed.trust = CommandTrust::Untrusted;
                parsed.problem =
                    Some("the command installs or modifies instead of uninstalling".to_string());
            }
            return parsed;
        }
        Some("rundll32.exe") | Some("rundll32") => {
            parsed.kind = CommandKind::Rundll32;
            parsed.trust = CommandTrust::NeedsReview;
            let library = parsed
                .args
                .first()
                .and_then(|a| a.split(',').next())
                .unwrap_or_default();
            if library.is_empty() || !Path::new(&expand_env_path(library)).is_file() {
                parsed.trust = CommandTrust::Untrusted;
                parsed.problem =
                    Some("rundll32 is invoked with a library that does not exist".to_string());
            }
            return parsed;
        }
        Some(name) if SCRIPT_HOSTS.contains(&name) => {
            parsed.kind = CommandKind::Script;
            parsed.trust = CommandTrust::Untrusted;
            parsed.problem = Some(format!(
                "{name} is a script host; the application never runs script interpreters"
            ));
            return parsed;
        }
        _ => {}
    }
    if extension
        .as_deref()
        .is_some_and(|ext| SCRIPT_EXTENSIONS.contains(&ext))
    {
        parsed.kind = CommandKind::Script;
        parsed.trust = CommandTrust::Untrusted;
        parsed.problem =
            Some("the uninstall command points to a script, not to a program".to_string());
        return parsed;
    }
    if program.contains(['&', '|', '>', '<']) {
        parsed.trust = CommandTrust::Untrusted;
        parsed.problem = Some("the uninstall command contains shell operators".to_string());
        return parsed;
    }
    if parsed
        .arguments
        .as_deref()
        .is_some_and(|a| a.contains(['&', '|', '>', '<']))
        || parsed
            .args
            .iter()
            .any(|a| matches!(a.to_ascii_lowercase().as_str(), "/i" | "-i" | "/install"))
    {
        // The arguments are passed verbatim to the uninstaller (never through a shell), but
        // such commands are unusual enough to require explicit confirmation.
        parsed.trust = CommandTrust::NeedsReview;
    }
    parsed.kind = CommandKind::Exe;
    parsed
}

/// Find an MSI product code (`{GUID}`) in a string.
pub fn extract_product_code(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    if bytes.len() < 38 {
        return None;
    }
    for start in 0..=bytes.len() - 38 {
        if bytes[start] == b'{' && bytes[start + 37] == b'}' {
            let candidate = &text[start..start + 38];
            if validator::is_valid_product_code(candidate) {
                return Some(candidate.to_string());
            }
        }
    }
    None
}

/// Options influencing the plan.
#[derive(Debug, Clone, Default)]
pub struct UninstallOptions {
    /// Prefer the registered quiet uninstall string (or MSI `/quiet`).
    pub quiet: bool,
    /// Launch through UAC (`runas`).
    pub elevated: bool,
    /// Directory receiving MSI log files.
    pub log_dir: Option<PathBuf>,
    /// The process already runs elevated (then `runas` is unnecessary).
    pub is_elevated: bool,
    /// Whether unusual (needs-review) commands may be launched.
    pub allow_needs_review: bool,
}

/// A validated, ready-to-run uninstall.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UninstallPlan {
    pub app_id: String,
    pub app_name: String,
    pub method: UninstallMethod,
    /// Absolute program path (empty for blocked plans).
    pub program: String,
    pub args: Vec<String>,
    /// Verbatim argument tail reproduced from the registry (exe uninstallers).
    pub raw_tail: Option<String>,
    pub working_dir: Option<String>,
    pub quiet: bool,
    pub hide_window: bool,
    pub needs_elevation: bool,
    pub trust: CommandTrust,
    pub product_code: Option<String>,
    /// The plan will not run; this explains why.
    pub blocked_reason: Option<String>,
    /// Notes shown to the user before confirming.
    pub warnings: Vec<String>,
    pub log_file: Option<String>,
}

impl UninstallPlan {
    /// Whether the plan can be launched.
    pub fn is_runnable(&self) -> bool {
        self.blocked_reason.is_none()
    }

    /// One-line, redacted description for logs and history.
    pub fn description(&self) -> String {
        let tail = self
            .raw_tail
            .as_deref()
            .filter(|t| !t.trim().is_empty())
            .map(|t| t.trim().to_string())
            .unwrap_or_else(|| self.args.join(" "));
        let tail = tail.trim();
        let separator = if tail.is_empty() { "" } else { " " };
        validator::redact(&format!("{}{separator}{tail}", self.program))
    }

    fn blocked(mut self, reason: &str) -> UninstallPlan {
        self.blocked_reason = Some(reason.to_string());
        self
    }
}

/// Build an [`UninstallPlan`] for an installed application.
pub fn plan_uninstall(app: &InstalledApp, options: &UninstallOptions) -> UninstallPlan {
    let mut plan = UninstallPlan {
        app_id: app.id.clone(),
        app_name: app.name.clone(),
        method: UninstallMethod::None,
        program: String::new(),
        args: Vec::new(),
        raw_tail: None,
        working_dir: None,
        quiet: options.quiet,
        hide_window: false,
        needs_elevation: options.elevated,
        trust: CommandTrust::Trusted,
        product_code: app.msi_product_code.clone(),
        blocked_reason: None,
        warnings: Vec::new(),
        log_file: None,
    };
    if app.system_component {
        return plan.blocked(
            "system components and updates are managed by Windows, not by this application",
        );
    }
    if app.has_warning(AppWarning::NoRemove) {
        return plan.blocked("the installer flags the entry as not removable");
    }

    // MSIX packages: delegated to the Windows package manager cmdlet with a validated name.
    if let Some(package) = &app.package_full_name {
        if !validator::is_valid_package_full_name(package) {
            return plan.blocked("the package name is not a valid package full name");
        }
        plan.method = UninstallMethod::Msix;
        plan.program = system_program(r"WindowsPowerShell\v1.0\powershell.exe");
        plan.args = vec![
            "-NoProfile".into(),
            "-NonInteractive".into(),
            "-Command".into(),
            format!("Remove-AppxPackage -Package {package} -ErrorAction Stop"),
        ];
        plan.hide_window = true;
        plan.warnings.push(
            "Package removal is performed by the Windows Remove-AppxPackage cmdlet.".to_string(),
        );
        return plan;
    }

    // MSI products: always rebuilt from the product code with documented switches.
    if let Some(code) = &app.msi_product_code {
        return plan_msi(plan, app, code, options);
    }

    let registered = app
        .uninstall_string
        .as_ref()
        .filter(|s| !s.trim().is_empty())
        .or(app.quiet_uninstall_string.as_ref());
    let Some(registered) = registered else {
        return plan.blocked("no uninstall command is registered");
    };
    let use_quiet = options.quiet
        && app
            .quiet_uninstall_string
            .as_ref()
            .is_some_and(|s| !s.trim().is_empty());
    let command_text = if use_quiet {
        app.quiet_uninstall_string.as_deref().unwrap_or(registered)
    } else {
        registered
    };
    let parsed = parse_command_line(command_text);
    if parsed.product_code.is_some() {
        plan.product_code = parsed.product_code.clone();
    }
    if parsed.trust == CommandTrust::Untrusted {
        plan.trust = parsed.trust;
        return plan.blocked(
            parsed
                .problem
                .as_deref()
                .unwrap_or("the registered uninstall command is not trusted"),
        );
    }
    if parsed.kind == CommandKind::Msi {
        return plan_msi(
            plan,
            app,
            parsed.product_code.as_deref().unwrap_or_default(),
            options,
        );
    }
    if parsed.kind == CommandKind::Rundll32 || parsed.trust == CommandTrust::NeedsReview {
        plan.trust = CommandTrust::NeedsReview;
        if !options.allow_needs_review {
            return plan.blocked(
                "the registered uninstall command is unusual and needs explicit confirmation",
            );
        }
    }
    let Some(program) = parsed.program.clone() else {
        return plan.blocked("the uninstall command could not be parsed");
    };
    plan.method = UninstallMethod::Exe;
    let Some(path) = resolve_program(&program, app) else {
        return plan
            .blocked("the uninstaller is a bare name and no installation directory is known");
    };
    if !Path::new(&path).is_file() {
        return plan.blocked(&format!(
            "the uninstaller \"{}\" does not exist",
            validator::redact(&path)
        ));
    }
    plan.program = path.clone();
    plan.raw_tail = parsed.arguments.clone();
    plan.args = parsed.args.clone();
    plan.working_dir = Some(winpath::parent(&path).unwrap_or_default().to_string());
    plan.hide_window = plan.quiet;
    if app.hive == RegRoot::Hklm && !options.is_elevated {
        plan.warnings.push("The application was installed for all users; the uninstaller may ask for administrator rights.".to_string());
    }
    if parsed.arguments.as_deref().is_some_and(|a| a.contains('"')) {
        plan.warnings.push("The registered command contains quoted arguments; it is reproduced exactly as registered.".to_string());
    }
    plan
}

fn plan_msi(
    mut plan: UninstallPlan,
    app: &InstalledApp,
    code: &str,
    options: &UninstallOptions,
) -> UninstallPlan {
    if !validator::is_valid_product_code(code) {
        return plan.blocked("the MSI product code is malformed");
    }
    plan.method = UninstallMethod::Msi;
    plan.product_code = Some(code.to_string());
    plan.program = system_program("msiexec.exe");
    plan.needs_elevation =
        options.elevated || (options.quiet && app.hive == RegRoot::Hklm && !options.is_elevated);
    plan.hide_window = options.quiet;
    plan.args = vec![
        "/x".to_string(),
        code.to_string(),
        if options.quiet {
            "/quiet".into()
        } else {
            "/passive".into()
        },
        "/norestart".to_string(),
    ];
    if let Some(dir) = options.log_dir.as_ref() {
        let file = dir.join(format!(
            "msi-{}-{}.log",
            code.trim_matches(['{', '}']),
            uuid::Uuid::new_v4()
        ));
        plan.args.push("/l*v".into());
        plan.args.push(file.to_string_lossy().to_string());
        plan.log_file = Some(file.to_string_lossy().to_string());
    }
    plan.warnings.push(
        "The Windows Installer service removes the product; a reboot may be requested.".to_string(),
    );
    plan
}

/// Path of a program in the Windows system directory.
pub fn system_program(relative: &str) -> String {
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    format!(
        "{}\\System32\\{}",
        system_root.trim_end_matches('\\'),
        relative
    )
}

/// Resolve a program token: environment expansion, bare names against the install
/// location and the system directory, and absolute paths as-is.
pub fn resolve_program(program: &str, app: &InstalledApp) -> Option<String> {
    let expanded = expand_env_path(program);
    if expanded.is_empty() {
        return None;
    }
    if !is_bare_name(&expanded) {
        return Some(expanded);
    }
    if let Some(location) = app.install_location.as_ref() {
        let candidate = location.join(&expanded);
        if candidate.is_file() {
            return Some(candidate.to_string_lossy().to_string());
        }
    }
    if expanded.to_lowercase().starts_with("msiexec") {
        return Some(system_program("msiexec.exe"));
    }
    None
}

/// Build the launch specification for a plan.
pub fn launch_spec(plan: &UninstallPlan) -> LaunchSpec {
    let mut spec = LaunchSpec::new(&plan.program).with_args(plan.args.iter().cloned());
    if plan.method == UninstallMethod::Exe {
        spec.raw_tail = plan.raw_tail.clone();
    }
    spec.working_dir = plan.working_dir.as_ref().map(PathBuf::from);
    spec.hide_window = plan.hide_window;
    spec.elevated = plan.needs_elevation;
    spec
}

/// Interpretation of an uninstaller exit code.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExitInterpretation {
    pub success: bool,
    pub reboot_required: bool,
    pub user_cancelled: bool,
    pub needs_elevation: bool,
    pub message: String,
}

/// `ERROR_SUCCESS_REBOOT_REQUIRED`
pub const ERROR_SUCCESS_REBOOT_REQUIRED: i32 = 3010;
/// `ERROR_SUCCESS_REBOOT_INITIATED`
pub const ERROR_SUCCESS_REBOOT_INITIATED: i32 = 1641;
/// `ERROR_CANCELLED`
pub const ERROR_CANCELLED: i32 = 1223;
/// `ERROR_ACCESS_DENIED`
pub const ERROR_ACCESS_DENIED: i32 = 5;
/// MSI: the user cancelled the dialog.
pub const MSI_USER_CANCELLED: i32 = 1602;
/// MSI: the product is not registered with Windows Installer.
pub const MSI_UNKNOWN_PRODUCT: i32 = 1605;
/// MSI: another installation is in progress.
pub const MSI_INSTALL_RUNNING: i32 = 1618;
/// MSI: the installation requires privileges that were not granted.
pub const MSI_INSUFFICIENT_PRIVILEGES: i32 = 1925;
/// `CreateProcess` reports that the target requires elevation.
pub const ERROR_ELEVATION_REQUIRED: u32 = 740;

pub fn interpret_exit_code(method: UninstallMethod, code: Option<i32>) -> ExitInterpretation {
    let mut result = ExitInterpretation {
        success: false,
        reboot_required: false,
        user_cancelled: false,
        needs_elevation: false,
        message: String::new(),
    };
    match (method, code) {
        (_, None) => {
            result.message =
                "the process was terminated before it could report an exit code".to_string()
        }
        (_, Some(0)) => {
            result.success = true;
            result.message = "uninstaller completed successfully".to_string();
        }
        (_, Some(ERROR_SUCCESS_REBOOT_REQUIRED | ERROR_SUCCESS_REBOOT_INITIATED)) => {
            result.success = true;
            result.reboot_required = true;
            result.message =
                "uninstaller completed; a reboot is required to finish the removal".to_string();
        }
        (_, Some(ERROR_CANCELLED | MSI_USER_CANCELLED)) => {
            result.user_cancelled = true;
            result.message = "the uninstallation was cancelled by the user".to_string();
        }
        (_, Some(ERROR_ACCESS_DENIED)) => {
            result.needs_elevation = true;
            result.message =
                "access denied: the uninstaller needs administrator rights".to_string();
        }
        (UninstallMethod::Msi, Some(MSI_UNKNOWN_PRODUCT)) => {
            result.success = true;
            result.message =
                "the product is not registered with Windows Installer anymore".to_string();
        }
        (UninstallMethod::Msi, Some(MSI_INSTALL_RUNNING)) => {
            result.message = "another Windows Installer operation is in progress".to_string();
        }
        (UninstallMethod::Msi, Some(MSI_INSUFFICIENT_PRIVILEGES)) => {
            result.needs_elevation = true;
            result.message =
                "the uninstallation requires administrator rights that were not granted"
                    .to_string();
        }
        (UninstallMethod::Msix, Some(code)) => {
            result.message = format!("Remove-AppxPackage failed with exit code {code}");
        }
        (_, Some(code)) => {
            result.message = format!("the uninstaller exited with code {code}");
        }
    }
    result
}

/// Monitor an uninstaller process until it finishes or the timeout elapses.
///
/// An uninstaller is never terminated on request: interrupting one half-way can leave
/// the application in a broken state, so cancellation is only offered before launch.
pub fn monitor_uninstaller(
    process: &mut dyn LaunchedProcess,
    timeout: Duration,
    on_tick: impl FnMut(Duration),
) -> std::io::Result<ProcessOutcome> {
    let options = MonitorOptions {
        poll_interval: Duration::from_millis(100),
        timeout: Some(timeout),
        cancel: None,
        allow_kill: false,
    };
    monitor(process, &options, on_tick)
}

/// Overall verdict of a removal verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Removed,
    PartiallyRemoved,
    StillPresent,
    Unknown,
}

/// Verification of the system state after an uninstall.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemovalVerification {
    pub registry_entry_present: Option<bool>,
    pub install_dir_present: Option<bool>,
    pub install_dir: Option<String>,
    pub running_processes: Vec<String>,
    pub verdict: Verdict,
    pub summary: String,
}

/// Check whether the application is really gone: its uninstall entry, install directory
/// and processes are inspected. "Never assume an uninstaller succeeded just because it
/// launched" - this is the evidence the UI and the history rely on.
pub fn verify_removal(
    app: &InstalledApp,
    registry: &dyn Registry,
    running: &[String],
) -> RemovalVerification {
    let registry_entry_present = app
        .registry_coordinates()
        .and_then(|(root, view, path)| registry.key_exists(root, &path, view).ok());
    let install_dir = app.install_location_string();
    let install_dir_present = install_dir.as_ref().map(|dir| Path::new(dir).is_dir());
    let prefix = install_dir.as_deref().map(winpath::key);
    let running_processes = running
        .iter()
        .filter(|path| prefix.as_ref().is_some_and(|p| winpath::is_within(path, p)))
        .map(|path| validator::redact(path))
        .collect::<Vec<String>>();
    let verdict = match (registry_entry_present, install_dir_present) {
        (Some(false), Some(true)) => Verdict::PartiallyRemoved,
        (Some(false), _) => Verdict::Removed,
        (Some(true), _) => Verdict::StillPresent,
        (None, Some(true)) => Verdict::StillPresent,
        (None, None) => Verdict::Unknown,
        (None, Some(false)) => Verdict::Removed,
    };
    let mut summary = match (registry_entry_present, install_dir_present) {
        (Some(false), Some(false)) => {
            "the uninstall entry and the installation directory are gone".to_string()
        }
        (Some(false), Some(true)) => {
            "the uninstall entry is gone but the installation directory still exists".to_string()
        }
        (Some(false), None) => "the uninstall entry is gone".to_string(),
        (Some(true), _) => "the uninstall entry is still registered".to_string(),
        (None, Some(true)) => "the installation directory is still present".to_string(),
        (None, Some(false)) => "the installation directory is gone".to_string(),
        (None, None) => "the application state could not be determined".to_string(),
    };
    if !running_processes.is_empty() {
        summary.push_str(&format!(
            "; {} application process(es) still running",
            running_processes.len()
        ));
    }
    RemovalVerification {
        registry_entry_present,
        install_dir_present,
        install_dir,
        running_processes,
        verdict,
        summary,
    }
}

impl RemovalVerification {
    /// Applications that are still fully present are not eligible for leftover scanning.
    pub fn is_removable_for_scan(&self) -> bool {
        !matches!(self.verdict, Verdict::StillPresent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windows::registry::{RegValueData, RegView, UNINSTALL_PATH};

    fn app_with(command: &str) -> InstalledApp {
        let mut app = InstalledApp::new(
            "Example App",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Example App",
            RegRoot::Hklm,
            RegView::System64,
        );
        app.uninstall_string = Some(command.to_string());
        app
    }

    #[test]
    fn tokenizes_like_windows() {
        assert_eq!(
            tokenize_command_line(r#"a b "c d" e"#),
            vec!["a", "b", "c d", "e"]
        );
        assert_eq!(
            tokenize_command_line(r#""C:\Program Files\App\un.exe" /S /D=C:\x"#),
            vec![r"C:\Program Files\App\un.exe", "/S", r"/D=C:\x"]
        );
        assert_eq!(
            tokenize_command_line(r#""quoted\"inner" x"#),
            vec!["quoted\"inner", "x"]
        );
        assert_eq!(tokenize_command_line(""), Vec::<String>::new());
        assert_eq!(tokenize_command_line("   "), Vec::<String>::new());
        assert_eq!(
            tokenize_command_line(r#"a\\b "c\\d""#),
            vec![r"a\\b", r"c\\d"]
        );
    }

    #[test]
    fn quoting_round_trips() {
        for arg in ["plain", "with space", "a\"b", "C:\\dir\\", "", "tab\tchar"] {
            let line = format!("prog.exe {}", quote_argument(arg));
            let tokens = tokenize_command_line(&line);
            assert_eq!(tokens, vec!["prog.exe", arg], "round trip for {arg:?}");
        }
        assert_eq!(quote_argument("a\"b"), "\"a\\\"b\"");
    }

    #[test]
    fn splits_commands() {
        assert_eq!(
            split_command_line(r#""C:\Program Files\App\uninstall.exe" /S"#),
            (
                Some(r"C:\Program Files\App\uninstall.exe".to_string()),
                Some("/S".to_string())
            )
        );
        assert_eq!(
            split_command_line(r"C:\Apps\un.exe /x"),
            (Some(r"C:\Apps\un.exe".to_string()), Some("/x".to_string()))
        );
        assert_eq!(
            split_command_line(r"C:\Apps Without Quote\uninstall.exe -s"),
            (
                Some(r"C:\Apps Without Quote\uninstall.exe".to_string()),
                Some("-s".to_string())
            ),
            "extension heuristic"
        );
        assert_eq!(
            split_command_line("msiexec /x {GUID}"),
            (Some("msiexec".to_string()), Some("/x {GUID}".to_string()))
        );
        assert_eq!(
            split_command_line(r"C:\Windows\System32\runonce.exe /x"),
            (
                Some(r"C:\Windows\System32\runonce.exe".to_string()),
                Some("/x".to_string())
            )
        );
        assert_eq!(
            split_command_line(r"C:\Program Files\App\uninstall.exe"),
            (
                Some(r"C:\Program Files\App\uninstall.exe".to_string()),
                None
            )
        );
        assert_eq!(split_command_line("  "), (None, None));
        assert_eq!(
            split_command_line(r"C:\Apps\NoExtension\uninstaller -q"),
            (
                Some(r"C:\Apps\NoExtension\uninstaller".to_string()),
                Some("-q".to_string())
            ),
            "no extension: first token only"
        );
        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("un install.exe");
        std::fs::write(&exe, "").unwrap();
        let (program, args) =
            split_command_line_with(&format!("{} /S", exe.to_string_lossy()), &|p| {
                Path::new(p).is_file()
            });
        assert_eq!(program.as_deref(), Some(exe.to_string_lossy().as_ref()));
        assert_eq!(args.as_deref(), Some("/S"));
    }

    #[test]
    fn classifies_commands() {
        let msi = parse_command_line("MsiExec.exe /X{01234567-89AB-CDEF-0123-456789ABCDEF}");
        assert_eq!(
            (msi.kind, msi.trust),
            (CommandKind::Msi, CommandTrust::Trusted)
        );
        assert_eq!(
            msi.product_code.as_deref(),
            Some("{01234567-89AB-CDEF-0123-456789ABCDEF}")
        );
        let install = parse_command_line("msiexec /i {01234567-89AB-CDEF-0123-456789ABCDEF}");
        assert_eq!(
            install.trust,
            CommandTrust::Untrusted,
            "install commands refused"
        );
        assert_eq!(
            extract_product_code("/x{01234567-89ab-cdef-0123-456789abcdef}").as_deref(),
            Some("{01234567-89ab-cdef-0123-456789abcdef}")
        );
        let script = parse_command_line(r#"cmd.exe /c "C:\Program Files\App\un.bat""#);
        assert_eq!(
            (script.kind, script.trust),
            (CommandKind::Script, CommandTrust::Untrusted)
        );
        let bad_script = parse_command_line(r"C:\Program Files\App\uninstall.vbs");
        assert!(bad_script.trust == CommandTrust::Untrusted);
        let shellish = parse_command_line(r"C:\Program Files\App\uninstall.exe & del *");
        assert_eq!(
            shellish.trust,
            CommandTrust::NeedsReview,
            "shell operators in arguments need review"
        );
        let broken = parse_command_line("");
        assert!(broken.program.is_none() && broken.problem.is_some());
        assert!(is_bare_name("uninstall.exe") && !is_bare_name(r"C:\x.exe"));
    }

    #[test]
    fn plans_are_built_safely() {
        let script = app_with("cmd.exe /c x.bat");
        let plan = plan_uninstall(&script, &UninstallOptions::default());
        assert_eq!(plan.method, UninstallMethod::None);
        assert!(
            !plan.is_runnable() && plan.blocked_reason.clone().unwrap().contains("script host")
        );
        assert!(plan.description().is_empty());

        let dir = tempfile::tempdir().unwrap();
        let exe = dir.path().join("uninstall.exe");
        std::fs::write(&exe, "").unwrap();
        let exe_app = app_with(&format!("\"{}\" /S", exe.to_string_lossy()));
        let plan = plan_uninstall(&exe_app, &UninstallOptions::default());
        assert!(plan.is_runnable());
        assert_eq!(plan.method, UninstallMethod::Exe);
        assert_eq!(plan.raw_tail.as_deref(), Some("/S"));
        assert_eq!(plan.program, exe.to_string_lossy());
        assert!(!plan.needs_elevation && !plan.hide_window);
        // The description is redacted for logs: the profile name never survives.
        assert_eq!(
            plan.description(),
            crate::utils::validator::redact(&format!("{} /S", exe.to_string_lossy()))
        );
        let spec = launch_spec(&plan);
        assert_eq!(spec.raw_tail.as_deref(), Some("/S"));
        assert_eq!(spec.working_dir.as_deref(), Some(dir.path()));

        std::fs::remove_file(&exe).unwrap();
        let missing = plan_uninstall(&exe_app, &UninstallOptions::default());
        assert!(!missing.is_runnable());
        assert!(missing.blocked_reason.unwrap().contains("does not exist"));

        let mut msi_app = InstalledApp::new(
            "Msi App",
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{01234567-89AB-CDEF-0123-456789ABCDEF}",
            RegRoot::Hklm,
            RegView::System64,
        );
        msi_app.msi_product_code = Some("{01234567-89AB-CDEF-0123-456789ABCDEF}".into());
        let plan = plan_uninstall(
            &msi_app,
            &UninstallOptions {
                quiet: true,
                log_dir: Some(dir.path().to_path_buf()),
                ..UninstallOptions::default()
            },
        );
        assert!(plan.is_runnable());
        assert!(
            plan.needs_elevation,
            "quiet MSI removal of a per-machine product needs elevation"
        );
        assert!(
            plan.args.contains(&"/quiet".to_string())
                && plan.args.contains(&"/norestart".to_string())
        );
        assert!(plan.log_file.is_some());
        assert!(!plan_uninstall(&msi_app, &UninstallOptions::default()).needs_elevation);
    }

    #[test]
    fn exit_code_interpretation() {
        assert!(interpret_exit_code(UninstallMethod::Exe, Some(0)).success);
        let reboot = interpret_exit_code(UninstallMethod::Msi, Some(3010));
        assert!(reboot.success && reboot.reboot_required);
        let cancelled = interpret_exit_code(UninstallMethod::Exe, Some(1223));
        assert!(cancelled.user_cancelled && !cancelled.success);
        let denied = interpret_exit_code(UninstallMethod::Exe, Some(5));
        assert!(denied.needs_elevation);
        assert!(interpret_exit_code(UninstallMethod::Msi, Some(1605)).success);
        assert!(interpret_exit_code(UninstallMethod::Msi, Some(1925)).needs_elevation);
        assert!(interpret_exit_code(UninstallMethod::Msix, Some(1))
            .message
            .contains("1"));
        assert!(!interpret_exit_code(UninstallMethod::Exe, None).success);
    }

    #[test]
    fn verifies_removal() {
        let registry = crate::windows::mock::MemoryRegistry::new();
        let key = format!("{UNINSTALL_PATH}\\Example");
        registry.set(
            RegRoot::Hklm,
            RegView::System64,
            &key,
            "DisplayName",
            RegValueData::String("Example".into()),
        );
        let dir = tempfile::tempdir().unwrap();
        let mut app = InstalledApp::new(
            "Example",
            format!("HKLM\\{key}"),
            RegRoot::Hklm,
            RegView::System64,
        );
        app.install_location = Some(dir.path().to_path_buf());
        let verification = verify_removal(
            &app,
            &registry,
            &[
                dir.path().join("app.exe").to_string_lossy().to_string(),
                "/other/process.exe".into(),
            ],
        );
        assert_eq!(verification.verdict, Verdict::StillPresent);
        assert_eq!(
            verification.running_processes.len(),
            1,
            "only processes of the application are listed"
        );
        registry
            .delete_key(RegRoot::Hklm, &key, RegView::System64)
            .unwrap();
        let verification = verify_removal(&app, &registry, &[]);
        assert_eq!(verification.verdict, Verdict::PartiallyRemoved);
        std::fs::remove_dir_all(dir.path()).unwrap();
        let verification = verify_removal(&app, &registry, &[]);
        assert_eq!(verification.verdict, Verdict::Removed);
        assert!(verification.is_removable_for_scan());
        let unknown = verify_removal(
            &InstalledApp::new("x", "", RegRoot::Hkcu, RegView::System64),
            &registry,
            &[],
        );
        assert_eq!(unknown.verdict, Verdict::Unknown);
        assert_eq!(
            verify_removal(
                &InstalledApp::new("x", "HKCU\\missing-key", RegRoot::Hkcu, RegView::System64),
                &registry,
                &[]
            )
            .verdict,
            Verdict::Removed
        );
        assert_eq!(
            verify_removal(
                &InstalledApp::new("x", "relative-key", RegRoot::Hkcu, RegView::System64),
                &registry,
                &[]
            )
            .verdict,
            Verdict::Removed,
            "keys without a hive prefix fall back to the entry's hive"
        );
    }
}
