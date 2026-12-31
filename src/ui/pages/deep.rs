//! Hasstal: choose an application, review the plan, run its official uninstaller,
//! read the verification, then scan and clean the leftovers.

use egui::RichText;

use crate::core::uninstall::{CommandTrust, Verdict};
use crate::models::history::UninstallRecord;
use crate::services::uninstall_service::{UninstallOutcome, UninstallProgress, UninstallService};
use crate::utils::format::{human_duration, human_duration_ms};

use super::super::app::{CleanupOrigin, DeepApp, Page};
use super::super::components::{
    badge, banner, card, choice, kv, section_title, status_color, Icon,
};
use super::super::i18n::tr;
use super::super::theme::{self, Palette};
use super::cleanup;

pub(crate) fn phase_text(progress: Option<&UninstallProgress>) -> String {
    match progress {
        None | Some(UninstallProgress::Preparing) => tr("Preparing the uninstall"),
        Some(UninstallProgress::RestorePoint) => tr("Creating a restore point"),
        Some(UninstallProgress::Running(elapsed)) => format!(
            "{} {}",
            tr("Uninstaller running for"),
            human_duration(*elapsed)
        ),
        Some(UninstallProgress::Verifying) => tr("Verifying the removal"),
        Some(UninstallProgress::Scanning(phase)) => {
            format!("{} {}", tr("Scanning leftovers:"), tr(phase.label()))
        }
    }
}

pub fn show(app: &mut DeepApp, ui: &mut egui::Ui) {
    let palette = app.palette;
    let uninstall_running = app.deep_uninstall_running();
    let scanning = app.deep_scan_running();
    let busy = app.mutating();

    if uninstall_running {
        // Step 2 while the uninstaller runs.
        let mut cancel = false;
        card(ui, &palette, "Uninstaller in progress", |ui| {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(phase_text(app.deep.progress.as_ref()));
                if ui.button(tr("Cancel")).clicked() {
                    cancel = true;
                }
            });
            ui.label(
                RichText::new(tr("Cancellation is honoured only before the uninstaller starts; a running uninstaller is always awaited and never killed."))
                    .size(theme::FONT_SMALL)
                    .color(palette.text_dim),
            );
        });
        if cancel {
            app.cancel_uninstall();
        }
        return;
    }

    if app.deep.outcome.is_none() {
        choose(app, ui, &palette);
    } else if ui.button(tr("Back to program list")).clicked() {
        app.deep.app = None;
        app.deep.outcome = None;
        app.deep.selected.clear();
        app.deep.last_report = None;
        app.deep.detail = None;
        app.page = Page::Installed;
        return;
    }

    // Step 2: the recorded outcome.
    let mut outcome = app.deep.outcome.take();
    let mut scan_requested = false;
    if let Some(outcome) = &mut outcome {
        let mut open_history = false;
        let mut open_log = false;
        card(ui, &palette, "Result", |ui| {
            outcome_summary(ui, &palette, outcome);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        !busy && !scanning,
                        egui::Button::new(tr("Scan for leftovers")),
                    )
                    .clicked()
                {
                    scan_requested = true;
                }
                if outcome.log_file.is_some() && ui.button(tr("Open log folder")).clicked() {
                    open_log = true;
                }
                if ui.button(tr("Go to history")).clicked() {
                    open_history = true;
                }
            });
        });
        if open_history {
            app.page = Page::History;
        }
        if open_log {
            let dir = app.platform.log_dir.to_string_lossy().to_string();
            app.open_folder(&dir);
        }

        // Step 3: leftovers.
        let report = outcome.leftovers.take();
        if let Some(report) = &report {
            section_title(ui, &palette, &tr("Leftovers found after the uninstall"));
            if !outcome.removed() {
                banner(
                    ui,
                    &palette,
                    Icon::Warning,
                    palette.warning,
                    &tr("The program is still installed, so nothing is selected. Delete these files only if you are sure."),
                );
            }
            if let Some(progress) = app.deep.cleanup_progress.clone() {
                if cleanup::cleanup_progress(ui, &palette, progress) {
                    app.cancel_cleanup(CleanupOrigin::Deep);
                }
            }
            cleanup::leftovers_browser(app, ui, CleanupOrigin::Deep, report);
            if let Some(last) = app.deep.last_report.take() {
                cleanup::last_report(ui, &palette, &last);
                app.deep.last_report = Some(last);
            }
        }
        outcome.leftovers = report;
    }
    app.deep.outcome = outcome;

    if scanning {
        let mut cancel = false;
        card(ui, &palette, "Leftover scan in progress", |ui| {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(phase_text(app.deep.progress.as_ref()));
                if ui.button(tr("Cancel scan")).clicked() {
                    cancel = true;
                }
            });
        });
        if cancel {
            app.cancel_deep_scan();
        }
    } else if !busy
        && app
            .deep
            .outcome
            .as_ref()
            .is_some_and(|o| o.leftovers.is_none())
    {
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(tr("No leftover scan has run yet for this application."))
                    .color(palette.text_dim),
            );
            if ui.button(tr("Scan for leftovers")).clicked() {
                scan_requested = true;
            }
        });
    }
    if scan_requested {
        app.start_deep_scan();
    }
}

/// Step 1: choose the application and review the plan.
fn choose(app: &mut DeepApp, ui: &mut egui::Ui, palette: &Palette) {
    let mut chosen: Option<String> = None;
    let mut reset = false;
    let mut uninstall = false;
    let options: Vec<(String, String)> = app
        .installed
        .iter()
        .map(|a| (a.id.clone(), a.name.clone()))
        .collect();
    let mut current = app
        .deep
        .app
        .as_ref()
        .map(|a| a.id.clone())
        .unwrap_or_default();
    let item = app.deep.app.clone();
    let busy = app.mutating();
    card(ui, palette, "1. Choose the application", |ui| {
        ui.horizontal(|ui| {
            ui.label(tr("Application"));
            choice(
                ui,
                "deep-app-choice",
                &mut current,
                options,
                &tr("Select an application"),
            );
            if !current.is_empty()
                && app.deep.app.as_ref().map(|a| a.id.as_str()) != Some(current.as_str())
            {
                chosen = Some(current.clone());
            }
            if item.is_some() && ui.button(tr("Clear selection")).clicked() {
                reset = true;
            }
        });
        let Some(selected) = &item else {
            ui.add_space(6.0);
            ui.label(
                RichText::new(tr("Select an installed application to see its uninstall plan, or pick it on the Installed Applications page."))
                    .size(theme::FONT_SMALL)
                    .color(palette.text_dim),
            );
            return;
        };
        let plan = UninstallService::plan(selected, &app.deep_options());
        let running = app.installed_running.len();
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            app.draw_app_icon(ui, selected, 28.0);
            ui.add(
                egui::Label::new(
                    RichText::new(&selected.name)
                        .size(theme::FONT_HEADING)
                        .strong()
                        .color(palette.text),
                )
                .selectable(false),
            );
            ui.label(
                RichText::new(
                    selected
                        .version
                        .clone()
                        .map(|v| format!("{} {v}", tr("Version")))
                        .unwrap_or_default(),
                )
                .color(palette.text_dim),
            );
            if let Some(publisher) = &selected.publisher {
                ui.label(RichText::new(publisher).color(palette.text_dim));
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut app.deep.quiet, tr("Quiet uninstall"));
            ui.checkbox(&mut app.deep.elevated, tr("Run elevated"));
            ui.checkbox(
                &mut app.deep.allow_needs_review,
                tr("Allow unusual commands"),
            );
        });
        egui::Grid::new("deep-plan")
            .num_columns(2)
            .spacing([16.0, 4.0])
            .show(ui, |ui| {
                kv(ui, palette, "Method", tr(plan.method.label()));
                kv(ui, palette, "Command", plan.description());
                if let Some(log) = &plan.log_file {
                    kv(ui, palette, "Log file", log);
                }
            });
        ui.horizontal_wrapped(|ui| {
            if running > 0 {
                banner(ui, palette, Icon::Server, palette.warning, &format!("{running} {}", tr("processes run from the installation folder; close the application before uninstalling")));
            } else {
                ui.label(RichText::new(tr("No process runs from the installation folder")).size(theme::FONT_SMALL).color(palette.text_dim));
            }
            if ui.button(tr("Check running processes")).clicked() {
                app.refresh_running();
            }
        });
        for warning in &selected.warnings {
            ui.add_space(4.0);
            banner(
                ui,
                palette,
                Icon::Warning,
                palette.warning,
                &tr(warning.label()),
            );
        }
        if let Some(reason) = &plan.blocked_reason {
            ui.add_space(4.0);
            banner(
                ui,
                palette,
                Icon::Warning,
                palette.danger,
                &format!("{} {reason}", tr("Cannot be uninstalled automatically:")),
            );
        }
        if plan.trust == CommandTrust::NeedsReview {
            ui.add_space(4.0);
            banner(ui, palette, Icon::Warning, palette.warning, "The registered command is unusual (for example rundll32). It runs only with 'Allow unusual commands' checked.");
        }
        if plan.needs_elevation {
            ui.add_space(4.0);
            banner(
                ui,
                palette,
                Icon::Shield,
                palette.info,
                "The uninstaller is started through UAC with administrator rights.",
            );
        }
        for note in &plan.warnings {
            ui.label(
                RichText::new(note)
                    .size(theme::FONT_SMALL)
                    .color(palette.text_dim),
            );
        }
        ui.add_space(8.0);
        ui.label(
            RichText::new(tr("After the uninstaller exits the removal is verified and the leftovers are scanned. Nothing is deleted without a separate confirmation."))
                .size(theme::FONT_SMALL)
                .color(palette.text_dim),
        );
        if ui
            .add_enabled(
                plan.is_runnable() && !busy,
                egui::Button::new(tr("Uninstall")).fill(palette.danger),
            )
            .clicked()
        {
            uninstall = true;
        }
    });
    if reset {
        app.deep.app = None;
        app.deep.outcome = None;
        app.deep.selected.clear();
        app.deep.last_report = None;
        app.deep.detail = None;
        app.select_installed(None);
    }
    if let Some(id) = chosen {
        match app.find_app(&id) {
            Some(found) => {
                app.select_installed(Some(found.id.clone()));
                app.deep.app = Some(found);
                app.deep.outcome = None;
                app.deep.selected.clear();
                app.deep.last_report = None;
                app.deep.detail = None;
            }
            None => app.toast_error("The application is no longer listed."),
        }
    }
    if uninstall {
        let id = app
            .deep
            .app
            .as_ref()
            .map(|a| a.id.clone())
            .unwrap_or_default();
        app.request_uninstall(&id);
    }
}

fn verdict_badge(ui: &mut egui::Ui, palette: &Palette, verdict: &Verdict) {
    let (color, text) = match verdict {
        Verdict::Removed => (palette.success, tr("Removed")),
        Verdict::PartiallyRemoved => (palette.warning, tr("Partially removed")),
        Verdict::StillPresent => (palette.danger, tr("Still present")),
        Verdict::Unknown => (palette.text_dim, tr("Unknown")),
    };
    badge(ui, &text, color, color);
}

fn yes_no(value: Option<bool>) -> String {
    match value {
        Some(true) => tr("Yes"),
        Some(false) => tr("No"),
        None => tr("Unknown"),
    }
}

/// Everything recorded about one uninstall (also shown in the result dialog).
pub fn outcome_summary(ui: &mut egui::Ui, palette: &Palette, outcome: &UninstallOutcome) {
    let record: &UninstallRecord = &outcome.record;
    let verification = &outcome.verification;
    let leftovers = outcome
        .leftovers
        .as_ref()
        .map(|r| r.items.len())
        .unwrap_or(0);
    ui.horizontal_wrapped(|ui| {
        verdict_badge(ui, palette, &verification.verdict);
        badge(
            ui,
            &tr(record.status.label()),
            status_color(palette, record.status),
            palette.text,
        );
        if record.reboot_required {
            badge(ui, &tr("Reboot required"), palette.warning, palette.warning);
        }
        if record.quiet {
            ui.label(
                RichText::new(tr("Quiet"))
                    .size(theme::FONT_SMALL)
                    .color(palette.text_dim),
            );
        }
        if record.elevated {
            ui.label(
                RichText::new(tr("Elevated"))
                    .size(theme::FONT_SMALL)
                    .color(palette.text_dim),
            );
        }
        ui.label(
            RichText::new(format!("{} {}", tr("Leftover candidates"), leftovers))
                .size(theme::FONT_SMALL)
                .color(palette.text_dim),
        );
    });
    ui.add_space(4.0);
    ui.label(RichText::new(&verification.summary).color(palette.text));
    ui.add_space(4.0);
    egui::Grid::new("outcome-details")
        .num_columns(2)
        .spacing([16.0, 4.0])
        .show(ui, |ui| {
            kv(ui, palette, "Application", &record.app_name);
            kv(ui, palette, "Method", tr(record.method.label()));
            kv(
                ui,
                palette,
                "Exit code",
                record
                    .exit_code
                    .map(|code| code.to_string())
                    .unwrap_or_else(|| tr("None")),
            );
            if let Some(ms) = record.duration_ms {
                kv(ui, palette, "Duration", human_duration_ms(ms));
            }
            kv(
                ui,
                palette,
                "Registry entry removed",
                yes_no(verification.registry_entry_present.map(|p| !p)),
            );
            kv(
                ui,
                palette,
                "Install folder removed",
                yes_no(verification.install_dir_present.map(|p| !p)),
            );
            if let Some(dir) = &verification.install_dir {
                kv(ui, palette, "Install location", dir);
            }
            if let Some(log) = &outcome.log_file {
                kv(ui, palette, "Log file", log);
            }
        });
    if !verification.running_processes.is_empty() {
        ui.add_space(6.0);
        banner(
            ui,
            palette,
            Icon::Server,
            palette.warning,
            &format!(
                "{} {}",
                tr("Processes still running from the installation folder:"),
                verification.running_processes.join(", ")
            ),
        );
    }
    if let Some(error) = &record.error {
        ui.add_space(6.0);
        banner(ui, palette, Icon::Warning, palette.danger, error);
    }
}
