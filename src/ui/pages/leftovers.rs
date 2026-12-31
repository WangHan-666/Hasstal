//! Leftover Scanner: choose a target, scan for leftovers, review candidates and clean up.

use egui::RichText;

use crate::core::registry_cleaner::OrphanEntry;
use crate::core::scanner::ScanPhase;
use crate::models::scan_result::ScanTarget;

use super::super::app::DeepApp;
use super::super::components::{
    badge, banner, card, choice, empty_state, kv, path_label, primary_button, progress_strip, Icon,
};
use super::super::i18n::tr;
use super::super::theme::{self, Palette};
use super::cleanup;

pub fn show(app: &mut DeepApp, ui: &mut egui::Ui) {
    let palette = app.palette;
    let scanning = app.scan_running();
    if scanning {
        let phase = app.scan.progress.unwrap_or(ScanPhase::Preparing);
        let name = app
            .scan
            .target
            .as_ref()
            .map(|t| t.name.clone())
            .unwrap_or_default();
        let mut cancel = false;
        // Only the steps that are switched on, so the counter matches this scan.
        let options = &app.settings.scanner;
        let steps: Vec<ScanPhase> = [
            (ScanPhase::Preparing, true),
            (ScanPhase::Filesystem, options.scan_filesystem),
            (ScanPhase::Shortcuts, options.scan_shortcuts),
            (ScanPhase::Registry, options.scan_registry),
            (ScanPhase::Services, options.scan_services),
            (ScanPhase::ScheduledTasks, options.scan_scheduled_tasks),
            (ScanPhase::Startup, options.scan_startup),
            (ScanPhase::Finalizing, true),
        ]
        .into_iter()
        .filter(|(step, enabled)| *enabled || *step == phase)
        .map(|(step, _)| step)
        .collect();
        let current = steps.iter().position(|step| *step == phase).unwrap_or(0);
        card(ui, &palette, &tr("Scanning"), |ui| {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(RichText::new(format!("{} {}", tr("Scanning"), name)).strong());
                if ui.button(tr("Cancel scan")).clicked() {
                    cancel = true;
                }
            });
            ui.add_space(6.0);
            progress_strip(
                ui,
                (current + 1) as f32 / steps.len() as f32,
                palette.accent,
            );
            ui.label(format!(
                "{} {}/{}: {}",
                tr("Step"),
                current + 1,
                steps.len(),
                tr(phase.label())
            ));
            ui.add_space(6.0);
            for (index, step) in steps.iter().enumerate() {
                let label = tr(step.label());
                let line = if index < current {
                    RichText::new(format!("✔ {label}")).color(palette.accent)
                } else if index == current {
                    RichText::new(format!("> {label}")).strong()
                } else {
                    RichText::new(format!("   {label}")).color(palette.text_dim)
                };
                ui.label(line);
            }
            ui.add_space(6.0);
            ui.label(
                RichText::new(tr("A scan only reads. You can keep working; cancelling stops at the next safe point."))
                    .size(theme::FONT_SMALL)
                    .color(palette.text_dim),
            );
        });
        if cancel {
            app.cancel_scan();
        }
    } else {
        target_card(app, ui, &palette);
        ui.add_space(10.0);
        scanner_options(app, ui, &palette);
        ui.add_space(10.0);
    }

    // Results of the last scan.
    let report = app.scan.report.take();
    if let Some(report) = &report {
        card(ui, &palette, "", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("{}: {}", tr("Scan results"), report.target.name))
                            .strong()
                            .color(palette.text),
                    )
                    .selectable(false),
                );
                ui.label(
                    RichText::new(crate::utils::format::display_timestamp(&report.finished_at))
                        .size(theme::FONT_SMALL)
                        .color(palette.text_dim),
                );
                if report.cancelled {
                    badge(ui, &tr("Cancelled"), palette.text_dim, palette.text_dim);
                }
            });
        });
        ui.add_space(6.0);
        if let Some(progress) = app.scan.cleanup_progress.clone() {
            if cleanup::cleanup_progress(ui, &palette, progress) {
                app.cancel_cleanup(super::super::app::CleanupOrigin::Leftovers);
            }
        }
        cleanup::leftovers_browser(app, ui, super::super::app::CleanupOrigin::Leftovers, report);
        if let Some(last) = app.scan.last_report.take() {
            cleanup::last_report(ui, &palette, &last);
            app.scan.last_report = Some(last);
        }
    }
    app.scan.report = report;

    orphan_card(app, ui, &palette);
}

/// Scan target: a suggestion from the history or a custom application.
fn target_card(app: &mut DeepApp, ui: &mut egui::Ui, palette: &Palette) {
    let targets = std::mem::take(&mut app.scan.targets);
    let mut scan: Option<ScanTarget> = None;
    let mut refresh = false;
    card(ui, palette, "Scan target", |ui| {
        ui.horizontal(|ui| {
            ui.checkbox(&mut app.scan.use_custom, tr("Custom application"));
            if !app.scan.use_custom && ui.button(tr("Refresh targets")).clicked() {
                refresh = true;
            }
        });
        if app.scan.use_custom {
            egui::Grid::new("custom-target")
                .num_columns(2)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    ui.label(tr("Name"));
                    ui.text_edit_singleline(&mut app.scan.name);
                    ui.end_row();
                    ui.label(tr("Publisher"));
                    ui.text_edit_singleline(&mut app.scan.publisher);
                    ui.end_row();
                    ui.label(tr("Install location"));
                    ui.text_edit_singleline(&mut app.scan.install_dir);
                    ui.end_row();
                    ui.label(tr("Keywords"));
                    ui.text_edit_singleline(&mut app.scan.keywords);
                    ui.end_row();
                });
            ui.label(
                RichText::new(tr("Enter every signal you know (publisher, install folder, product names, comma separated keywords): more signals mean fewer false positives."))
                    .size(theme::FONT_SMALL)
                    .color(palette.text_dim),
            );
            let name = app.scan.name.trim().to_string();
            let ready = !name.is_empty();
            if ready {
                let publisher = app.scan.publisher.trim().to_string();
                let dir = app.scan.install_dir.trim().to_string();
                let keywords: Vec<String> = app
                    .scan
                    .keywords
                    .split(',')
                    .map(|k| k.trim().to_string())
                    .filter(|k| !k.is_empty())
                    .collect();
                let target = ScanTarget::adhoc(
                    &name,
                    Some(publisher.as_str()).filter(|p| !p.is_empty()),
                    Some(dir.as_str()).filter(|d| !d.is_empty()),
                    keywords,
                );
                let (identity, exes, known) = app.scanner.identity_preview(&target);
                ui.add_space(6.0);
                egui::Grid::new("identity-preview")
                    .num_columns(2)
                    .spacing([12.0, 4.0])
                    .show(ui, |ui| {
                        kv(ui, palette, "Normalized name", identity);
                        kv(
                            ui,
                            palette,
                            "Executable names",
                            if exes.is_empty() {
                                tr("None")
                            } else {
                                exes.join(", ")
                            },
                        );
                        kv(
                            ui,
                            palette,
                            "Known application",
                            if known.is_empty() {
                                tr("None")
                            } else {
                                known.join(", ")
                            },
                        );
                    });
                ui.horizontal(|ui| {
                    if primary_button(ui, "Scan", palette.accent).clicked() {
                        scan = Some(target);
                    }
                });
            } else {
                ui.label(
                    RichText::new(tr("Enter the application name to scan."))
                        .size(theme::FONT_SMALL)
                        .color(palette.text_dim),
                );
            }
        } else {
            if targets.is_empty() {
                empty_state(ui, palette, Icon::Scan, "No scan targets yet: uninstall an application first or enter a custom application.");
            }
            let mut index = app
                .scan
                .target_index
                .unwrap_or(0)
                .min(targets.len().saturating_sub(1));
            let options: Vec<(usize, String)> = targets
                .iter()
                .enumerate()
                .map(|(i, t)| (i, format!("{} — {}", t.target.name, t.reason)))
                .collect();
            ui.horizontal(|ui| {
                ui.label(tr("Application"));
                choice(
                    ui,
                    "leftover-target",
                    &mut index,
                    options,
                    &tr("Select an application"),
                );
            });
            app.scan.target_index = Some(index);
            if let Some(target) = targets.get(index) {
                let target = target.clone();
                ui.add_space(6.0);
                egui::Grid::new("target-info")
                    .num_columns(2)
                    .spacing([12.0, 4.0])
                    .show(ui, |ui| {
                        kv(
                            ui,
                            palette,
                            "Install folder still present",
                            if target.install_dir_present {
                                tr("Yes")
                            } else {
                                tr("No")
                            },
                        );
                        kv(
                            ui,
                            palette,
                            "Still registered as installed",
                            if target.registry_entry_present {
                                tr("Yes")
                            } else {
                                tr("No")
                            },
                        );
                        if let Some(dir) = target.target.install_location() {
                            kv(ui, palette, "Install location", dir);
                        }
                    });
                if target.registry_entry_present {
                    ui.add_space(4.0);
                    banner(ui, palette, Icon::Warning, palette.warning, "An application with this name is still installed. Removing its files breaks it: remove only what you know is left over from an older version.");
                } else if target.install_dir_present {
                    ui.add_space(4.0);
                    banner(ui, palette, Icon::Warning, palette.warning, "The installation folder still exists. Check that the application is really uninstalled before removing anything from it.");
                }
                ui.horizontal(|ui| {
                    if primary_button(ui, "Scan", palette.accent).clicked() {
                        scan = Some(target.target.clone());
                    }
                });
            }
        }
    });
    app.scan.targets = targets;
    if refresh {
        app.load_history();
        app.leftover_targets();
    }
    if let Some(target) = scan {
        app.start_scan(target);
    }
}

/// Scanner options (applied and saved explicitly).
fn scanner_options(app: &mut DeepApp, ui: &mut egui::Ui, palette: &Palette) {
    let mut draft = app.settings.scanner.clone();
    let mut changed = false;
    let mut apply = false;
    card(ui, palette, "Scanner options", |ui| {
        changed = cleanup::scanner_fields(ui, &mut draft);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    changed,
                    egui::Button::new(tr("Apply and save")).fill(palette.accent),
                )
                .clicked()
            {
                apply = true;
            }
            if changed {
                ui.label(
                    RichText::new(tr("Unsaved changes"))
                        .size(theme::FONT_SMALL)
                        .color(palette.warning),
                );
            }
        });
    });
    if apply {
        app.settings.scanner = draft.sanitized();
        app.save_settings();
        app.toast("Scanner options saved.");
    }
}

/// Uninstall registrations that point to nothing (loaded when the page is entered).
fn orphan_card(app: &mut DeepApp, ui: &mut egui::Ui, palette: &Palette) {
    ui.add_space(10.0);
    let orphans = std::mem::take(&mut app.orphans);
    let mut remove: Option<usize> = None;
    let mut refresh = false;
    egui::CollapsingHeader::new(RichText::new(format!("{} ({})", tr("Broken uninstall entries"), orphans.len())).color(palette.text))
        .id_salt("orphan-entries")
        .default_open(false)
        .show(ui, |ui| {
            ui.label(
                RichText::new(tr("Entries whose uninstaller or installation folder no longer exists. Removing an entry deletes only the registration after a .reg backup; no files are removed."))
                    .size(theme::FONT_SMALL)
                    .color(palette.text_dim),
            );
            ui.add_space(6.0);
            for (index, orphan) in orphans.iter().enumerate() {
                orphan_row(ui, palette, orphan, index, &mut remove);
            }
            if orphans.is_empty() {
                ui.label(RichText::new(tr("No broken uninstall entries were found.")).color(palette.text_dim));
            }
            if ui.button(tr("Refresh")).clicked() {
                refresh = true;
            }
        });
    app.orphans = orphans;
    if refresh {
        app.load_orphans();
    }
    if let Some(index) = remove {
        app.request_remove_orphan(index);
    }
}

fn orphan_row(
    ui: &mut egui::Ui,
    palette: &Palette,
    orphan: &OrphanEntry,
    index: usize,
    remove: &mut Option<usize>,
) {
    ui.horizontal(|ui| {
        let response = ui.add(
            egui::Label::new(RichText::new(&orphan.display_name).color(palette.text))
                .selectable(false),
        );
        response.on_hover_text(format!("{}\n{}", orphan.display_path(), orphan.reason));
        path_label(ui, palette, &orphan.display_path());
        ui.add(
            egui::Label::new(
                RichText::new(&orphan.reason)
                    .size(theme::FONT_SMALL)
                    .color(palette.text_dim),
            )
            .selectable(false),
        );
        if ui
            .add(egui::Button::new(tr("Remove entry")).small())
            .clicked()
        {
            *remove = Some(index);
        }
    });
}
