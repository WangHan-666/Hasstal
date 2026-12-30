//! Installed Applications: list, search, details, uninstall preparation and bulk selection.

use std::sync::{Arc, Mutex};

use egui::RichText;
use egui_extras::{Column, TableBuilder};

use crate::core::bulk_uninstall::{BulkItem, BulkState};
use crate::core::uninstall::CommandTrust;
use crate::models::application::InstalledApp;
use crate::models::scan_result::ScanTarget;
use crate::services::app_service::search;
use crate::services::uninstall_service::UninstallService;
use crate::utils::format::{display_timestamp, human_size};

use super::super::app::{DeepApp, Page};
use super::super::components::{
    badge, banner, card, check_cell, empty_state, kv, paint_icon, section_title, Icon,
};
use super::super::i18n::tr;
use super::super::theme;

const CELL: f32 = 26.0;
const HEADERS: [&str; 7] = [
    "",
    "Application",
    "Publisher",
    "Version",
    "Size",
    "Type",
    "Notes",
];

fn state_label(state: BulkState) -> &'static str {
    match state {
        BulkState::Pending => "Pending",
        BulkState::Running => "Running",
        BulkState::Succeeded => "Success",
        BulkState::RebootRequired => "Reboot required",
        BulkState::Failed => "Failed",
        BulkState::Cancelled => "Cancelled",
        BulkState::Skipped => "Skipped",
    }
}

fn warning_text(warning: crate::models::application::AppWarning) -> String {
    tr(warning.label())
}

pub fn show(app: &mut DeepApp, ui: &mut egui::Ui) {
    let palette = app.palette;
    if let Some(items) = app.bulk_items.clone() {
        bulk_card(app, ui, &items);
        ui.add_space(12.0);
    }
    let hidden_before = app.show_hidden;
    let apps = std::mem::take(&mut app.installed);
    let visible: Vec<&InstalledApp> = search(&apps, &app.installed_query)
        .into_iter()
        .filter(|a| app.show_hidden || !a.is_hidden_entry())
        .collect();
    let running_bulk = app.bulk_running();
    let busy = app.mutating();
    let mut request_bulk = false;
    ui.horizontal_wrapped(|ui| {
        ui.checkbox(&mut app.show_hidden, tr("Show hidden entries"));
        ui.separator();
        let all_selected =
            !visible.is_empty() && visible.iter().all(|a| app.bulk_selection.contains(&a.id));
        let text = if all_selected {
            tr("Deselect all visible")
        } else {
            tr("Select all visible")
        };
        if ui
            .add_enabled(
                !visible.is_empty() && !running_bulk,
                egui::Button::new(text),
            )
            .clicked()
        {
            for item in &visible {
                if all_selected {
                    app.bulk_selection.remove(&item.id);
                } else {
                    app.bulk_selection.insert(item.id.clone());
                }
            }
        }
        let count = app.bulk_selection.len();
        if ui
            .add_enabled(
                count > 0 && !running_bulk,
                egui::Button::new(tr("Deselect all")),
            )
            .clicked()
        {
            app.bulk_selection.clear();
        }
        ui.separator();
        if ui
            .add_enabled(
                count > 0 && !busy && !running_bulk,
                egui::Button::new(format!("{} ({count})", tr("Uninstall selected")))
                    .fill(palette.danger),
            )
            .clicked()
        {
            request_bulk = true;
        }
        ui.separator();
        let total = apps.len();
        let shown = if visible.len() == total {
            String::new()
        } else {
            format!(" ({} {})", total, tr("total"))
        };
        ui.label(
            RichText::new(format!("{} {}{shown}", visible.len(), tr("applications")))
                .color(palette.text_dim),
        );
        if let Some(at) = app.installed_at.as_deref() {
            ui.label(
                RichText::new(display_timestamp(at))
                    .size(theme::FONT_SMALL)
                    .color(palette.text_dim),
            );
        }
    });

    let mut selection: Option<String> = app.installed_selected.clone();
    let mut selection_changed = false;
    let rows = visible.len();
    TableBuilder::new(ui)
        .id_salt("installed-table")
        .striped(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .sense(egui::Sense::click())
        .column(Column::exact(28.0))
        .column(Column::remainder().at_least(200.0))
        .column(Column::initial(160.0).at_least(80.0).clip(true))
        .column(Column::initial(80.0))
        .column(Column::initial(80.0))
        .column(Column::initial(70.0))
        .column(Column::initial(170.0).clip(true))
        .auto_shrink([false, false])
        .max_scroll_height(460.0)
        .header(22.0, |mut header| {
            for text in HEADERS {
                header.col(|ui| {
                    ui.strong(RichText::new(tr(text)));
                });
            }
        })
        .body(|body| {
            body.rows(CELL, rows, |mut row| {
                let index = row.index();
                let item = visible[index];
                let selected = selection.as_deref() == Some(item.id.as_str());
                row.set_selected(selected);
                row.col(|ui| {
                    let mut checked = app.bulk_selection.contains(&item.id);
                    if !running_bulk && check_cell(ui, &mut checked) {
                        if checked {
                            app.bulk_selection.insert(item.id.clone());
                        } else {
                            app.bulk_selection.remove(&item.id);
                        }
                    }
                });
                row.col(|ui| {
                    ui.horizontal(|ui| {
                        app.draw_app_icon(ui, item, 18.0);
                        ui.add(
                            egui::Label::new(RichText::new(&item.name).color(palette.text))
                                .selectable(false),
                        );
                    });
                });
                row.col(|ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(item.publisher.as_deref().unwrap_or("-"))
                                .color(palette.text_dim),
                        )
                        .selectable(false),
                    );
                });
                row.col(|ui| {
                    ui.label(item.version.as_deref().unwrap_or("-"));
                });
                row.col(|ui| {
                    ui.label(
                        item.estimated_size
                            .map(|kb| format!("~{}", human_size(kb.saturating_mul(1024))))
                            .unwrap_or_default(),
                    );
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(tr(item.install_type.label())).selectable(false));
                });
                row.col(|ui| {
                    if item.warnings.is_empty() {
                        ui.label(RichText::new("—").color(palette.text_dim));
                    } else {
                        let texts: Vec<String> =
                            item.warnings.iter().map(|w| warning_text(*w)).collect();
                        let response = ui.add(
                            egui::Label::new(
                                RichText::new(texts[0].clone()).color(palette.warning),
                            )
                            .selectable(false),
                        );
                        response.on_hover_text(texts.join("\n"));
                    }
                });
                if row.response().clicked() {
                    selection = Some(item.id.clone());
                    selection_changed = true;
                }
            });
        });
    if rows == 0 {
        empty_state(
            ui,
            &palette,
            Icon::Apps,
            if apps.is_empty() {
                "No installed applications were found"
            } else {
                "No results"
            },
        );
    }
    app.installed = apps;
    if selection_changed {
        app.select_installed(selection);
    }
    if app.show_hidden != hidden_before {
        app.refresh_apps();
    }
    if request_bulk {
        app.request_bulk();
    }

    let selected = app.installed_selected.clone();
    if let Some(id) = selected {
        if let Some(item) = app.installed.iter().find(|a| a.id == id).cloned() {
            details(app, ui, &item);
        }
    }
}

/// Progress and results of the last bulk uninstall (mirrored by the job while it runs).
fn bulk_card(app: &mut DeepApp, ui: &mut egui::Ui, items: &Arc<Mutex<Vec<BulkItem>>>) {
    let palette = app.palette;
    let running = app.bulk_running();
    let snapshot: Vec<BulkItem> = items.lock().map(|guard| guard.clone()).unwrap_or_default();
    let summary = crate::core::bulk_uninstall::summarize(&snapshot);
    let mut cancel = false;
    let mut dismiss = false;
    card(ui, &palette, "Bulk uninstall", |ui| {
        ui.label(RichText::new(tr("Uninstallers run one after another. A running uninstaller is never killed; cancelling skips the remaining applications.")).size(theme::FONT_SMALL).color(palette.text_dim));
        ui.add_space(6.0);
        for item in &snapshot {
            ui.horizontal_wrapped(|ui| {
                let color = match item.state {
                    BulkState::Succeeded => palette.success,
                    BulkState::Failed | BulkState::Skipped => palette.danger,
                    BulkState::RebootRequired => palette.warning,
                    BulkState::Running => palette.info,
                    BulkState::Pending | BulkState::Cancelled => palette.text_dim,
                };
                paint_icon(ui, Icon::Apps, 14.0, color);
                ui.add(
                    egui::Label::new(RichText::new(&item.app.name).color(palette.text))
                        .selectable(false),
                );
                badge(ui, &tr(state_label(item.state)), color, color);
                if let Some(code) = item.exit_code {
                    ui.label(
                        RichText::new(format!("{} {code}", tr("Exit code")))
                            .size(theme::FONT_SMALL)
                            .color(palette.text_dim),
                    );
                }
                ui.label(
                    RichText::new(&item.message)
                        .size(theme::FONT_SMALL)
                        .color(palette.text_dim),
                );
            });
        }
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            if running {
                ui.spinner();
                ui.label(tr("In progress"));
                if ui.button(tr("Cancel")).clicked() {
                    cancel = true;
                }
            } else {
                ui.label(
                    RichText::new(format!(
                        "{} {} · {} {} · {} {} · {} {}",
                        summary.succeeded,
                        tr("Success"),
                        summary.reboot_required,
                        tr("Reboot required"),
                        summary.failed,
                        tr("Failed"),
                        summary.skipped + summary.cancelled,
                        tr("Skipped")
                    ))
                    .color(palette.text_dim),
                );
                if ui.button(tr("Go to history")).clicked() {
                    app.page = Page::History;
                }
                if ui.button(tr("Dismiss")).clicked() {
                    dismiss = true;
                }
            }
        });
    });
    if cancel {
        app.cancel_bulk();
    }
    if dismiss {
        app.bulk_items = None;
    }
}

/// Identity, warnings, running processes and the uninstall plan of the selected application.
fn details(app: &mut DeepApp, ui: &mut egui::Ui, item: &InstalledApp) {
    let palette = app.palette;
    ui.add_space(10.0);
    let plan = UninstallService::plan(item, &app.deep_options());
    let busy = app.mutating();
    let mut uninstall = false;
    let mut scan = false;
    let mut open = false;
    let running = app.installed_running.len();
    let mut recheck = false;
    card(ui, &palette, "", |ui| {
        ui.horizontal(|ui| {
            app.draw_app_icon(ui, item, 36.0);
            ui.vertical(|ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(&item.name)
                            .size(theme::FONT_HEADING)
                            .strong()
                            .color(palette.text),
                    )
                    .selectable(false),
                );
                ui.horizontal_wrapped(|ui| {
                    if let Some(publisher) = &item.publisher {
                        ui.label(RichText::new(publisher).color(palette.text_dim));
                    }
                    if let Some(version) = &item.version {
                        ui.label(
                            RichText::new(format!("{} {version}", tr("Version")))
                                .color(palette.text_dim),
                        );
                    }
                    ui.label(tr(item.install_type.label()));
                    if item.is_hidden_entry() {
                        badge(ui, &tr("Hidden"), palette.text_dim, palette.text);
                    }
                });
            });
        });
        ui.add_space(8.0);
        egui::Grid::new("installed-details")
            .num_columns(2)
            .spacing([16.0, 4.0])
            .show(ui, |ui| {
                kv(
                    ui,
                    &palette,
                    "Install location",
                    item.install_location_string().unwrap_or_default(),
                );
                let entry = item
                    .registry_coordinates()
                    .map(|(_, _, key)| key)
                    .unwrap_or_default();
                kv(ui, &palette, "Registry entry", entry);
                if let Some(date) = &item.install_date {
                    kv(ui, &palette, "Installed on", date);
                }
                if let Some(kb) = item.estimated_size {
                    kv(
                        ui,
                        &palette,
                        "Estimated size",
                        format!("~{}", human_size(kb.saturating_mul(1024))),
                    );
                }
                if let Some(code) = &item.msi_product_code {
                    kv(ui, &palette, "Product code", code);
                }
                if let Some(parent) = &item.parent_display_name {
                    kv(ui, &palette, "Parent", parent);
                }
            });
        for warning in &item.warnings {
            ui.add_space(4.0);
            banner(
                ui,
                &palette,
                Icon::Warning,
                palette.warning,
                &warning_text(*warning),
            );
        }
        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            if running > 0 {
                banner(ui, &palette, Icon::Server, palette.warning, &format!("{running} {}", tr("processes run from the installation folder; close the application before uninstalling")));
            } else {
                ui.label(RichText::new(tr("No process runs from the installation folder")).size(theme::FONT_SMALL).color(palette.text_dim));
            }
            if ui.button(tr("Check running processes")).clicked() {
                recheck = true;
            }
        });
        section_title(ui, &palette, &tr("Uninstall"));
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut app.deep.quiet, tr("Quiet uninstall"));
            ui.checkbox(&mut app.deep.elevated, tr("Run elevated"));
            ui.checkbox(
                &mut app.deep.allow_needs_review,
                tr("Allow unusual commands"),
            );
        });
        egui::Grid::new("installed-plan")
            .num_columns(2)
            .spacing([16.0, 4.0])
            .show(ui, |ui| {
                kv(ui, &palette, "Method", tr(plan.method.label()));
                kv(ui, &palette, "Command", plan.description());
            });
        if let Some(reason) = &plan.blocked_reason {
            ui.add_space(4.0);
            banner(
                ui,
                &palette,
                Icon::Warning,
                palette.danger,
                &format!("{} {reason}", tr("Cannot be uninstalled automatically:")),
            );
        }
        if plan.trust == CommandTrust::NeedsReview {
            ui.add_space(4.0);
            banner(ui, &palette, Icon::Warning, palette.warning, "The registered command is unusual (for example rundll32). It runs only with 'Allow unusual commands' checked.");
        }
        if plan.needs_elevation {
            ui.add_space(4.0);
            banner(
                ui,
                &palette,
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
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    plan.is_runnable() && !busy,
                    egui::Button::new(tr("Uninstall")).fill(palette.danger),
                )
                .clicked()
            {
                uninstall = true;
            }
            if ui
                .add_enabled(!busy, egui::Button::new(tr("Scan for leftovers")))
                .clicked()
            {
                scan = true;
            }
            if ui
                .add_enabled(
                    item.install_location.is_some(),
                    egui::Button::new(tr("Open install folder")),
                )
                .clicked()
            {
                open = true;
            }
        });
    });
    if recheck {
        app.refresh_running();
    }
    if uninstall {
        app.request_uninstall(&item.id);
    }
    if scan {
        app.start_scan(ScanTarget::from_app(item));
    }
    if open {
        let path = item.install_location_string().unwrap_or_default();
        app.open_folder(&path);
    }
}
