//! Installed Applications: list, search, details, uninstall preparation and bulk selection.

use std::sync::{Arc, Mutex};

use egui::RichText;
use egui_extras::{Column, TableBuilder};

use crate::core::bulk_uninstall::{BulkItem, BulkState};
use crate::core::uninstall::CommandTrust;
use crate::models::application::InstalledApp;
use crate::services::app_service::search;
use crate::services::uninstall_service::UninstallService;
use crate::utils::format::human_size;

use super::super::app::{DeepApp, Page};
use super::super::components::{
    badge, banner, card, check_cell, empty_state, kv, paint_icon, section_title, Icon,
};
use super::super::i18n::tr;
use super::super::theme;

const CELL: f32 = 30.0;
/// Sortable columns after the check box.
const HEADERS: [&str; 5] = ["Name", "Version", "Size", "Installed on", "Publisher"];

fn sort_apps(apps: &mut [&InstalledApp], (column, ascending): (usize, bool)) {
    apps.sort_by_cached_key(|a| {
        let lower = |text: &Option<String>| text.as_deref().unwrap_or_default().to_lowercase();
        let (text, number) = match column {
            1 => (lower(&a.version), 0),
            2 => (String::new(), a.estimated_size.unwrap_or(0)),
            3 => (lower(&a.install_date), 0),
            4 => (lower(&a.publisher), 0),
            _ => (String::new(), 0),
        };
        (text, number, a.name.to_lowercase())
    });
    if !ascending {
        apps.reverse();
    }
}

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
        ui.add_space(8.0);
    }
    let selected_item = app
        .installed_selected
        .as_ref()
        .and_then(|id| app.installed.iter().find(|a| &a.id == id))
        .cloned();
    // Technical details stay folded away until asked for.
    if let Some(item) = selected_item {
        egui::Panel::bottom("program-details").show(ui, |ui| {
            egui::CollapsingHeader::new(format!("{}: {}", tr("Show details"), item.name))
                .id_salt("program-details-header")
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(320.0)
                        .show(ui, |ui| details(app, ui, &item));
                });
        });
    }

    let apps = std::mem::take(&mut app.installed);
    let mut visible: Vec<&InstalledApp> = search(&apps, &app.installed_query)
        .into_iter()
        .filter(|a| app.show_hidden || !a.is_hidden_entry())
        .collect();
    sort_apps(&mut visible, app.installed_sort);
    let running_bulk = app.bulk_running();

    // Checked programs stay checked when a search hides them, so always show the count.
    let checked = app.bulk_selection.len();
    if checked > 0
        && !running_bulk
        && ui
            .button(format!("{} ({checked})", tr("Clear selection")))
            .clicked()
    {
        app.bulk_selection.clear();
    }

    let mut selection: Option<String> = app.installed_selected.clone();
    let mut selection_changed = false;
    let mut uninstall: Option<String> = None;
    let mut open: Option<String> = None;
    let mut sort = app.installed_sort;
    let rows = visible.len();
    // Unchecked boxes need an outline to stand out on the striped rows.
    ui.visuals_mut().widgets.inactive.bg_stroke = egui::Stroke::new(1.0, palette.text_dim);
    TableBuilder::new(ui)
        .id_salt("installed-table")
        .striped(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .sense(egui::Sense::click())
        .column(Column::exact(28.0))
        .column(Column::remainder().at_least(240.0).clip(true))
        .column(Column::initial(110.0).clip(true))
        .column(Column::initial(90.0))
        .column(Column::initial(110.0))
        .column(Column::initial(220.0).at_least(80.0).clip(true))
        .auto_shrink([false, false])
        .header(26.0, |mut header| {
            header.col(|ui| {
                let mut all = !visible.is_empty()
                    && visible.iter().all(|a| app.bulk_selection.contains(&a.id));
                if !running_bulk && check_cell(ui, &mut all) {
                    for item in &visible {
                        if all {
                            app.bulk_selection.insert(item.id.clone());
                        } else {
                            app.bulk_selection.remove(&item.id);
                        }
                    }
                }
            });
            for (column, text) in HEADERS.iter().enumerate() {
                header.col(|ui| {
                    let arrow = match sort {
                        (c, true) if c == column => " ⏶",
                        (c, false) if c == column => " ⏷",
                        _ => "",
                    };
                    let title = RichText::new(format!("{}{arrow}", tr(text))).strong();
                    // The size column is right-aligned, header included.
                    let layout = if column == 2 {
                        egui::Layout::right_to_left(egui::Align::Center)
                    } else {
                        *ui.layout()
                    };
                    ui.with_layout(layout, |ui| {
                        if ui.add(egui::Button::new(title).frame(false)).clicked() {
                            sort = (column, sort.0 != column || !sort.1);
                        }
                    });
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
                    app.draw_app_icon(ui, item, 20.0);
                    if !item.warnings.is_empty() {
                        let texts: Vec<String> =
                            item.warnings.iter().map(|w| warning_text(*w)).collect();
                        super::super::components::icon(ui, Icon::Warning, 14.0, palette.warning)
                            .on_hover_text(texts.join("\n"));
                    }
                    ui.add(
                        egui::Label::new(RichText::new(&item.name).color(palette.text))
                            .selectable(false)
                            .truncate(),
                    );
                });
                let dim = |ui: &mut egui::Ui, text: String| {
                    ui.add(
                        egui::Label::new(RichText::new(text).color(palette.text_dim))
                            .selectable(false)
                            .truncate(),
                    );
                };
                row.col(|ui| dim(ui, item.version.clone().unwrap_or_default()));
                row.col(|ui| {
                    let size = item.estimated_size.map(human_size);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        dim(ui, size.unwrap_or_default());
                    });
                });
                row.col(|ui| dim(ui, item.install_date.clone().unwrap_or_default()));
                row.col(|ui| dim(ui, item.publisher.clone().unwrap_or_default()));
                let response = row.response();
                if response.clicked() || response.secondary_clicked() {
                    selection = Some(item.id.clone());
                    selection_changed = true;
                }
                if response.double_clicked() {
                    uninstall = Some(item.id.clone());
                }
                response.context_menu(|ui| {
                    if ui.button(tr("Uninstall")).clicked() {
                        uninstall = Some(item.id.clone());
                        ui.close();
                    }
                    let has_folder = item.install_location.is_some();
                    if ui
                        .add_enabled(has_folder, egui::Button::new(tr("Open program folder")))
                        .clicked()
                    {
                        open = item.install_location_string();
                        ui.close();
                    }
                    if ui.button(tr("Copy name")).clicked() {
                        ui.ctx().copy_text(item.name.clone());
                        ui.close();
                    }
                });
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
    app.installed_sort = sort;
    if selection_changed {
        app.select_installed(selection);
    }
    if let Some(path) = open {
        app.open_folder(&path);
    }
    if let Some(id) = uninstall {
        app.request_uninstall(&id);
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
                if let Some(bytes) = item.estimated_size {
                    kv(
                        ui,
                        &palette,
                        "Estimated size",
                        format!("~{}", human_size(bytes)),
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
        egui::CollapsingHeader::new(tr("Advanced options"))
            .id_salt("installed-advanced")
            // Forced open when the command needs the "unusual commands" box.
            .open((plan.trust == CommandTrust::NeedsReview).then_some(true))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.checkbox(&mut app.deep.quiet, tr("Quiet uninstall"));
                    ui.checkbox(&mut app.deep.elevated, tr("Run elevated"));
                    ui.checkbox(
                        &mut app.deep.allow_needs_review,
                        tr("Allow unusual commands"),
                    );
                });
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
    });
    if recheck {
        app.refresh_running();
    }
}
