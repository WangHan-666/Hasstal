//! Windows Components: services, scheduled tasks and startup entries with their owner,
//! with reversible enable/disable and confirmed removal.

use egui::RichText;
use egui_extras::{Column, TableBuilder};

use crate::core::components::ComponentEntry;
use crate::models::scan_result::ComponentKind;

use super::super::app::DeepApp;
use super::super::components::{badge, banner, card, empty_state, kv, metric, paint_icon, Icon};
use super::super::i18n::tr;
use super::super::theme;

const TABS: [&str; 3] = ["Services", "Scheduled tasks", "Startup entries"];
const HEADERS: [&str; 5] = ["State", "Name", "Owner", "Location", "Status"];
const CELL: f32 = 24.0;

fn kind_for_tab(tab: usize) -> ComponentKind {
    match tab {
        0 => ComponentKind::Service,
        1 => ComponentKind::ScheduledTask,
        _ => ComponentKind::StartupEntry,
    }
}

fn enabled_text(enabled: Option<bool>) -> String {
    match enabled {
        Some(true) => tr("Enabled"),
        Some(false) => tr("Disabled"),
        None => tr("Unknown"),
    }
}

fn enabled_color(palette: &super::super::theme::Palette, enabled: Option<bool>) -> egui::Color32 {
    match enabled {
        Some(true) => palette.success,
        Some(false) => palette.text_dim,
        None => palette.text_dim,
    }
}

pub fn show(app: &mut DeepApp, ui: &mut egui::Ui) {
    let palette = app.palette;
    let summary = app.components_state.summary.clone();
    ui.horizontal_wrapped(|ui| {
        metric(ui, &palette, &summary.services.to_string(), "Services");
        metric(ui, &palette, &summary.tasks.to_string(), "Tasks");
        metric(
            ui,
            &palette,
            &summary.startups.to_string(),
            "Startup entries",
        );
        metric(
            ui,
            &palette,
            &summary.windows.to_string(),
            "Windows components",
        );
        metric(ui, &palette, &summary.unowned.to_string(), "Without owner");
    });
    ui.add_space(10.0);
    if super::super::components::tabs(ui, &palette, &TABS, &mut app.components_state.tab) {
        app.components_state.selected = None;
    }
    let kind = kind_for_tab(app.components_state.tab);
    let mut reload = false;
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut app.components_state.query)
                .desired_width(220.0)
                .hint_text(tr("Filter")),
        );
        ui.checkbox(
            &mut app.components_state.third_party_only,
            tr("Only third-party components"),
        );
        if ui.button(tr("Refresh")).clicked() {
            reload = true;
        }
        if app.components_state.job.is_some() {
            ui.spinner();
            ui.label(tr("Working..."));
        }
    });
    ui.add_space(6.0);

    let query = app.components_state.query.trim().to_lowercase();
    let third_party = app.components_state.third_party_only;
    let entries: Vec<ComponentEntry> = app
        .components_state
        .entries
        .iter()
        .filter(|entry| entry.item.kind == kind)
        .filter(|entry| !third_party || !entry.windows_component)
        .filter(|entry| {
            query.is_empty()
                || entry.item.name.to_lowercase().contains(&query)
                || entry
                    .owner
                    .as_deref()
                    .is_some_and(|o| o.to_lowercase().contains(&query))
        })
        .cloned()
        .collect();
    let mut selected = app.components_state.selected.clone();
    let rows = entries.len();
    TableBuilder::new(ui)
        .id_salt("components-table")
        .striped(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .sense(egui::Sense::click())
        .column(Column::initial(70.0))
        .column(Column::remainder().at_least(160.0))
        .column(Column::initial(150.0).at_least(80.0).clip(true))
        .column(Column::initial(260.0).at_least(140.0).clip(true))
        .column(Column::initial(110.0))
        .auto_shrink([false, false])
        .max_scroll_height(380.0)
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
                let entry = &entries[index];
                row.set_selected(selected.as_deref() == Some(entry.item.id.as_str()));
                let color = enabled_color(&palette, entry.enabled);
                row.col(|ui| {
                    let icon = match entry.enabled {
                        Some(true) => Icon::Check,
                        Some(false) => Icon::Warning,
                        None => Icon::File,
                    };
                    paint_icon(ui, icon, 13.0, color);
                    ui.label(enabled_text(entry.enabled));
                });
                row.col(|ui| {
                    ui.add(
                        egui::Label::new(RichText::new(&entry.item.name).color(palette.text))
                            .selectable(false),
                    );
                });
                row.col(|ui| {
                    let text = match &entry.owner {
                        Some(owner) => owner.clone(),
                        None if entry.windows_component => tr("Windows"),
                        None => tr("Unassigned"),
                    };
                    ui.add(
                        egui::Label::new(RichText::new(text).color(palette.text_dim))
                            .selectable(false),
                    );
                });
                row.col(|ui| {
                    super::super::components::path_label(ui, &palette, &entry.item.location);
                });
                row.col(|ui| {
                    let detail = match (&entry.item.details.service, &entry.item.details.task) {
                        (Some(service), _) => service.state.label().to_string(),
                        (_, Some(task)) => task.state.clone(),
                        _ => tr("Startup entry"),
                    };
                    ui.add(egui::Label::new(detail).selectable(false));
                });
                if row.response().clicked() {
                    selected = Some(entry.item.id.clone());
                }
            });
        });
    if rows == 0 {
        empty_state(
            ui,
            &palette,
            Icon::Components,
            if app.components_state.entries.is_empty() {
                "No components were found"
            } else {
                "No results"
            },
        );
    }
    app.components_state.selected = selected;
    if reload {
        app.load_components();
    }

    let selected_id = app.components_state.selected.clone();
    if let Some(index) = app
        .components_state
        .entries
        .iter()
        .position(|e| Some(&e.item.id) == selected_id.as_ref())
    {
        let entry = app.components_state.entries[index].clone();
        details(app, ui, &palette, &entry);
    }
}

/// Details, enable/disable and removal of the selected component.
fn details(
    app: &mut DeepApp,
    ui: &mut egui::Ui,
    palette: &super::super::theme::Palette,
    entry: &ComponentEntry,
) {
    let mut enable: Option<bool> = None;
    let mut remove = false;
    let job_running = app.components_state.job.is_some();
    let elevated = app.elevated();
    let modifiable = entry.is_modifiable();
    let refusal = entry.refusal();
    let target = entry.toggled_enabled();
    let machine_wide = matches!(
        entry.item.kind,
        ComponentKind::Service | ComponentKind::ScheduledTask
    );
    card(ui, palette, "", |ui| {
        ui.horizontal_wrapped(|ui| {
            paint_icon(ui, Icon::kind(entry.item.kind), 18.0, palette.accent);
            ui.add(
                egui::Label::new(
                    RichText::new(&entry.item.name)
                        .size(theme::FONT_HEADING)
                        .strong()
                        .color(palette.text),
                )
                .selectable(false),
            );
            let color = enabled_color(palette, entry.enabled);
            badge(ui, &enabled_text(entry.enabled), color, color);
            super::super::components::confidence_badge(ui, entry.item.confidence, palette);
            if entry.windows_component {
                badge(ui, &tr("Windows"), palette.text_dim, palette.text_dim);
            }
            if entry.ambiguous {
                badge(ui, &tr("Shared"), palette.warning, palette.warning);
            }
        });
        egui::Grid::new("component-details")
            .num_columns(2)
            .spacing([16.0, 4.0])
            .show(ui, |ui| {
                kv(
                    ui,
                    palette,
                    "Owner",
                    entry.owner.clone().unwrap_or_else(|| tr("Unassigned")),
                );
                kv(ui, palette, "Location", &entry.item.location);
                if let Some(service) = &entry.item.details.service {
                    kv(ui, palette, "Display name", &service.display_name);
                    kv(ui, palette, "State", service.state.label());
                    kv(ui, palette, "Start type", service.start_type.label());
                    kv(
                        ui,
                        palette,
                        "Executable",
                        service.binary_path.as_deref().unwrap_or("-"),
                    );
                    if let Some(account) = &service.account {
                        kv(ui, palette, "Logon account", account);
                    }
                }
                if let Some(task) = &entry.item.details.task {
                    kv(ui, palette, "Task path", &task.path);
                    kv(ui, palette, "State", &task.state);
                    kv(
                        ui,
                        palette,
                        "Executable",
                        task.executable.as_deref().unwrap_or("-"),
                    );
                    if let Some(author) = &task.author {
                        kv(ui, palette, "Author", author);
                    }
                    if let Some(description) = &task.description {
                        kv(ui, palette, "Description", description);
                    }
                }
                if let Some(command) = &entry.item.details.startup_command {
                    kv(ui, palette, "Command", command);
                }
                if !entry.item.evidence.is_empty() {
                    kv(
                        ui,
                        palette,
                        "Evidence",
                        entry.item.evidence_labels().join(", "),
                    );
                }
            });
        if let Some(refusal) = &refusal {
            ui.add_space(6.0);
            banner(ui, palette, Icon::Shield, palette.info, refusal);
        }
        if machine_wide && !elevated {
            ui.add_space(6.0);
            banner(
                ui,
                palette,
                Icon::Shield,
                palette.warning,
                "Services and scheduled tasks can only be changed with administrator rights.",
            );
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let label = if target { tr("Enable") } else { tr("Disable") };
            if ui
                .add_enabled(
                    modifiable && !job_running && !(machine_wide && !elevated),
                    egui::Button::new(label),
                )
                .clicked()
            {
                enable = Some(target);
            }
            if ui
                .add_enabled(
                    modifiable && !job_running && !app.mutating(),
                    egui::Button::new(tr("Remove")).fill(palette.danger),
                )
                .clicked()
            {
                remove = true;
            }
        });
        if entry.item.kind == ComponentKind::Service && target {
            ui.label(
                RichText::new(tr(
                    "Enabling a service sets it to Manual start; it is never started by Hasstal.",
                ))
                .size(theme::FONT_SMALL)
                .color(palette.text_dim),
            );
        }
        if entry.item.kind == ComponentKind::StartupEntry {
            ui.label(
                RichText::new(tr("Startup entries are toggled through Windows' own StartupApproved flags, exactly like Task Manager does."))
                    .size(theme::FONT_SMALL)
                    .color(palette.text_dim),
            );
        }
    });
    if let Some(enabled) = enable {
        app.toggle_component(entry, enabled);
    }
    if remove {
        app.request_remove_component(entry);
    }
}
