//! Quarantine: sessions, entries, restore, permanent deletion and storage usage.

use egui::RichText;
use egui_extras::{Column, TableBuilder};

use crate::models::quarantine::{QuarantineEntry, QuarantineEntryKind, QuarantineStatus};

use super::super::app::DeepApp;
use super::super::components::{
    banner, card, empty_state, kv, metric, paint_icon, path_label, section_title, status_badge,
    Icon,
};
use super::super::i18n::tr;
use super::super::theme::{self, Palette};
use crate::utils::format::{display_timestamp, human_size};

const HEADERS: [&str; 4] = ["Kind", "Original location", "Size", "Status"];
const CELL: f32 = 24.0;

fn status_color(palette: &Palette, status: QuarantineStatus) -> egui::Color32 {
    match status {
        QuarantineStatus::Quarantined => palette.warning,
        QuarantineStatus::Restored => palette.success,
        QuarantineStatus::Purged => palette.text_dim,
        QuarantineStatus::RestoreFailed => palette.danger,
    }
}

fn kind_icon(kind: QuarantineEntryKind) -> Icon {
    Icon::kind(match kind {
        QuarantineEntryKind::File => crate::models::scan_result::ComponentKind::File,
        QuarantineEntryKind::Directory => crate::models::scan_result::ComponentKind::Directory,
        QuarantineEntryKind::RegistryKey => crate::models::scan_result::ComponentKind::RegistryKey,
        QuarantineEntryKind::RegistryValue => {
            crate::models::scan_result::ComponentKind::RegistryValue
        }
        QuarantineEntryKind::Service => crate::models::scan_result::ComponentKind::Service,
        QuarantineEntryKind::ScheduledTask => {
            crate::models::scan_result::ComponentKind::ScheduledTask
        }
        QuarantineEntryKind::StartupEntry => {
            crate::models::scan_result::ComponentKind::StartupEntry
        }
    })
}

pub fn show(app: &mut DeepApp, ui: &mut egui::Ui) {
    let palette = app.palette;
    let (bytes, files) = app.quarantine.storage_usage();
    let sessions = app.quarantine_sessions.len();
    let restorable: usize = app
        .quarantine_sessions
        .iter()
        .map(|s| s.restorable_count)
        .sum();
    let mut open_root = false;
    ui.horizontal_wrapped(|ui| {
        metric(
            ui,
            &palette,
            &format!("{} ({files} {})", human_size(bytes), tr("files")),
            "Quarantine",
        );
        metric(ui, &palette, &sessions.to_string(), "Sessions");
        metric(ui, &palette, &restorable.to_string(), "Restorable items");
        if ui.button(tr("Open quarantine folder")).clicked() {
            open_root = true;
        }
    });
    ui.add_space(8.0);
    banner(
        ui,
        &palette,
        Icon::Shield,
        palette.info,
        "Quarantined files are moved, not deleted. Restoring is not transactional: files are never overwritten (a restore stops when the original location exists again) and registry keys are merged back value by value.",
    );
    if app.quarantine_busy() {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.spinner();
            ui.label(tr("Working..."));
        });
    }
    ui.add_space(10.0);
    if open_root {
        let root = app.quarantine.root().to_string_lossy().to_string();
        app.open_folder(&root);
    }

    let mut picked_session: Option<String> = None;
    let mut picked_entry: Option<String> = None;
    let mut purge_session = false;
    let session_list = std::mem::take(&mut app.quarantine_sessions);
    let entry_list = std::mem::take(&mut app.quarantine_entries);
    ui.horizontal_top(|ui| {
        // Sessions.
        ui.allocate_ui_with_layout(
            egui::Vec2::new(290.0, 440.0),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.add(
                    egui::Label::new(RichText::new(tr("Sessions")).strong().color(palette.text))
                        .selectable(false),
                );
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if session_list.is_empty() {
                            empty_state(ui, &palette, Icon::Quarantine, "The quarantine is empty");
                        }
                        for session in &session_list {
                            let selected =
                                app.quarantine_selected.as_deref() == Some(session.id.as_str());
                            let text = format!(
                                "{}\n{} · {} {}",
                                session.app_name,
                                display_timestamp(&session.created_at),
                                session.entry_count,
                                tr("Items")
                            );
                            let response = ui.add(
                                egui::Button::selectable(selected, RichText::new(text)).wrap(),
                            );
                            if response.clicked() {
                                picked_session = Some(session.id.clone());
                            }
                            if app.mutating() {
                                let _ = response
                                    .on_hover_text(tr("Wait for the running operation to finish"));
                            }
                        }
                    });
            },
        );
        ui.separator();
        // Entries.
        ui.vertical(|ui| {
            let selected_session = app.quarantine_selected.clone();
            if let Some(session) = session_list
                .iter()
                .find(|s| Some(&s.id) == selected_session.as_ref())
            {
                ui.horizontal_wrapped(|ui| {
                    ui.add(
                        egui::Label::new(
                            RichText::new(&session.app_name)
                                .size(theme::FONT_HEADING)
                                .strong()
                                .color(palette.text),
                        )
                        .selectable(false),
                    );
                    ui.label(
                        RichText::new(display_timestamp(&session.created_at))
                            .size(theme::FONT_SMALL)
                            .color(palette.text_dim),
                    );
                    status_badge(ui, &palette, session.status);
                    ui.label(
                        RichText::new(format!(
                            "{} {}",
                            human_size(session.total_size),
                            tr("Total size")
                        ))
                        .size(theme::FONT_SMALL)
                        .color(palette.text_dim),
                    );
                    if ui
                        .add_enabled(
                            !app.mutating(),
                            egui::Button::new(tr("Purge session")).fill(palette.danger),
                        )
                        .clicked()
                    {
                        purge_session = true;
                    }
                });
            }
            let rows = entry_list.len();
            TableBuilder::new(ui)
                .id_salt("quarantine-entries")
                .striped(true)
                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                .sense(egui::Sense::click())
                .column(Column::initial(110.0))
                .column(Column::remainder().at_least(220.0).clip(true))
                .column(Column::initial(80.0))
                .column(Column::initial(130.0))
                .auto_shrink([false, false])
                .max_scroll_height(360.0)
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
                        let entry = &entry_list[index];
                        row.set_selected(
                            app.quarantine_selected_entry.as_deref() == Some(entry.id.as_str()),
                        );
                        row.col(|ui| {
                            paint_icon(ui, kind_icon(entry.kind), 13.0, palette.text_dim);
                            ui.add(egui::Label::new(tr(entry.kind.label())).selectable(false));
                        });
                        row.col(|ui| {
                            path_label(ui, &palette, &entry.original_location);
                        });
                        row.col(|ui| {
                            ui.label(human_size(entry.size));
                        });
                        let color = status_color(&palette, entry.status);
                        row.col(|ui| {
                            paint_icon(ui, Icon::Quarantine, 12.0, color);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(tr(entry.status.label())).color(color),
                                )
                                .selectable(false),
                            );
                        });
                        if row.response().clicked() {
                            picked_entry = Some(entry.id.clone());
                        }
                    });
                });
            if rows == 0 {
                empty_state(
                    ui,
                    &palette,
                    Icon::Quarantine,
                    "This session holds no entries",
                );
            }
        });
    });
    app.quarantine_sessions = session_list;
    app.quarantine_entries = entry_list;
    if let Some(id) = picked_entry {
        app.quarantine_selected_entry = Some(id);
    } else if let Some(id) = picked_session {
        app.quarantine_selected = Some(id);
        app.quarantine_selected_entry = None;
        app.load_quarantine();
    }
    if purge_session {
        if let Some(id) = app.quarantine_selected.clone() {
            app.request_purge_session(&id);
        }
    }

    // The selected entry.
    let selected_entry = app.quarantine_selected_entry.clone();
    if let Some(entry) = app
        .quarantine_entries
        .iter()
        .find(|e| Some(&e.id) == selected_entry.as_ref())
        .cloned()
    {
        entry_card(app, ui, &palette, &entry);
    }
}

/// Actions for one quarantined entry.
fn entry_card(app: &mut DeepApp, ui: &mut egui::Ui, palette: &Palette, entry: &QuarantineEntry) {
    let mut restore = false;
    let mut purge = false;
    let mut open_stored = false;
    let busy = app.mutating();
    let restorable = entry.status == QuarantineStatus::Quarantined;
    section_title(ui, palette, &tr("Selected entry"));
    card(ui, palette, "", |ui| {
        egui::Grid::new("entry-details")
            .num_columns(2)
            .spacing([16.0, 4.0])
            .show(ui, |ui| {
                kv(ui, palette, "Original location", &entry.original_location);
                kv(ui, palette, "Size", human_size(entry.size));
                kv(ui, palette, "Status", tr(entry.status.label()));
                kv(
                    ui,
                    palette,
                    "Quarantined on",
                    display_timestamp(&entry.created_at),
                );
                if let Some(restored) = &entry.restored_at {
                    kv(ui, palette, "Restored on", display_timestamp(restored));
                }
                if let Some(backup) = &entry.registry_backup {
                    kv(ui, palette, "Registry backup", backup.full_path());
                    kv(
                        ui,
                        palette,
                        "Values / keys",
                        format!("{} / {}", backup.value_count(), backup.key_count()),
                    );
                }
            });
        if let Some(session) = app
            .quarantine_sessions
            .iter()
            .find(|s| s.id == entry.session_id)
        {
            ui.label(
                RichText::new(format!(
                    "{} {} · {}",
                    tr("Session"),
                    session.app_name,
                    session.id
                ))
                .size(theme::FONT_SMALL)
                .color(palette.text_dim),
            );
        }
        ui.horizontal(|ui| {
            if ui
                .add_enabled(restorable && !busy, egui::Button::new(tr("Restore")))
                .clicked()
            {
                restore = true;
            }
            if ui
                .add_enabled(
                    entry.status != QuarantineStatus::Purged && !busy,
                    egui::Button::new(tr("Delete permanently")).fill(palette.danger),
                )
                .clicked()
            {
                purge = true;
            }
            if ui
                .add_enabled(
                    entry.stored_path.is_some(),
                    egui::Button::new(tr("Open folder")),
                )
                .clicked()
            {
                open_stored = true;
            }
        });
    });
    if restore {
        app.request_restore(&entry.id);
    }
    if purge {
        app.request_purge_entry(&entry.id);
    }
    if open_stored {
        if let Some(stored) = &entry.stored_path {
            let parent = stored
                .parent()
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| stored.to_string_lossy().to_string());
            app.open_folder(&parent);
        }
    }
}
