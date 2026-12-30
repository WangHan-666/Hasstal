//! Cleanup history: uninstalls, cleanups, scans, registry backups and operation logs, with
//! export and retention.

use egui::RichText;
use egui_extras::{Column, TableBuilder};

use crate::models::history::CleanupRecord;
use crate::utils::format::{display_timestamp, human_duration_ms, human_size};

use super::super::app::{DeepApp, PendingAction};
use super::super::components::{empty_state, metric, operation_icon, paint_icon, Icon};
use super::super::i18n::tr;
use super::super::theme::{self, Palette};
use crate::table_header;

const TABS: [&str; 5] = [
    "Uninstalls",
    "Cleanups",
    "Scans",
    "Registry backups",
    "Logs",
];
const CELL: f32 = 24.0;

pub fn show(app: &mut DeepApp, ui: &mut egui::Ui) {
    let palette = app.palette;
    if let Some(stats) = &app.stats {
        ui.horizontal_wrapped(|ui| {
            metric(
                ui,
                &palette,
                &stats.uninstall_count.to_string(),
                "Uninstalls recorded",
            );
            metric(
                ui,
                &palette,
                &stats.cleanup_count.to_string(),
                "Cleanups recorded",
            );
            metric(
                ui,
                &palette,
                &human_size(stats.bytes_processed),
                "Bytes processed",
            );
            metric(
                ui,
                &palette,
                &stats.items_quarantined.to_string(),
                "Items in quarantine",
            );
        });
        ui.add_space(10.0);
    }
    super::super::components::tabs(ui, &palette, &TABS, &mut app.history_tab);
    let mut export: Option<bool> = None;
    let mut clear: Option<String> = None;
    let thirty_days = (chrono::Local::now() - chrono::Duration::days(30))
        .format("%Y-%m-%d")
        .to_string();
    ui.horizontal_wrapped(|ui| {
        if ui.button(tr("Export history (JSON)")).clicked() {
            export = Some(false);
        }
        if ui.button(tr("Export history (Markdown)")).clicked() {
            export = Some(true);
        }
        ui.separator();
        if ui.button(tr("Clear older than 30 days")).clicked() {
            clear = Some(thirty_days.clone());
        }
        if ui.button(tr("Clear all history")).clicked() {
            clear = Some("9999".to_string());
        }
    });
    ui.add_space(6.0);
    match app.history_tab {
        0 => uninstalls(app, ui, &palette),
        1 => cleanups(app, ui, &palette),
        2 => scans(app, ui, &palette),
        3 => backups(app, ui, &palette),
        _ => logs(app, ui, &palette),
    }
    if let Some(markdown) = export {
        app.export_history(markdown);
    }
    if let Some(before) = clear {
        let all = before == "9999";
        let message = if all {
            tr("Delete the complete history? Quarantined files are kept; only the records are removed.")
        } else {
            tr("Delete the history entries older than 30 days? Quarantined files are kept.")
        };
        app.confirm(
            "Clear history",
            message,
            Vec::new(),
            true,
            PendingAction::ClearHistory { before },
        );
    }
}

fn uninstalls(app: &mut DeepApp, ui: &mut egui::Ui, palette: &Palette) {
    let records = std::mem::take(&mut app.uninstalls);
    let rows = records.len();
    TableBuilder::new(ui)
        .id_salt("history-uninstalls")
        .striped(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::initial(130.0))
        .column(Column::remainder().at_least(160.0))
        .column(Column::initial(130.0))
        .column(Column::initial(110.0))
        .column(Column::initial(70.0))
        .column(Column::initial(90.0))
        .column(Column::initial(90.0))
        .auto_shrink([false, false])
        .max_scroll_height(520.0)
        .header(CELL, |mut header| {
            table_header!(
                header,
                [
                    "Started",
                    "Application",
                    "Method",
                    "Status",
                    "Exit code",
                    "Duration",
                    "Leftovers"
                ]
            )
        })
        .body(|body| {
            body.rows(CELL, rows, |mut row| {
                let index = row.index();
                let record = &records[index];
                let (color, text) = status_text(palette, record.status);
                row.col(|ui| {
                    ui.label(display_timestamp(&record.started_at));
                });
                row.col(|ui| {
                    ui.horizontal(|ui| {
                        paint_icon(
                            ui,
                            operation_icon(crate::models::history::OperationKind::Uninstall),
                            13.0,
                            palette.text_dim,
                        );
                        ui.add(
                            egui::Label::new(RichText::new(&record.app_name).color(palette.text))
                                .selectable(false),
                        );
                    });
                });
                row.col(|ui| {
                    ui.label(tr(record.method.label()));
                });
                row.col(|ui| {
                    let response = ui
                        .add(egui::Label::new(RichText::new(text).color(color)).selectable(false));
                    if let Some(error) = &record.error {
                        response.on_hover_text(error);
                    }
                });
                row.col(|ui| {
                    ui.label(
                        record
                            .exit_code
                            .map(|code| code.to_string())
                            .unwrap_or_default(),
                    );
                });
                row.col(|ui| {
                    ui.label(
                        record
                            .duration_ms
                            .map(human_duration_ms)
                            .unwrap_or_default(),
                    );
                });
                row.col(|ui| {
                    ui.label(record.detected_leftovers.to_string());
                });
            });
        });
    if rows == 0 {
        empty_state(
            ui,
            palette,
            Icon::History,
            "No uninstall has been recorded yet",
        );
    }
    app.uninstalls = records;
}

fn status_text(
    palette: &Palette,
    status: crate::models::history::OperationStatus,
) -> (egui::Color32, String) {
    (
        super::super::components::status_color(palette, status),
        tr(status.label()),
    )
}

fn cleanups(app: &mut DeepApp, ui: &mut egui::Ui, palette: &Palette) {
    let records = std::mem::take(&mut app.cleanups);
    let rows = records.len();
    TableBuilder::new(ui)
        .id_salt("history-cleanups")
        .striped(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::initial(130.0))
        .column(Column::remainder().at_least(160.0))
        .column(Column::initial(120.0))
        .column(Column::initial(110.0))
        .column(Column::initial(110.0))
        .column(Column::initial(90.0))
        .column(Column::initial(80.0))
        .auto_shrink([false, false])
        .max_scroll_height(520.0)
        .header(CELL, |mut header| {
            table_header!(
                header,
                [
                    "Started",
                    "Application",
                    "Mode",
                    "Status",
                    "Items",
                    "Size",
                    "Backups"
                ]
            )
        })
        .body(|body| {
            body.rows(CELL, rows, |mut row| {
                let index = row.index();
                let record: &CleanupRecord = &records[index];
                let (color, text) = status_text(palette, record.status);
                row.col(|ui| {
                    ui.label(display_timestamp(&record.started_at));
                });
                row.col(|ui| {
                    ui.horizontal(|ui| {
                        paint_icon(ui, operation_icon(record.kind), 13.0, palette.text_dim);
                        ui.add(egui::Label::new(&record.app_name).selectable(false));
                    });
                });
                row.col(|ui| {
                    ui.label(record.mode.as_str());
                });
                row.col(|ui| {
                    let response = ui
                        .add(egui::Label::new(RichText::new(text).color(color)).selectable(false));
                    if let Some(error) = &record.error {
                        response.on_hover_text(error);
                    }
                });
                row.col(|ui| {
                    ui.label(format!("{} / {}", record.succeeded, record.total_items));
                });
                row.col(|ui| {
                    ui.label(human_size(record.bytes_processed));
                });
                row.col(|ui| {
                    ui.label(record.backups.to_string());
                });
            });
        });
    if rows == 0 {
        empty_state(
            ui,
            palette,
            Icon::History,
            "No cleanup has been recorded yet",
        );
    }
    app.cleanups = records;
}

fn scans(app: &mut DeepApp, ui: &mut egui::Ui, palette: &Palette) {
    let runs = std::mem::take(&mut app.scan_runs);
    let rows = runs.len();
    let mut open: Option<String> = None;
    TableBuilder::new(ui)
        .id_salt("history-scans")
        .striped(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::initial(130.0))
        .column(Column::remainder().at_least(160.0))
        .column(Column::initial(170.0))
        .column(Column::initial(90.0))
        .column(Column::initial(90.0))
        .auto_shrink([false, false])
        .max_scroll_height(520.0)
        .header(CELL, |mut header| {
            table_header!(header, ["Started", "Target", "Candidates", "Duration", ""])
        })
        .body(|body| {
            body.rows(CELL, rows, |mut row| {
                let index = row.index();
                let run = &runs[index];
                row.col(|ui| {
                    ui.label(display_timestamp(&run.started_at));
                });
                row.col(|ui| {
                    ui.add(
                        egui::Label::new(RichText::new(&run.target_name).color(palette.text))
                            .selectable(false),
                    );
                });
                row.col(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(run.candidates.to_string());
                        ui.label(
                            RichText::new(format!(
                                "{} {} / {} {} / {} {}",
                                run.high,
                                tr("High"),
                                run.medium,
                                tr("Medium"),
                                run.low,
                                tr("Low")
                            ))
                            .size(theme::FONT_SMALL)
                            .color(palette.text_dim),
                        );
                    });
                });
                row.col(|ui| {
                    ui.label(human_duration_ms(run.duration_ms));
                });
                row.col(|ui| {
                    if ui.add(egui::Button::new(tr("Open")).small()).clicked() {
                        open = Some(run.id.clone());
                    }
                });
            });
        });
    if rows == 0 {
        empty_state(ui, palette, Icon::Scan, "No scan has been recorded yet");
    }
    app.scan_runs = runs;
    if let Some(id) = open {
        super::dashboard::open_scan(app, &id);
    }
}

fn backups(app: &mut DeepApp, ui: &mut egui::Ui, palette: &Palette) {
    let records = std::mem::take(&mut app.registry_backups);
    let rows = records.len();
    TableBuilder::new(ui)
        .id_salt("history-backups")
        .striped(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::initial(130.0))
        .column(Column::remainder().at_least(220.0).clip(true))
        .column(Column::initial(120.0))
        .column(Column::initial(90.0))
        .column(Column::remainder().at_least(150.0).clip(true))
        .column(Column::initial(120.0))
        .auto_shrink([false, false])
        .max_scroll_height(520.0)
        .header(CELL, |mut header| {
            table_header!(
                header,
                [
                    "Created",
                    "Key",
                    "Value",
                    "Values / keys",
                    "Reason",
                    "Restored"
                ]
            )
        })
        .body(|body| {
            body.rows(CELL, rows, |mut row| {
                let index = row.index();
                let record = &records[index];
                row.col(|ui| {
                    ui.label(display_timestamp(&record.created_at));
                });
                row.col(|ui| {
                    super::super::components::path_label(
                        ui,
                        palette,
                        &format!("{}\\{}", record.root, record.key_path),
                    )
                });
                row.col(|ui| {
                    ui.label(record.value_name.clone().unwrap_or_default());
                });
                row.col(|ui| {
                    ui.label(format!("{} / {}", record.value_count, record.key_count));
                });
                row.col(|ui| {
                    ui.label(record.reason.as_str());
                });
                row.col(|ui| {
                    ui.label(
                        record
                            .restored_at
                            .as_deref()
                            .map(display_timestamp)
                            .unwrap_or_else(|| tr("No")),
                    );
                });
            });
        });
    if rows == 0 {
        empty_state(
            ui,
            palette,
            Icon::Registry,
            "No registry backup has been written yet",
        );
    }
    app.registry_backups = records;
}

fn logs(app: &mut DeepApp, ui: &mut egui::Ui, palette: &Palette) {
    let records = std::mem::take(&mut app.operation_logs);
    let rows = records.len();
    let mut open_log = false;
    TableBuilder::new(ui)
        .id_salt("history-logs")
        .striped(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::initial(130.0))
        .column(Column::initial(130.0))
        .column(Column::initial(150.0).clip(true))
        .column(Column::initial(100.0))
        .column(Column::remainder().at_least(200.0))
        .auto_shrink([false, false])
        .max_scroll_height(520.0)
        .header(CELL, |mut header| {
            table_header!(
                header,
                ["Started", "Kind", "Application", "Status", "Summary"]
            )
        })
        .body(|body| {
            body.rows(CELL, rows, |mut row| {
                let index = row.index();
                let record = &records[index];
                row.col(|ui| {
                    ui.label(display_timestamp(&record.started_at));
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(record.kind.as_str()).selectable(false));
                });
                row.col(|ui| {
                    ui.label(record.app_name.clone().unwrap_or_default());
                });
                row.col(|ui| {
                    ui.label(record.status.as_str());
                });
                row.col(|ui| {
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::Label::new(RichText::new(&record.summary).color(palette.text))
                                .selectable(false),
                        );
                        if record.file_path.is_some()
                            && ui
                                .add(egui::Button::new(tr("Open log folder")).small())
                                .clicked()
                        {
                            open_log = true;
                        }
                    });
                });
            });
        });
    if rows == 0 {
        empty_state(
            ui,
            palette,
            Icon::History,
            "No operation has been logged yet",
        );
    }
    app.operation_logs = records;
    if open_log {
        let dir = app.platform.log_dir.to_string_lossy().to_string();
        app.open_folder(&dir);
    }
}
