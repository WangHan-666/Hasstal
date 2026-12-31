//! Settings: appearance, confirmations, quarantine, scanning, timeouts and data. Only
//! settings with a real effect are offered; destructive confirmations cannot be switched off.

use std::path::PathBuf;

use egui::RichText;

use crate::models::settings::{Language, Settings, Theme};

use super::super::app::{DeepApp, PendingAction};
use super::super::components::{card, choice, kv, primary_button, section_title, setting_row};
use super::super::i18n::tr;
use super::super::theme;
use super::cleanup;

pub fn show(app: &mut DeepApp, ui: &mut egui::Ui) {
    let palette = app.palette;
    let stored = app.history.load_settings();
    let mut draft = app.settings.clone();
    let mut quarantine_dir = draft
        .cleanup
        .quarantine_dir
        .as_ref()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();
    let mut always_on = true;
    let mut save = false;
    let mut discard = false;
    let mut reset = false;
    let mut open_data = false;
    let mut open_logs = false;
    let mut open_quarantine = false;
    let mut copy = false;
    let mut clear = false;
    // Used inside the collapsed section and again by the buttons handled below it.
    let data_dir = app.platform.data_dir.to_string_lossy().to_string();
    let log_dir = app.platform.log_dir.to_string_lossy().to_string();
    let quarantine_root = app.quarantine.root().to_string_lossy().to_string();

    ui.horizontal(|ui| {
        if primary_button(ui, "Save", palette.accent).clicked() {
            save = true;
        }
        if ui.button(tr("Discard changes")).clicked() {
            discard = true;
        }
        if ui.button(tr("Reset to defaults")).clicked() {
            reset = true;
        }
    });
    ui.add_space(10.0);

    card(ui, &palette, "Appearance", |ui| {
        ui.horizontal(|ui| {
            ui.radio_value(&mut draft.general.theme, Theme::Dark, tr("Dark theme"));
            ui.radio_value(&mut draft.general.theme, Theme::Light, tr("Light theme"));
            ui.radio_value(
                &mut draft.general.theme,
                Theme::System,
                tr("Follow the system theme"),
            );
        });
        ui.horizontal(|ui| {
            ui.label(tr("Language"));
            choice(
                ui,
                "settings-language",
                &mut draft.general.language,
                vec![
                    (Language::Indonesian, "Bahasa Indonesia".to_string()),
                    (Language::English, "English".to_string()),
                    (Language::SimplifiedChinese, "简体中文".to_string()),
                ],
                "English",
            );
        });
        ui.checkbox(
            &mut draft.general.refresh_on_startup,
            tr("Refresh applications on startup"),
        );
    });
    ui.add_space(10.0);

    egui::CollapsingHeader::new(tr("Advanced settings"))
        .id_salt("settings-advanced")
        .show(ui, |ui| {
        card(ui, &palette, "Confirmations", |ui| {
            setting_row(
                ui,
                &palette,
                "Confirm before cleanup",
                "Every cleanup is reviewed item by item and confirmed. This safeguard is fixed and cannot be switched off.",
                |ui| {
                    ui.add_enabled(false, egui::Checkbox::new(&mut always_on, tr("Always on")));
                },
            );
            ui.add_space(4.0);
            setting_row(
                ui,
                &palette,
                "Type the name for large cleanups",
                "Cleanups above the threshold need the application name typed in before they start.",
                |ui| {
                    ui.checkbox(
                        &mut draft.general.confirm_large_cleanups_by_name,
                        tr("Enabled"),
                    );
                },
            );
            ui.add_space(4.0);
            setting_row(
                ui,
                &palette,
                "Threshold (MB)",
                "Amount of data that triggers the typed confirmation.",
                |ui| {
                    ui.add_enabled(
                        draft.general.confirm_large_cleanups_by_name,
                        egui::DragValue::new(&mut draft.general.large_cleanup_threshold_mb)
                            .range(1..=1_000_000)
                            .speed(0.5),
                    );
                },
            );
        });
        ui.add_space(10.0);

        card(ui, &palette, "Quarantine and cleanup", |ui| {
            setting_row(
                ui,
                &palette,
                "Use quarantine",
                "Files and folders are moved to the quarantine instead of being deleted. Without it only permanent deletion is offered and medium-confidence items are never processed.",
                |ui| {
                    ui.checkbox(&mut draft.cleanup.quarantine_enabled, tr("Enabled"));
                },
            );
            ui.add_space(4.0);
            setting_row(
                ui,
                &palette,
                "Quarantine folder",
                "Must be on the system drive so that moves stay on one volume. Leave empty for the default folder below the application data.",
                |ui| {
                    ui.add(egui::TextEdit::singleline(&mut quarantine_dir).desired_width(320.0).hint_text(tr("Default")));
                },
            );
            ui.add_space(4.0);
            setting_row(
                ui,
                &palette,
                "Start in dry-run mode",
                "The cleanup controls start in dry-run mode (nothing is moved or deleted); the mode can be changed every time.",
                |ui| {
                    ui.checkbox(&mut draft.cleanup.dry_run_default, tr("Enabled"));
                },
            );
            ui.add_space(4.0);
            setting_row(
                ui,
                &palette,
                "Quarantine size warning (MB)",
                "A warning is shown when the quarantine grows beyond this size (0 = never).",
                |ui| {
                    ui.add(
                        egui::DragValue::new(&mut draft.cleanup.quarantine_size_warning_mb)
                            .range(0..=1_000_000)
                            .speed(0.5),
                    );
                },
            );
        });
        ui.add_space(10.0);

        card(ui, &palette, "Scanning", |ui| {
            cleanup::scanner_fields(ui, &mut draft.scanner);
            ui.label(
                RichText::new(tr("Deep and slow scans find more but take longer. Temp folders and the user profile are only matched by name and need extra care."))
                    .size(theme::FONT_SMALL)
                    .color(palette.text_dim),
            );
        });
        ui.add_space(10.0);

        card(ui, &palette, "Timeouts and logs", |ui| {
            setting_row(ui, &palette, "Uninstaller timeout (seconds)", "An uninstaller that runs longer is left running and the attempt is recorded as failed.", |ui| {
                ui.add(egui::DragValue::new(&mut draft.advanced.uninstall_timeout_secs).range(60..=14_400).speed(0.5));
            });
            ui.add_space(4.0);
            setting_row(
                ui,
                &palette,
                "Log level",
                "Applies after the next start.",
                |ui| {
                    choice(
                        ui,
                        "settings-log-level",
                        &mut draft.advanced.log_level,
                        ["error", "warn", "info", "debug", "trace"]
                            .iter()
                            .map(|level| (level.to_string(), level.to_string()))
                            .collect(),
                        "info",
                    );
                },
            );
            ui.add_space(4.0);
            setting_row(
                ui,
                &palette,
                "Log retention (days)",
                "Rotated log files older than this are removed at the next start (0 = keep all).",
                |ui| {
                    ui.add(
                        egui::DragValue::new(&mut draft.advanced.log_retention_days)
                            .range(0..=3_650)
                            .speed(0.2),
                    );
                },
            );
        });
        ui.add_space(10.0);

        let database = app.platform.database.clone();
        let db_size = database.size_bytes();
        let schema = database.schema_version();
        let recovered = database.recovered();
        let db_path = database.path().display().to_string();
        card(ui, &palette, "Data", |ui| {
            egui::Grid::new("data-paths")
                .num_columns(2)
                .spacing([16.0, 4.0])
                .show(ui, |ui| {
                    kv(ui, &palette, "Data folder", &data_dir);
                    kv(ui, &palette, "Log folder", &log_dir);
                    kv(ui, &palette, "Quarantine folder", &quarantine_root);
                    kv(ui, &palette, "History database", &db_path);
                    kv(
                        ui,
                        &palette,
                        "Database size",
                        crate::utils::format::human_size(db_size),
                    );
                    kv(ui, &palette, "Schema version", schema.to_string());
                });
            if recovered {
                ui.add_space(4.0);
                ui.label(RichText::new(tr("The database was damaged and has been recreated; the damaged file was kept next to it.")).size(theme::FONT_SMALL).color(palette.warning));
            }
            ui.horizontal(|ui| {
                if ui.button(tr("Open data folder")).clicked() {
                    open_data = true;
                }
                if ui.button(tr("Open log folder")).clicked() {
                    open_logs = true;
                }
                if ui.button(tr("Open quarantine folder")).clicked() {
                    open_quarantine = true;
                }
            });
            ui.add_space(8.0);
            section_title(ui, &palette, &tr("Settings file"));
            let mut json = draft.to_json();
            ui.add(
                egui::TextEdit::multiline(&mut json)
                    .desired_width(f32::INFINITY)
                    .desired_rows(8),
            );
            if ui.button(tr("Copy")).clicked() {
                copy = true;
            }
        });
        });
    ui.add_space(10.0);
    ui.horizontal(|ui| {
        if ui
            .add_enabled(
                !app.mutating(),
                egui::Button::new(tr("Reset stored settings")).fill(palette.danger),
            )
            .clicked()
        {
            clear = true;
        }
    });
    if app.settings != stored {
        ui.add_space(6.0);
        ui.label(
            RichText::new(tr("Unsaved changes: they apply immediately and are kept for the next start only after Save."))
                .color(palette.warning),
        );
    }

    // Changes apply immediately (and rebuild the services); Save persists them.
    if discard {
        app.settings = stored;
        app.reapply_settings = true;
        app.toast("Reverted to the saved settings.");
    } else if reset {
        app.settings = Settings::default();
        app.reapply_settings = true;
        app.toast("Default settings applied; save to keep them.");
    } else {
        draft.cleanup.quarantine_dir = Some(quarantine_dir.trim().to_string())
            .filter(|dir| !dir.is_empty())
            .map(PathBuf::from);
        let draft = draft.normalized();
        if draft != app.settings {
            app.settings = draft;
            app.reapply_settings = true;
        }
    }
    if save {
        app.save_settings();
        app.toast("Settings saved.");
    }
    if copy {
        ui.ctx().copy_text(app.settings.to_json());
        app.toast("Settings copied to the clipboard.");
    }
    if open_data {
        app.open_folder(&data_dir);
    }
    if open_logs {
        app.open_folder(&log_dir);
    }
    if open_quarantine {
        app.open_folder(&quarantine_root);
    }
    if clear {
        app.confirm(
            "Reset settings",
            "Delete the stored settings? The defaults are applied immediately. History and quarantine are kept.",
            Vec::new(),
            true,
            PendingAction::ResetSettings,
        );
    }
}
