//! About: what the application does, its safety commitments, its limits and links.

use egui::RichText;

use super::super::app::DeepApp;
use super::super::components::{banner, card, kv, paint_icon, Icon};
use super::super::i18n::tr;
use super::super::theme;

const SAFETY: [&str; 8] = [
    "Every removal goes through a review of the planned steps and an explicit confirmation.",
    "Windows system folders, core services, shared runtimes and known system libraries are never removed.",
    "A name that merely resembles the application is never enough: several signals must agree.",
    "Nothing is recommended below high confidence; medium-confidence items need an explicit opt-in.",
    "Registry keys and values are backed up (.json and .reg) before they are deleted.",
    "By default files are moved to the quarantine instead of being deleted, and can be restored.",
    "Symlinks and junctions are not followed and paths cannot escape their location.",
    "Read-only scans run without administrator rights; nothing happens silently in the background.",
];

const LIMITS: [&str; 6] = [
    "No tool can promise the complete removal of every trace. Review the leftovers before removing them.",
    "An uninstaller is the application's own program: Deep Uninstaller launches it, waits for it and verifies the result; it cannot control what the uninstaller does.",
    "MSIX and Store packages are removed through PowerShell's Remove-AppxPackage cmdlet, the package manager of Windows.",
    "Restoring from the quarantine is not transactional: a failure can leave a partially restored registry key.",
    "Builds from this repository are not code-signed unless a certificate is configured; SmartScreen may warn.",
    "The test suite runs on Windows and on Linux (with an in-memory registry); real Windows installations were not modified by the tests.",
];

pub fn show(app: &mut DeepApp, ui: &mut egui::Ui) {
    let palette = app.palette;
    let repository = crate::REPOSITORY;
    ui.horizontal(|ui| {
        let rect = ui
            .allocate_exact_size(egui::Vec2::splat(56.0), egui::Sense::hover())
            .0;
        Icon::Shield.paint(ui, rect, palette.accent);
        ui.vertical(|ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(crate::APP_NAME)
                        .size(theme::FONT_TITLE)
                        .strong()
                        .color(palette.text),
                )
                .selectable(false),
            );
            ui.label(
                RichText::new(tr(
                    "Uninstall applications and remove verified leftovers, safely.",
                ))
                .color(palette.text_dim),
            );
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!("{} {}", tr("Version"), crate::VERSION))
                        .color(palette.text_dim),
                );
                ui.hyperlink_to(tr("Repository"), repository);
                ui.label(RichText::new("MIT License").color(palette.text_dim));
            });
        });
    });
    ui.add_space(12.0);
    if !app.elevated() {
        banner(ui, &palette, Icon::Shield, palette.info, "Running with standard rights. Scans and reads need no administrator rights; removing items from system locations does.");
    }
    card(ui, &palette, "Safety commitments", |ui| {
        for line in SAFETY {
            ui.horizontal(|ui| {
                paint_icon(ui, Icon::Check, 13.0, palette.success);
                ui.label(tr(line));
            });
        }
    });
    ui.add_space(10.0);
    card(ui, &palette, "Known limits", |ui| {
        for line in LIMITS {
            ui.horizontal(|ui| {
                paint_icon(ui, Icon::Warning, 13.0, palette.warning);
                ui.label(tr(line));
            });
        }
    });
    ui.add_space(10.0);
    let elevated = app.elevated();
    let recovered = app.platform.database.recovered();
    let schema = app.platform.database.schema_version();
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    card(ui, &palette, "Environment", |ui| {
        egui::Grid::new("about-environment")
            .num_columns(2)
            .spacing([16.0, 4.0])
            .show(ui, |ui| {
                kv(
                    ui,
                    &palette,
                    "Rights",
                    tr(if elevated {
                        "Running as administrator"
                    } else {
                        "Running with standard rights"
                    }),
                );
                kv(
                    ui,
                    &palette,
                    "Language",
                    tr(if super::super::i18n::is_chinese() {
                        "Simplified Chinese"
                    } else {
                        "English"
                    }),
                );
                kv(ui, &palette, "Logical processors", threads.to_string());
                kv(ui, &palette, "Schema version", schema.to_string());
                kv(
                    ui,
                    &palette,
                    "Database",
                    tr(if recovered {
                        "Recreated after damage"
                    } else {
                        "Healthy"
                    }),
                );
            });
        ui.add_space(6.0);
        ui.label(
            RichText::new(tr("Built with Rust, egui/eframe, windows-rs and SQLite. No installer, no network access, no background service."))
                .size(theme::FONT_SMALL)
                .color(palette.text_dim),
        );
    });
}
