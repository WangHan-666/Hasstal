//! Dashboard: current status, quick actions, recent activity and recent scans.

use egui::RichText;

use crate::models::history::Activity;
use crate::services::app_service::missing_installations;
use crate::utils::format::{display_timestamp, human_size};

use super::super::app::{DeepApp, Page};
use super::super::components::{
    banner, card, empty_state, metric, operation_icon, paint_icon, status_badge, status_color, Icon,
};
use super::super::i18n::tr;
use super::super::theme;

/// Actions collected while a card is drawn (the state is borrowed inside the cards).
#[derive(Debug)]
enum Action {
    Refresh,
    Page(Page),
    OpenLogs,
    OpenQuarantine,
    ExportJson,
    OpenScan(String),
}

pub fn show(app: &mut DeepApp, ui: &mut egui::Ui) {
    let palette = app.palette;
    let mut actions: Vec<Action> = Vec::new();
    if !app.elevated() {
        ui.horizontal(|ui| {
            banner(
                ui,
                &palette,
                Icon::Shield,
                palette.info,
                "Running with standard rights: files in system locations and machine-wide registry keys cannot be removed. Reading and scanning work without administrator rights.",
            );
            if ui.button(tr("Restart as administrator")).clicked() {
                app.relaunch_elevated();
            }
        });
        ui.add_space(10.0);
    }
    for text in app.banners.clone() {
        banner(ui, &palette, Icon::Warning, palette.warning, &text);
        ui.add_space(6.0);
    }
    let (bytes, files) = app.quarantine.storage_usage();
    let limit = app
        .settings
        .cleanup
        .quarantine_size_warning_mb
        .saturating_mul(1024 * 1024);
    if limit > 0 && bytes >= limit {
        banner(
            ui,
            &palette,
            Icon::Warning,
            palette.warning,
            &format!(
                "The quarantine holds {}. Purge sessions you no longer need.",
                human_size(bytes)
            ),
        );
        ui.add_space(6.0);
    }

    // Metrics.
    let installed = app.installed.len();
    let missing = missing_installations(&app.installed).len();
    ui.horizontal_wrapped(|ui| {
        metric(
            ui,
            &palette,
            &installed.to_string(),
            "Installed applications",
        );
        if let Some(stats) = &app.stats {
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
                &format!("{} ({files} {})", human_size(bytes), tr("files")),
                "Quarantine",
            );
            metric(
                ui,
                &palette,
                &stats.items_quarantined.to_string(),
                "Items in quarantine",
            );
            let last = stats
                .last_activity
                .as_deref()
                .map(display_timestamp)
                .unwrap_or_else(|| tr("None"));
            metric(ui, &palette, &last, "Last activity");
        }
        metric(ui, &palette, &missing.to_string(), "Missing installations");
    });
    ui.add_space(12.0);

    card(ui, &palette, "Quick actions", |ui| {
        ui.horizontal_wrapped(|ui| {
            if ui.button(tr("Refresh applications")).clicked() {
                actions.push(Action::Refresh);
            }
            if ui.button(tr("Scan for leftovers")).clicked() {
                actions.push(Action::Page(Page::Leftovers));
            }
            if ui.button(tr("Quarantine")).clicked() {
                actions.push(Action::Page(Page::Quarantine));
            }
            if ui.button(tr("Open log folder")).clicked() {
                actions.push(Action::OpenLogs);
            }
            if ui.button(tr("Open quarantine folder")).clicked() {
                actions.push(Action::OpenQuarantine);
            }
            if ui.button(tr("Export history (JSON)")).clicked() {
                actions.push(Action::ExportJson);
            }
        });
    });
    if missing > 0 {
        ui.add_space(6.0);
        ui.label(
            RichText::new(format!(
                "{missing} {}",
                tr("applications are registered whose installation folder no longer exists; the Leftover Scanner lists them as targets.")
            ))
            .size(theme::FONT_SMALL)
            .color(palette.text_dim),
        );
    }
    ui.add_space(12.0);

    // Recent activity.
    let activities = std::mem::take(&mut app.activities);
    card(ui, &palette, "Recent activity", |ui| {
        if activities.is_empty() {
            empty_state(ui, &palette, Icon::History, "No activity recorded yet");
        }
        for activity in &activities {
            activity_row(ui, &palette, activity);
        }
    });
    app.activities = activities;
    ui.add_space(12.0);

    // Recent scans.
    let runs = std::mem::take(&mut app.scan_runs);
    card(ui, &palette, "Recent scans", |ui| {
        if runs.is_empty() {
            empty_state(ui, &palette, Icon::Scan, "No scans recorded yet");
        }
        for run in &runs {
            ui.horizontal(|ui| {
                paint_icon(ui, Icon::Scan, 15.0, palette.text_dim);
                ui.add(
                    egui::Label::new(RichText::new(&run.target_name).color(palette.text))
                        .selectable(false),
                );
                ui.label(
                    RichText::new(format!(
                        "{} {} · {} {} / {} {} / {} {}",
                        run.candidates,
                        tr("candidates"),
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
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(egui::Button::new(tr("Open")).small()).clicked() {
                        actions.push(Action::OpenScan(run.id.clone()));
                    }
                    ui.label(
                        RichText::new(display_timestamp(&run.started_at))
                            .size(theme::FONT_SMALL)
                            .color(palette.text_dim),
                    );
                });
            });
        }
    });
    app.scan_runs = runs;

    for action in actions {
        match action {
            Action::Refresh => {
                app.refresh_apps();
                app.load_history();
                app.toast("Refreshed");
            }
            Action::Page(page) => app.page = page,
            Action::OpenLogs => {
                let dir = app.platform.log_dir.to_string_lossy().to_string();
                app.open_folder(&dir);
            }
            Action::OpenQuarantine => {
                let dir = app.quarantine.root().to_string_lossy().to_string();
                app.open_folder(&dir);
            }
            Action::ExportJson => app.export_history(false),
            Action::OpenScan(id) => open_scan(app, &id),
        }
    }
}

/// Open a stored scan report in the Leftover Scanner.
pub fn open_scan(app: &mut DeepApp, id: &str) {
    match app.scanner.load_report(id) {
        Ok(Some(report)) => {
            app.scan.selected = super::super::app::recommended_ids(&report);
            app.scan.target = Some(report.target.clone());
            app.scan.report = Some(report);
            app.scan.last_report = None;
            app.scan.last_session = None;
            app.scan.detail = None;
            app.page = Page::Leftovers;
        }
        Ok(None) => app.toast_warn("The scan report is no longer stored."),
        Err(error) => app.toast_error(format!("Could not read the scan report: {error}")),
    }
}

fn activity_row(ui: &mut egui::Ui, palette: &super::super::theme::Palette, activity: &Activity) {
    ui.horizontal(|ui| {
        paint_icon(ui, operation_icon(activity.kind), 16.0, palette.text_dim);
        ui.add(
            egui::Label::new(RichText::new(&activity.title).color(palette.text)).selectable(false),
        );
        ui.add(
            egui::Label::new(
                RichText::new(&activity.detail)
                    .size(theme::FONT_SMALL)
                    .color(palette.text_dim),
            )
            .selectable(false),
        );
        status_badge(ui, palette, activity.status);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                RichText::new(display_timestamp(&activity.timestamp))
                    .size(theme::FONT_SMALL)
                    .color(status_color(palette, activity.status)),
            );
        });
    });
}
