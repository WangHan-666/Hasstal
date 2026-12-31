//! Cleanup screens shared by the Deep Uninstaller and the Leftover Scanner: the review
//! dialog, the recorded result and the leftover browser (filters, selection, details).

use std::collections::HashSet;

use egui::RichText;
use egui_extras::{Column, TableBuilder};

use crate::models::cleanup_item::{
    CleanupMode, CleanupPlan, CleanupReport, ItemOutcome, PlannedItem,
};
use crate::models::scan_result::{ComponentKind, Confidence, ScanItem, ScanReport};
use crate::utils::format::{display_timestamp, human_duration_ms, human_size};

use super::super::app::{CleanupOrigin, DeepApp, ScanFilter};
use super::super::components::{
    banner, check_cell, choice, confidence_badge, empty_state, kv, paint_icon, path_label,
    progress_strip, section_title, Icon,
};
use super::super::i18n::tr;
use super::super::theme::{self, Palette};

const CELL: f32 = 22.0;
const HEADERS: [&str; 6] = [
    "Item",
    "Location",
    "Confidence",
    "Size",
    "Action",
    "Decision",
];

/// What a cleanup mode does to the selected items (shown before every cleanup).
pub fn mode_note(mode: CleanupMode) -> &'static str {
    match mode {
        CleanupMode::DryRun => "Nothing is moved or deleted: the plan is simulated and reported.",
        CleanupMode::Quarantine => {
            "Files and folders are moved to the quarantine; registry keys and values are backed up before they are deleted. Services are stopped, then deleted."
        }
        CleanupMode::PermanentDelete => "Items are deleted for good. Only registry keys and values are backed up; files cannot be restored afterwards.",
    }
}

fn outcome_color(palette: &Palette, outcome: &ItemOutcome) -> egui::Color32 {
    match outcome {
        ItemOutcome::Success { .. } => palette.success,
        ItemOutcome::Failed { .. } => palette.danger,
        ItemOutcome::Skipped { .. } => palette.text_dim,
    }
}

fn outcome_text(outcome: &ItemOutcome) -> String {
    match outcome {
        ItemOutcome::Success {
            bytes,
            backup,
            simulated,
        } => {
            let mut text = format!(
                "{} · {}",
                if *simulated {
                    tr("Simulated")
                } else {
                    tr("Success")
                },
                human_size(*bytes)
            );
            if let Some(backup) = backup {
                text.push_str(" · ");
                text.push_str(&tr("backup"));
                text.push(' ');
                text.push_str(backup);
            }
            text
        }
        ItemOutcome::Failed { message } => format!("{}: {message}", tr("Failed")),
        ItemOutcome::Skipped { reason } => format!("{}: {reason}", tr("Skipped")),
    }
}

fn outcome_icon(outcome: &ItemOutcome) -> Icon {
    match outcome {
        ItemOutcome::Success { .. } => Icon::Check,
        ItemOutcome::Failed { .. } => Icon::Warning,
        ItemOutcome::Skipped { .. } => Icon::File,
    }
}

fn header_texts(header: &mut egui_extras::TableRow<'_, '_>, texts: &[&str]) {
    for text in texts {
        header.col(|ui| {
            ui.strong(RichText::new(tr(text)));
        });
    }
}

/// The review dialog: every planned step with its decision, before anything happens.
#[allow(clippy::too_many_arguments)]
pub fn review(
    app: &mut DeepApp,
    ui: &mut egui::Ui,
    plan: &CleanupPlan,
    items: &[ScanItem],
    app_name: &str,
    typed_required: bool,
    typed_target: &str,
) {
    let palette = app.palette;
    let allowed = plan.allowed().count();
    let blocked = plan.blocked().count();
    // Among all selected items, not only the allowed ones: the plan refuses
    // Medium-confidence items until they are accepted in the review below.
    let has_medium = items.iter().any(|i| i.confidence == Confidence::Medium);
    let requires_admin = plan.requires_admin();
    let elevated = app.elevated();
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::Label::new(
                RichText::new(tr(plan.mode.label()))
                    .size(theme::FONT_HEADING)
                    .strong()
                    .color(palette.text),
            )
            .selectable(false),
        );
        ui.label(RichText::new(app_name).color(palette.text_dim));
        ui.label(
            RichText::new(format!(
                "{} {} · {} {}",
                allowed,
                tr("items"),
                human_size(plan.total_bytes()),
                tr("to process")
            ))
            .color(palette.text_dim),
        );
    });
    ui.label(RichText::new(tr(mode_note(plan.mode))).color(palette.text_dim));
    ui.horizontal_wrapped(|ui| {
        if requires_admin {
            ui.label(RichText::new(tr("Needs administrator rights")).color(palette.warning));
        }
        if blocked > 0 {
            ui.label(
                RichText::new(format!(
                    "{blocked} {}",
                    tr("items are blocked and will not be touched")
                ))
                .color(palette.text_dim),
            );
        }
    });
    if requires_admin && !elevated {
        ui.add_space(6.0);
        banner(
            ui,
            &palette,
            Icon::Warning,
            palette.warning,
            "Deep Uninstaller runs with standard rights: items that need administrator rights will fail with access denied. Restart as administrator to process them as well.",
        );
    }
    ui.add_space(8.0);
    let rows: Vec<PlannedItem> = plan.items.clone();
    TableBuilder::new(ui)
        .id_salt("review-table")
        .striped(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::remainder().at_least(140.0))
        .column(Column::initial(200.0).at_least(120.0).clip(true))
        .column(Column::initial(74.0))
        .column(Column::initial(70.0))
        .column(Column::initial(160.0).clip(true))
        .column(Column::initial(180.0).at_least(100.0).clip(true))
        .auto_shrink([false, false])
        .max_scroll_height(320.0)
        .header(CELL, |mut header| header_texts(&mut header, &HEADERS))
        .body(|body| {
            body.rows(CELL, rows.len(), |mut row| {
                let index = row.index();
                let item = &rows[index];
                let evidence: Vec<&'static str> = items
                    .iter()
                    .find(|i| i.location == item.location)
                    .map(|i| i.evidence_labels())
                    .unwrap_or_default();
                row.col(|ui| {
                    let response = ui.add(
                        egui::Label::new(RichText::new(&item.label).color(palette.text))
                            .selectable(false),
                    );
                    if !evidence.is_empty() {
                        response.on_hover_text(format!(
                            "{}: {}",
                            tr("Evidence"),
                            evidence.join(", ")
                        ));
                    }
                });
                row.col(|ui| {
                    path_label(ui, &palette, &item.location);
                });
                row.col(|ui| {
                    confidence_badge(ui, item.confidence, &palette);
                });
                row.col(|ui| {
                    ui.label(item.size.map(human_size).unwrap_or_default());
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(tr(item.action.label())).selectable(false));
                });
                row.col(|ui| {
                    if item.allowed {
                        paint_icon(ui, Icon::Check, 14.0, palette.success);
                        let text = if plan.mode.is_dry_run() {
                            tr("Would be processed")
                        } else {
                            tr("Will be processed")
                        };
                        ui.add(
                            egui::Label::new(RichText::new(text).color(palette.success))
                                .selectable(false),
                        );
                    } else {
                        let reasons = item.reasons.join("\n");
                        paint_icon(ui, Icon::Warning, 14.0, palette.text_dim);
                        ui.add(
                            egui::Label::new(RichText::new(tr("Kept")).color(palette.text_dim))
                                .selectable(false),
                        )
                        .on_hover_text(reasons);
                    }
                });
            });
        });
    ui.add_space(8.0);
    if has_medium {
        ui.checkbox(
            &mut app.medium_reviewed,
            tr("I reviewed the medium-confidence items and accept them"),
        );
        ui.label(
            RichText::new(tr("Medium-confidence items are never recommended; they are processed only when this box is checked."))
                .size(theme::FONT_SMALL)
                .color(palette.text_dim),
        );
    }
    if typed_required {
        ui.add_space(6.0);
        ui.label(format!(
            "{} {typed_target}",
            tr("Type the application name to confirm")
        ));
        ui.add(
            egui::TextEdit::singleline(&mut app.typed_confirmation).desired_width(f32::INFINITY),
        );
    }
    ui.add_space(6.0);
    ui.label(
        RichText::new(tr("Every step is written to the history. A dry run executes the same plan without changing anything."))
            .size(theme::FONT_SMALL)
            .color(palette.text_dim),
    );
}

/// One line with the recorded outcome of a cleanup.
pub fn summary(ui: &mut egui::Ui, palette: &Palette, report: &CleanupReport) {
    let failed = report.failed_count();
    let simulated = report.results.iter().any(|r| r.simulated());
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::Label::new(
                RichText::new(format!(
                    "{} · {}",
                    if simulated {
                        tr("Dry run")
                    } else {
                        tr("Cleanup")
                    },
                    tr(report.mode.label())
                ))
                .strong()
                .color(palette.text),
            )
            .selectable(false),
        );
        ui.label(
            RichText::new(format!("{} {}", report.success_count(), tr("processed")))
                .color(palette.success),
        );
        ui.label(
            RichText::new(format!("{} {}", report.skipped_count(), tr("skipped")))
                .color(palette.text_dim),
        );
        ui.label(
            RichText::new(format!("{} {}", failed, tr("failed"))).color(if failed > 0 {
                palette.danger
            } else {
                palette.text_dim
            }),
        );
        ui.label(RichText::new(human_size(report.processed_bytes())).color(palette.text));
        ui.label(
            RichText::new(display_timestamp(&report.started_at))
                .size(theme::FONT_SMALL)
                .color(palette.text_dim),
        );
    });
    if report.cancelled {
        ui.add_space(4.0);
        banner(ui, palette, Icon::Warning, palette.warning, "The cleanup was cancelled. These are the items processed before cancellation; the remaining items were not touched.");
    }
}

/// The results of a cleanup, item by item.
pub fn result(app: &mut DeepApp, ui: &mut egui::Ui, report: &CleanupReport, session: Option<&str>) {
    let palette = app.palette;
    summary(ui, &palette, report);
    ui.add_space(8.0);
    let results = report.results.clone();
    TableBuilder::new(ui)
        .id_salt("result-table")
        .striped(true)
        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
        .column(Column::remainder().at_least(120.0))
        .column(Column::initial(200.0).at_least(120.0).clip(true))
        .column(Column::initial(150.0).clip(true))
        .column(Column::remainder().at_least(160.0))
        .auto_shrink([false, false])
        .max_scroll_height(300.0)
        .header(CELL, |mut header| {
            header_texts(&mut header, &["Item", "Location", "Action", "Result"])
        })
        .body(|body| {
            body.rows(CELL, results.len(), |mut row| {
                let index = row.index();
                let result = &results[index];
                let color = outcome_color(&palette, &result.outcome);
                row.col(|ui| {
                    ui.add(
                        egui::Label::new(RichText::new(&result.label).color(palette.text))
                            .selectable(false),
                    );
                });
                row.col(|ui| {
                    path_label(ui, &palette, &result.location);
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(tr(&result.action)).selectable(false));
                });
                row.col(|ui| {
                    paint_icon(ui, outcome_icon(&result.outcome), 14.0, color);
                    ui.add(
                        egui::Label::new(RichText::new(outcome_text(&result.outcome)).color(color))
                            .selectable(false),
                    );
                });
            });
        });
    if let Some(session) = session {
        ui.add_space(8.0);
        ui.label(
            RichText::new(format!("{} {}", tr("Quarantine session"), session))
                .size(theme::FONT_SMALL)
                .color(palette.text_dim),
        );
        ui.horizontal(|ui| {
            if ui.button(tr("Open quarantine folder")).clicked() {
                let root = app.quarantine.root().to_string_lossy().to_string();
                app.open_folder(&root);
            }
            if ui.button(tr("Go to quarantine")).clicked() {
                app.page = super::super::app::Page::Quarantine;
                app.dialog = None;
            }
        });
    }
}

/// The last cleanup of a page (collapsed), listing the first results.
pub fn last_report(ui: &mut egui::Ui, palette: &Palette, report: &CleanupReport) {
    ui.add_space(8.0);
    egui::CollapsingHeader::new(RichText::new(tr("Last cleanup result")).color(palette.text))
        .id_salt("last-cleanup-result")
        .default_open(false)
        .show(ui, |ui| {
            summary(ui, palette, report);
            let shown = report.results.len().min(12);
            for result in &report.results[..shown] {
                let color = outcome_color(palette, &result.outcome);
                ui.horizontal(|ui| {
                    paint_icon(ui, outcome_icon(&result.outcome), 13.0, color);
                    ui.add(
                        egui::Label::new(RichText::new(&result.label).color(palette.text))
                            .selectable(false),
                    );
                    ui.add(
                        egui::Label::new(RichText::new(outcome_text(&result.outcome)).color(color))
                            .selectable(false),
                    );
                });
            }
            if report.results.len() > shown {
                ui.label(
                    RichText::new(format!("{} {}", report.results.len() - shown, tr("more")))
                        .size(theme::FONT_SMALL)
                        .color(palette.text_dim),
                );
            }
        });
}

/// Progress line of a running cleanup; returns `true` when the user asked to cancel.
pub fn cleanup_progress(
    ui: &mut egui::Ui,
    palette: &Palette,
    progress: (usize, usize, String),
) -> bool {
    let (index, total, label) = progress;
    let mut cancel = false;
    ui.horizontal(|ui| {
        ui.spinner();
        ui.label(format!("{} {index}/{total}: {label}", tr("Processing")));
        if ui.button(tr("Cancel")).clicked() {
            cancel = true;
        }
    });
    let fraction = if total == 0 {
        0.0
    } else {
        index as f32 / total as f32
    };
    progress_strip(ui, fraction, palette.accent);
    ui.label(
        RichText::new(tr(
            "Cancellation skips the remaining items; the item in progress is completed first.",
        ))
        .size(theme::FONT_SMALL)
        .color(palette.text_dim),
    );
    cancel
}

/// Scanner options (flags, depth, time budget, entry limit); returns `true` when a value changed.
pub fn scanner_fields(
    ui: &mut egui::Ui,
    draft: &mut crate::models::settings::ScannerSettings,
) -> bool {
    let mut changed = false;
    ui.horizontal_wrapped(|ui| {
        changed |= ui
            .checkbox(&mut draft.scan_filesystem, tr("Files and folders"))
            .changed();
        changed |= ui
            .checkbox(&mut draft.scan_registry, tr("Registry"))
            .changed();
        changed |= ui
            .checkbox(&mut draft.scan_services, tr("Services"))
            .changed();
        changed |= ui
            .checkbox(&mut draft.scan_scheduled_tasks, tr("Scheduled tasks"))
            .changed();
        changed |= ui
            .checkbox(&mut draft.scan_startup, tr("Startup entries"))
            .changed();
        changed |= ui
            .checkbox(&mut draft.scan_shortcuts, tr("Shortcuts"))
            .changed();
        changed |= ui
            .checkbox(&mut draft.scan_temp, tr("Temp folders"))
            .changed();
        changed |= ui
            .checkbox(&mut draft.scan_user_profile, tr("User profile"))
            .changed();
    });
    ui.horizontal_wrapped(|ui| {
        ui.label(tr("Depth"));
        changed |= ui
            .add(egui::Slider::new(&mut draft.max_depth, 1..=4).integer())
            .changed();
        ui.label(tr("Time budget (seconds)"));
        changed |= ui
            .add(
                egui::DragValue::new(&mut draft.time_budget_secs)
                    .range(10..=1_800)
                    .speed(0.2),
            )
            .changed();
        ui.label(tr("Max entries per root"));
        changed |= ui
            .add(
                egui::DragValue::new(&mut draft.max_entries_per_root)
                    .range(1_000..=200_000)
                    .speed(0.5),
            )
            .changed();
    });
    changed
}

/// Mutable page state the browser works on (fields of the owning page).
struct BrowserState<'a> {
    filter: &'a mut ScanFilter,
    selected: &'a mut HashSet<String>,
    mode: &'a mut CleanupMode,
    detail: &'a mut Option<String>,
}

/// The leftover browser: statistics, filters, selection, cleanup controls, the item table
/// and the evidence of the selected item. `report` is owned by the caller (taken out of the
/// application state while the browser is drawn).
pub fn leftovers_browser(
    app: &mut DeepApp,
    ui: &mut egui::Ui,
    origin: CleanupOrigin,
    report: &ScanReport,
) {
    let palette = app.palette;
    let app_name = if origin.is_deep() {
        app.deep
            .app
            .as_ref()
            .map(|a| a.name.clone())
            .unwrap_or_default()
    } else {
        app.scan
            .target
            .as_ref()
            .map(|t| t.name.clone())
            .unwrap_or_default()
    };
    let quarantine_enabled = app.settings.cleanup.quarantine_enabled;
    let in_progress = app.cleanup_running(origin) || app.mutating();
    let stats = &report.stats;
    ui.horizontal_wrapped(|ui| {
        ui.label(
            RichText::new(format!("{} {}", stats.candidates, tr("candidates")))
                .strong()
                .color(palette.text),
        );
        ui.label(RichText::new(format!("{} {}", stats.high, tr("High"))).color(palette.success));
        ui.label(
            RichText::new(format!("{} {}", stats.medium, tr("Medium"))).color(palette.warning),
        );
        ui.label(RichText::new(format!("{} {}", stats.low, tr("Low"))).color(palette.text_dim));
        ui.label(
            RichText::new(format!(
                "{} {}",
                tr("Total size"),
                human_size(stats.matched_bytes)
            ))
            .color(palette.text_dim),
        );
        ui.label(
            RichText::new(format!(
                "{} {}",
                tr("Duration"),
                human_duration_ms(report.duration_ms)
            ))
            .size(theme::FONT_SMALL)
            .color(palette.text_dim),
        );
    });
    if stats.time_budget_exceeded {
        ui.label(
            RichText::new(tr(
                "The time budget was reached; a deeper scan (Settings) may find more.",
            ))
            .size(theme::FONT_SMALL)
            .color(palette.warning),
        );
    }
    for error in &report.errors {
        ui.label(
            RichText::new(format!("{} {error}", tr("Error")))
                .size(theme::FONT_SMALL)
                .color(palette.danger),
        );
    }
    ui.add_space(8.0);

    // Filters.
    {
        let state = BrowserState {
            filter: match origin {
                CleanupOrigin::Deep => &mut app.deep.filter,
                CleanupOrigin::Leftovers => &mut app.scan.filter,
            },
            selected: match origin {
                CleanupOrigin::Deep => &mut app.deep.selected,
                CleanupOrigin::Leftovers => &mut app.scan.selected,
            },
            mode: match origin {
                CleanupOrigin::Deep => &mut app.deep.mode,
                CleanupOrigin::Leftovers => &mut app.scan.mode,
            },
            detail: match origin {
                CleanupOrigin::Deep => &mut app.deep.detail,
                CleanupOrigin::Leftovers => &mut app.scan.detail,
            },
        };
        let BrowserState {
            filter,
            selected,
            mode,
            detail,
        } = state;
        let suffix = if origin.is_deep() { "deep" } else { "scan" };
        ui.horizontal_wrapped(|ui| {
            ui.label(tr("Confidence"));
            choice(
                ui,
                &format!("confidence-filter-{suffix}"),
                &mut filter.confidence,
                vec![
                    (None, tr("All confidence levels")),
                    (Some(Confidence::High), tr("High")),
                    (Some(Confidence::Medium), tr("Medium")),
                    (Some(Confidence::Low), tr("Low")),
                ],
                &tr("All confidence levels"),
            );
            ui.label(tr("Type"));
            choice(
                ui,
                &format!("kind-filter-{suffix}"),
                &mut filter.kind,
                vec![
                    (None, tr("All types")),
                    (Some(ComponentKind::Directory), tr("Folder")),
                    (Some(ComponentKind::File), tr("File")),
                    (Some(ComponentKind::RegistryKey), tr("Registry key")),
                    (Some(ComponentKind::RegistryValue), tr("Registry value")),
                    (Some(ComponentKind::Service), tr("Service")),
                    (Some(ComponentKind::ScheduledTask), tr("Scheduled task")),
                    (Some(ComponentKind::StartupEntry), tr("Startup entry")),
                ],
                &tr("All types"),
            );
            ui.add(
                egui::TextEdit::singleline(&mut filter.text)
                    .desired_width(160.0)
                    .hint_text(tr("Filter")),
            );
            ui.separator();
            if !quarantine_enabled && *mode == CleanupMode::Quarantine {
                *mode = CleanupMode::PermanentDelete;
            }
            let mut modes = Vec::new();
            if quarantine_enabled {
                modes.push((CleanupMode::Quarantine, tr("Quarantine (recommended)")));
            }
            modes.push((CleanupMode::PermanentDelete, tr("Permanent delete")));
            modes.push((CleanupMode::DryRun, tr("Dry run (preview only)")));
            ui.label(tr("Mode"));
            choice(
                ui,
                &format!("cleanup-mode-{suffix}"),
                mode,
                modes,
                &tr("Quarantine (recommended)"),
            );
        });
        let visible: Vec<ScanItem> = report
            .items
            .iter()
            .filter(|item| filter.matches(item))
            .cloned()
            .collect();
        let mut count = 0;
        let mut bytes = 0;
        for item in &visible {
            if selected.contains(&item.id) {
                count += 1;
                bytes += item.size.unwrap_or(0);
            }
        }
        let mut request: Option<(Vec<ScanItem>, CleanupMode)> = None;
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    !in_progress,
                    egui::Button::new(tr("Select high confidence")),
                )
                .clicked()
            {
                for item in &visible {
                    if item.confidence == Confidence::High {
                        selected.insert(item.id.clone());
                    }
                }
            }
            if ui
                .add_enabled(!in_progress, egui::Button::new(tr("Select all")))
                .clicked()
            {
                for item in &visible {
                    selected.insert(item.id.clone());
                }
            }
            if ui
                .add_enabled(
                    !in_progress && !selected.is_empty(),
                    egui::Button::new(tr("Deselect all")),
                )
                .clicked()
            {
                selected.clear();
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let response = ui.add_enabled(
                    count > 0 && !in_progress,
                    egui::Button::new(tr("Review and clean up")).fill(palette.accent),
                );
                if response.clicked() {
                    let items: Vec<ScanItem> = visible
                        .iter()
                        .filter(|item| selected.contains(&item.id))
                        .cloned()
                        .collect();
                    request = Some((items, *mode));
                } else {
                    response.on_disabled_hover_text(tr(
                        "Select at least one item; wait for running operations to finish",
                    ));
                }
                ui.label(
                    RichText::new(format!(
                        "{} {} · {} {}",
                        count,
                        tr("Selected"),
                        human_size(bytes),
                        tr("Total size")
                    ))
                    .color(palette.text),
                );
            });
        });
        if !quarantine_enabled {
            ui.label(
                RichText::new(tr("Quarantine is disabled in the settings: only permanent deletion is offered and medium-confidence items are never processed."))
                    .size(theme::FONT_SMALL)
                    .color(palette.warning),
            );
        }
        ui.add_space(6.0);
        let total = visible.len();
        let mut clicked: Option<String> = None;
        TableBuilder::new(ui)
            .id_salt(format!("leftovers-table-{suffix}"))
            .striped(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .sense(egui::Sense::click())
            .column(Column::exact(28.0))
            .column(Column::remainder().at_least(150.0))
            .column(Column::initial(230.0).at_least(130.0).clip(true))
            .column(Column::initial(96.0))
            .column(Column::initial(76.0))
            .column(Column::initial(64.0))
            .auto_shrink([false, false])
            .max_scroll_height(420.0)
            .header(CELL, |mut header| {
                header_texts(
                    &mut header,
                    &["", "Name", "Location", "Type", "Confidence", "Size"],
                )
            })
            .body(|body| {
                body.rows(24.0, total, |mut row| {
                    let index = row.index();
                    let item = &visible[index];
                    let is_detail = detail.as_deref() == Some(item.id.as_str());
                    row.set_selected(is_detail);
                    row.col(|ui| {
                        let mut checked = selected.contains(&item.id);
                        if check_cell(ui, &mut checked) {
                            if checked {
                                selected.insert(item.id.clone());
                            } else {
                                selected.remove(&item.id);
                            }
                        }
                    });
                    row.col(|ui| {
                        paint_icon(
                            ui,
                            Icon::kind(item.kind),
                            14.0,
                            palette.confidence(item.confidence),
                        );
                        ui.add(
                            egui::Label::new(RichText::new(&item.name).color(palette.text))
                                .selectable(false),
                        );
                        if item.may_contain_user_data {
                            ui.add(
                                egui::Label::new(
                                    RichText::new(tr("App data"))
                                        .size(theme::FONT_SMALL)
                                        .color(palette.info),
                                )
                                .selectable(false),
                            );
                        }
                    });
                    row.col(|ui| {
                        path_label(ui, &palette, &item.location);
                    });
                    row.col(|ui| {
                        ui.add(egui::Label::new(tr(item.kind.label())).selectable(false));
                    });
                    row.col(|ui| {
                        confidence_badge(ui, item.confidence, &palette);
                    });
                    row.col(|ui| {
                        ui.label(item.size.map(human_size).unwrap_or_default());
                    });
                    if row.response().clicked() {
                        clicked = Some(item.id.clone());
                    }
                });
            });
        if total == 0 {
            empty_state(
                ui,
                &palette,
                Icon::Scan,
                if report.items.is_empty() {
                    "No leftovers found"
                } else {
                    "No results"
                },
            );
        }
        if let Some(id) = clicked {
            *detail = Some(id);
        }
        ui.add_space(8.0);
        if let Some(item) = detail
            .as_ref()
            .and_then(|id| report.items.iter().find(|item| &item.id == id))
        {
            item_details(ui, &palette, item);
        }
        if let Some((items, mode)) = request {
            app.prepare_cleanup(items, mode, app_name, origin);
        }
    }
}

/// Evidence and reasons of one item.
pub fn item_details(ui: &mut egui::Ui, palette: &Palette, item: &ScanItem) {
    section_title(ui, palette, &tr("Details"));
    ui.horizontal_wrapped(|ui| {
        paint_icon(ui, Icon::kind(item.kind), 16.0, palette.text_dim);
        ui.add(egui::Label::new(RichText::new(&item.name).strong().color(palette.text)).selectable(false));
        confidence_badge(ui, item.confidence, palette);
        if item.ambiguous {
            let other = item.owner_hint.clone().unwrap_or_else(|| tr("another application"));
            ui.label(RichText::new(format!("{} {other}", tr("Shared with"))).size(theme::FONT_SMALL).color(palette.warning));
        }
        if item.may_contain_user_data {
            ui.label(RichText::new(tr("May hold personal data: never deleted permanently by the automatic recommendation.")).size(theme::FONT_SMALL).color(palette.info));
        }
    });
    egui::Grid::new("item-details")
        .num_columns(2)
        .spacing([16.0, 4.0])
        .show(ui, |ui| {
            kv(ui, palette, "Location", &item.location);
            kv(ui, palette, "Type", tr(item.kind.label()));
            if let Some(size) = item.size {
                kv(ui, palette, "Size", human_size(size));
            }
            if let Some(count) = item.details.file_count {
                kv(ui, palette, "Files", count.to_string());
            }
            if let Some(count) = item.details.dir_count {
                kv(ui, palette, "Folders", count.to_string());
            }
            if let Some(reference) = &item.registry {
                kv(ui, palette, "Registry", reference.full_path());
            }
            if let Some(owner) = &item.owner_hint {
                kv(ui, palette, "Owner", owner);
            }
        });
    ui.add_space(4.0);
    ui.label(RichText::new(tr("Evidence")).color(palette.text_dim));
    for evidence in &item.evidence {
        ui.horizontal(|ui| {
            paint_icon(ui, Icon::Check, 12.0, palette.success);
            ui.label(
                RichText::new(format!(
                    "{}: {}",
                    tr(evidence.signal.label()),
                    evidence.detail
                ))
                .color(palette.text),
            );
        });
    }
    if !item.reasons.is_empty() {
        ui.label(RichText::new(tr("Warnings")).color(palette.warning));
        for reason in &item.reasons {
            ui.label(RichText::new(reason).color(palette.text_dim));
        }
    }
}
