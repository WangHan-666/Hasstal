//! Reusable widgets: navigation, icons, cards, badges, status pills, search, empty states,
//! confirmation dialogs and toasts.

use egui::{Align2, Color32, CornerRadius, Pos2, Rect, Shape, Stroke, Vec2};

use super::theme::Palette;
use super::tr;

/// Vector icons drawn with primitives (crisp at any DPI, no external assets).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Icon {
    Dashboard,
    Apps,
    Uninstall,
    Scan,
    Components,
    Quarantine,
    History,
    Settings,
    About,
    Search,
    Refresh,
    Folder,
    Trash,
    Restore,
    Shield,
    Warning,
    Check,
    Server,
    Task,
    Startup,
    Registry,
    File,
    Link,
}

impl Icon {
    /// Build the icon's shapes centred in `rect` with the given colour.
    pub fn shapes(self, rect: Rect, color: Color32) -> Vec<Shape> {
        let stroke = Stroke::new(1.6, color);
        let thin = Stroke::new(1.2, color);
        let c = rect.center();
        let s = rect.width().min(rect.height()) / 2.0;
        let p = |dx: f32, dy: f32| Pos2::new(c.x + dx * s, c.y + dy * s);
        let line = |a: Pos2, b: Pos2| Shape::line(vec![a, b], stroke);
        let mut shapes = Vec::new();
        match self {
            Icon::Dashboard => {
                for (x, y) in [(-0.55, -0.55), (0.15, -0.55), (-0.55, 0.15), (0.15, 0.15)] {
                    shapes.push(Shape::rect_stroke(
                        Rect::from_min_size(p(x, y), Vec2::splat(s * 0.4)),
                        CornerRadius::same(2),
                        stroke,
                        egui::StrokeKind::Middle,
                    ));
                }
            }
            Icon::Apps => {
                for (x, y) in [(-0.5, -0.5), (0.1, -0.5), (-0.5, 0.1), (0.1, 0.1)] {
                    shapes.push(Shape::rect_filled(
                        Rect::from_min_size(p(x, y), Vec2::splat(s * 0.4)),
                        CornerRadius::same(3),
                        color,
                    ));
                }
            }
            Icon::Uninstall | Icon::Trash => {
                shapes.push(line(p(-0.6, -0.45), p(0.6, -0.45)));
                shapes.push(line(p(-0.25, -0.7), p(0.25, -0.7)));
                shapes.push(Shape::rect_stroke(
                    Rect::from_min_max(p(-0.45, -0.45), p(0.45, 0.7)),
                    CornerRadius::same(3),
                    stroke,
                    egui::StrokeKind::Middle,
                ));
                for x in [-0.15, 0.15] {
                    shapes.push(line(p(x, -0.2), p(x, 0.45)));
                }
            }
            Icon::Scan => {
                shapes.push(Shape::circle_stroke(p(-0.15, -0.15), s * 0.5, stroke));
                shapes.push(line(p(0.2, 0.2), p(0.65, 0.65)));
                shapes.push(Shape::circle_filled(p(0.45, -0.45), s * 0.1, color));
            }
            Icon::Components => {
                shapes.push(Shape::rect_stroke(
                    Rect::from_min_max(p(-0.6, -0.6), p(0.6, 0.6)),
                    CornerRadius::same(4),
                    stroke,
                    egui::StrokeKind::Middle,
                ));
                shapes.push(line(p(-0.6, 0.0), p(0.6, 0.0)));
                shapes.push(line(p(0.0, -0.6), p(0.0, 0.0)));
            }
            Icon::Quarantine => {
                shapes.push(Shape::rect_stroke(
                    Rect::from_min_max(p(-0.6, -0.3), p(0.6, 0.65)),
                    CornerRadius::same(3),
                    stroke,
                    egui::StrokeKind::Middle,
                ));
                shapes.push(Shape::rect_stroke(
                    Rect::from_min_max(p(-0.7, -0.65), p(0.7, -0.3)),
                    CornerRadius::same(3),
                    stroke,
                    egui::StrokeKind::Middle,
                ));
                shapes.push(line(p(-0.15, 0.05), p(0.15, 0.05)));
            }
            Icon::History => {
                shapes.push(Shape::circle_stroke(c, s * 0.7, stroke));
                shapes.push(line(c, p(0.0, -0.4)));
                shapes.push(line(c, p(0.35, 0.1)));
            }
            Icon::Settings => {
                shapes.push(Shape::circle_stroke(c, s * 0.35, stroke));
                for i in 0..8 {
                    let angle = i as f32 * std::f32::consts::TAU / 8.0;
                    let (dx, dy) = (angle.sin(), angle.cos());
                    shapes.push(line(
                        Pos2::new(c.x + dx * s * 0.5, c.y + dy * s * 0.5),
                        Pos2::new(c.x + dx * s * 0.75, c.y + dy * s * 0.75),
                    ));
                }
            }
            Icon::About => {
                shapes.push(Shape::circle_stroke(c, s * 0.7, stroke));
                shapes.push(Shape::circle_filled(p(0.0, -0.35), s * 0.1, color));
                shapes.push(line(p(0.0, -0.1), p(0.0, 0.4)));
            }
            Icon::Search => {
                shapes.push(Shape::circle_stroke(p(-0.15, -0.15), s * 0.5, stroke));
                shapes.push(line(p(0.2, 0.2), p(0.65, 0.65)));
            }
            Icon::Refresh => {
                shapes.push(Shape::circle_stroke(c, s * 0.6, thin));
                shapes.push(line(p(0.3, -0.75), p(0.75, -0.45)));
                shapes.push(line(p(0.75, -0.45), p(0.35, -0.1)));
            }
            Icon::Folder => {
                shapes.push(Shape::rect_stroke(
                    Rect::from_min_max(p(-0.65, -0.45), p(0.65, 0.5)),
                    CornerRadius::same(3),
                    stroke,
                    egui::StrokeKind::Middle,
                ));
                shapes.push(line(p(-0.65, -0.2), p(0.65, -0.2)));
            }
            Icon::Restore => {
                shapes.push(line(p(-0.6, -0.1), p(0.5, -0.1)));
                shapes.push(line(p(0.5, -0.1), p(0.15, -0.5)));
                shapes.push(line(p(0.5, -0.1), p(0.15, 0.3)));
                shapes.push(Shape::rect_stroke(
                    Rect::from_min_max(p(-0.5, -0.6), p(0.5, 0.6)),
                    CornerRadius::same(3),
                    thin,
                    egui::StrokeKind::Middle,
                ));
            }
            Icon::Shield => {
                let top = p(0.0, -0.7);
                let left = p(-0.55, -0.35);
                let right = p(0.55, -0.35);
                let bottom = p(0.0, 0.7);
                shapes.push(Shape::line(vec![top, left], stroke));
                shapes.push(Shape::line(vec![left, bottom], stroke));
                shapes.push(Shape::line(vec![bottom, right], stroke));
                shapes.push(Shape::line(vec![right, top], stroke));
                shapes.push(line(p(-0.2, 0.0), p(-0.05, 0.2)));
                shapes.push(line(p(-0.05, 0.2), p(0.25, -0.25)));
            }
            Icon::Warning => {
                shapes.push(Shape::line(vec![p(0.0, -0.7), p(0.7, 0.6)], stroke));
                shapes.push(Shape::line(vec![p(0.7, 0.6), p(-0.7, 0.6)], stroke));
                shapes.push(Shape::line(vec![p(-0.7, 0.6), p(0.0, -0.7)], stroke));
                shapes.push(line(p(0.0, -0.2), p(0.0, 0.2)));
                shapes.push(Shape::circle_filled(p(0.0, 0.42), s * 0.06, color));
            }
            Icon::Check => {
                shapes.push(line(p(-0.5, 0.0), p(-0.15, 0.4)));
                shapes.push(line(p(-0.15, 0.4), p(0.55, -0.4)));
            }
            Icon::Server => {
                shapes.push(Shape::rect_stroke(
                    Rect::from_min_max(p(-0.65, -0.6), p(0.65, -0.05)),
                    CornerRadius::same(3),
                    stroke,
                    egui::StrokeKind::Middle,
                ));
                shapes.push(Shape::rect_stroke(
                    Rect::from_min_max(p(-0.65, 0.15), p(0.65, 0.65)),
                    CornerRadius::same(3),
                    stroke,
                    egui::StrokeKind::Middle,
                ));
                shapes.push(Shape::circle_filled(p(-0.4, -0.33), s * 0.07, color));
                shapes.push(Shape::circle_filled(p(-0.4, 0.4), s * 0.07, color));
            }
            Icon::Task => {
                shapes.push(Shape::rect_stroke(
                    Rect::from_min_max(p(-0.55, -0.65), p(0.55, 0.65)),
                    CornerRadius::same(3),
                    stroke,
                    egui::StrokeKind::Middle,
                ));
                shapes.push(line(p(-0.25, -0.2), p(0.25, -0.2)));
                shapes.push(line(p(-0.25, 0.1), p(0.25, 0.1)));
                shapes.push(line(p(-0.25, 0.4), p(0.05, 0.4)));
            }
            Icon::Startup => {
                shapes.push(Shape::circle_stroke(c, s * 0.3, thin));
                shapes.push(line(p(0.0, -0.7), p(0.0, -0.45)));
                shapes.push(line(p(0.0, 0.45), p(0.0, 0.7)));
                shapes.push(line(p(-0.7, 0.0), p(-0.45, 0.0)));
                shapes.push(line(p(0.45, 0.0), p(0.7, 0.0)));
            }
            Icon::Registry => {
                shapes.push(Shape::rect_stroke(
                    Rect::from_min_max(p(-0.6, -0.6), p(0.6, 0.6)),
                    CornerRadius::same(3),
                    stroke,
                    egui::StrokeKind::Middle,
                ));
                shapes.push(line(p(-0.6, -0.2), p(0.6, -0.2)));
                shapes.push(line(p(-0.6, 0.2), p(0.6, 0.2)));
            }
            Icon::File => {
                shapes.push(Shape::rect_stroke(
                    Rect::from_min_max(p(-0.45, -0.65), p(0.45, 0.65)),
                    CornerRadius::same(2),
                    stroke,
                    egui::StrokeKind::Middle,
                ));
                shapes.push(line(p(-0.2, -0.25), p(0.2, -0.25)));
                shapes.push(line(p(-0.2, 0.05), p(0.2, 0.05)));
            }
            Icon::Link => {
                shapes.push(Shape::circle_stroke(p(-0.3, 0.0), s * 0.3, stroke));
                shapes.push(Shape::circle_stroke(p(0.3, 0.0), s * 0.3, stroke));
            }
        }
        shapes
    }

    /// Draw the icon centred in `rect` with the given colour.
    pub fn paint(self, ui: &egui::Ui, rect: Rect, color: Color32) {
        let painter = ui.painter().clone();
        painter.add(egui::Shape::Vec(self.shapes(rect, color)));
    }

    pub fn kind(kind: crate::models::scan_result::ComponentKind) -> Icon {
        use crate::models::scan_result::ComponentKind;
        match kind {
            ComponentKind::File => Icon::File,
            ComponentKind::Directory => Icon::Folder,
            ComponentKind::RegistryKey | ComponentKind::RegistryValue => Icon::Registry,
            ComponentKind::Service => Icon::Server,
            ComponentKind::ScheduledTask => Icon::Task,
            ComponentKind::StartupEntry => Icon::Startup,
        }
    }
}

/// Allocate a square and paint an icon into it (the allocation happens before the paint
/// call, so no two borrows of `ui` overlap).
pub fn paint_icon(ui: &mut egui::Ui, icon: Icon, size: f32, color: Color32) {
    let rect = ui
        .allocate_exact_size(Vec2::splat(size), egui::Sense::hover())
        .0;
    icon.paint(ui, rect, color);
}

/// Draw an icon in a square of `size` points and return the response.
pub fn icon(ui: &mut egui::Ui, icon: Icon, size: f32, color: Color32) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    icon.paint(ui, rect, color);
    response
}

/// A square button with an icon and a tooltip.
pub fn icon_button(ui: &mut egui::Ui, icon: Icon, tooltip: &str, color: Color32) -> egui::Response {
    let response = ui.add(
        egui::Button::new("")
            .frame(false)
            .sense(egui::Sense::click()),
    );
    let rect = response.rect;
    let hover_color = if response.hovered() {
        color.gamma_multiply(1.2)
    } else {
        color
    };
    icon.paint(ui, rect.shrink2(Vec2::splat(6.0)), hover_color);
    response.on_hover_text(tr(tooltip))
}

/// Coloured, rounded badge with short text.
pub fn badge(ui: &mut egui::Ui, text: &str, color: Color32, text_color: Color32) -> egui::Response {
    let galley = ui.painter().layout_no_wrap(
        text.to_string(),
        egui::FontId::proportional(super::theme::FONT_SMALL),
        text_color,
    );
    let size = galley.size() + Vec2::new(14.0, 6.0);
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(4), color.gamma_multiply(0.16));
    painter.galley(rect.center() - galley.size() / 2.0, galley, text_color);
    response
}

pub fn confidence_badge(
    ui: &mut egui::Ui,
    confidence: crate::models::scan_result::Confidence,
    palette: &Palette,
) -> egui::Response {
    let color = palette.confidence(confidence);
    badge(ui, &tr(confidence.label()), color, color)
}

/// A card with a title and custom content.
pub fn card<R>(
    ui: &mut egui::Ui,
    palette: &Palette,
    title: &str,
    add: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    let frame = egui::Frame::new()
        .fill(palette.surface)
        .stroke(super::theme::hairline(palette))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(egui::Margin::same(16));
    frame
        .show(ui, |ui| {
            if !title.is_empty() {
                ui.label(
                    egui::RichText::new(tr(title))
                        .strong()
                        .size(super::theme::FONT_BODY + 1.0)
                        .color(palette.text),
                );
                ui.add_space(8.0);
            }
            add(ui)
        })
        .inner
}

/// A metric tile: big number with a caption.
pub fn metric(ui: &mut egui::Ui, palette: &Palette, value: &str, caption: &str) {
    let frame = egui::Frame::new()
        .fill(palette.surface)
        .stroke(super::theme::hairline(palette))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(egui::Margin::symmetric(18, 14));
    frame.show(ui, |ui| {
        ui.set_min_height(64.0);
        ui.vertical(|ui| {
            ui.label(
                egui::RichText::new(value)
                    .size(26.0)
                    .strong()
                    .color(palette.text),
            );
            ui.label(
                egui::RichText::new(tr(caption))
                    .size(super::theme::FONT_SMALL)
                    .color(palette.text_dim),
            );
        });
    });
}

/// Search field with a leading icon.
pub fn search_field(ui: &mut egui::Ui, text: &mut String, palette: &Palette) -> egui::Response {
    let frame = egui::Frame::new()
        .fill(palette.surface_alt)
        .corner_radius(CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(10, 4));
    let response = frame.show(ui, |ui| {
        ui.horizontal(|ui| {
            icon(ui, Icon::Search, 15.0, palette.text_dim);
            let response = ui.add(
                egui::TextEdit::singleline(text)
                    .desired_width(240.0)
                    .frame(egui::Frame::NONE)
                    .hint_text(tr("Search")),
            );
            if !text.is_empty() && ui.small_button("✖").on_hover_text(tr("Clear")).clicked() {
                text.clear();
            }
            response
        })
    });
    response.inner.inner
}

/// Centered message with an icon when there is nothing to show.
pub fn empty_state(ui: &mut egui::Ui, palette: &Palette, icon_kind: Icon, message: &str) {
    ui.add_space(28.0);
    ui.vertical_centered(|ui| {
        let rect = ui
            .allocate_exact_size(Vec2::splat(64.0), egui::Sense::hover())
            .0;
        let painter = ui.painter();
        painter.rect_filled(
            rect,
            CornerRadius::same(32),
            palette.accent.gamma_multiply(0.1),
        );
        icon_kind.paint(ui, rect.shrink(18.0), palette.text_dim);
        ui.add_space(12.0);
        ui.label(
            egui::RichText::new(tr(message))
                .size(super::theme::FONT_BODY + 1.0)
                .color(palette.text_dim),
        );
    });
    ui.add_space(28.0);
}

/// Section heading inside a page.
pub fn section_title(ui: &mut egui::Ui, palette: &Palette, text: &str) {
    ui.add_space(10.0);
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::new(3.0, 16.0), egui::Sense::hover());
        ui.painter()
            .rect_filled(rect, CornerRadius::same(2), palette.accent);
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new(tr(text))
                .size(16.0)
                .strong()
                .color(palette.text),
        );
    });
    ui.add_space(4.0);
}

/// Key/value row.
pub fn kv(ui: &mut egui::Ui, palette: &Palette, key: &str, value: impl Into<String>) {
    ui.horizontal(|ui| {
        ui.add(
            egui::Label::new(egui::RichText::new(tr(key)).color(palette.text_dim))
                .selectable(false),
        );
        ui.label(egui::RichText::new(value.into()).color(palette.text));
    });
    // Every caller sits in a grid: one pair per line, not one endless row.
    ui.end_row();
}

/// Warning banner.
pub fn banner(ui: &mut egui::Ui, palette: &Palette, kind: Icon, color: Color32, text: &str) {
    let frame = egui::Frame::new()
        .fill(color.gamma_multiply(0.12))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.3)))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(14, 10));
    frame.show(ui, |ui| {
        ui.horizontal(|ui| {
            icon(ui, kind, 18.0, color);
            ui.label(egui::RichText::new(text).color(palette.text));
        });
    });
}

/// Static text that can be selected and copied.
pub fn selectable_text(ui: &mut egui::Ui, palette: &Palette, text: &str) {
    ui.add(
        egui::Label::new(
            egui::RichText::new(text)
                .monospace()
                .size(super::theme::FONT_SMALL)
                .color(palette.text),
        )
        .selectable(true),
    );
}

/// Wrap long monospace paths to the available width.
pub fn path_label(ui: &mut egui::Ui, palette: &Palette, text: &str) {
    ui.add(
        egui::Label::new(
            egui::RichText::new(text)
                .monospace()
                .size(super::theme::FONT_SMALL)
                .color(palette.text),
        )
        .selectable(true)
        .wrap(),
    );
}

/// Centered headline used by `empty_state` style pages.
pub fn centered_text(painter: &egui::Painter, rect: Rect, text: &str, color: Color32, size: f32) {
    let galley = painter.layout_no_wrap(text.to_string(), egui::FontId::proportional(size), color);
    painter.galley(rect.center() - galley.size() / 2.0, galley, color);
}

/// Allocate a full-width, fixed-height strip (used for progress bars in headers).
pub fn progress_strip(ui: &mut egui::Ui, fraction: f32, color: Color32) {
    let (rect, _) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 5.0), egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, CornerRadius::same(3), color.gamma_multiply(0.18));
    painter.rect_filled(
        Rect::from_min_max(
            rect.min,
            Pos2::new(
                rect.min.x + rect.width() * fraction.clamp(0.0, 1.0),
                rect.max.y,
            ),
        ),
        CornerRadius::same(3),
        color,
    );
}

/// Draw text aligned to the right edge of `rect`.
pub fn right_aligned(painter: &egui::Painter, rect: Rect, text: &str, color: Color32, size: f32) {
    let galley = painter.layout_no_wrap(text.to_string(), egui::FontId::proportional(size), color);
    painter.galley(
        Pos2::new(
            rect.max.x - galley.size().x,
            rect.center().y - galley.size().y / 2.0,
        ),
        galley,
        color,
    );
}

/// Align helper for centered labels in tables.
pub fn centered_label(ui: &mut egui::Ui, text: &str, color: Color32) {
    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
        ui.add(egui::Label::new(egui::RichText::new(text).color(color)).selectable(false));
    });
}

/// Draw a checkbox-like toggle (checkbox with a label).
pub fn labeled_checkbox(ui: &mut egui::Ui, checked: &mut bool, label: &str) -> egui::Response {
    ui.checkbox(checked, tr(label))
}

/// Used by callers that want `Align2` without importing egui's enum directly.
pub fn align_center() -> Align2 {
    Align2::CENTER_CENTER
}

/// Colour for the outcome of a recorded operation.
pub fn status_color(palette: &Palette, status: crate::models::history::OperationStatus) -> Color32 {
    use crate::models::history::OperationStatus as S;
    match status {
        S::Success => palette.success,
        S::Partial => palette.warning,
        S::Failed => palette.danger,
        S::Cancelled => palette.text_dim,
    }
}

/// Badge with the label of an operation status.
pub fn status_badge(
    ui: &mut egui::Ui,
    palette: &Palette,
    status: crate::models::history::OperationStatus,
) -> egui::Response {
    let color = status_color(palette, status);
    badge(ui, &tr(status.label()), color, color)
}

/// Primary button with a coloured fill.
pub fn primary_button(ui: &mut egui::Ui, text: &str, color: Color32) -> egui::Response {
    // Black or white text, whichever reads better on the fill.
    let luma = (299 * color.r() as u32 + 587 * color.g() as u32 + 114 * color.b() as u32) / 1000;
    let ink = if luma > 140 {
        Color32::BLACK
    } else {
        Color32::WHITE
    };
    ui.add(egui::Button::new(egui::RichText::new(tr(text)).strong().color(ink)).fill(color))
}

/// Drop-down over `(value, label)` options; unknown current values are shown by their label
/// when one matches, otherwise as `fallback`.
pub fn choice<T: Clone + PartialEq>(
    ui: &mut egui::Ui,
    id_salt: &str,
    current: &mut T,
    options: Vec<(T, String)>,
    fallback: &str,
) {
    let selected = options
        .iter()
        .find(|(value, _)| value == current)
        .map(|(_, label)| label.clone())
        .unwrap_or_else(|| fallback.to_string());
    egui::ComboBox::from_id_salt(id_salt)
        .selected_text(selected)
        .show_ui(ui, |ui| {
            for (value, label) in options {
                if ui.selectable_value(current, value, label).clicked() {
                    ui.close();
                }
            }
        });
}

/// A labelled row: bold name, dim description, control on the right.
pub fn setting_row(
    ui: &mut egui::Ui,
    palette: &Palette,
    label: &str,
    description: &str,
    control: impl FnOnce(&mut egui::Ui),
) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(egui::RichText::new(tr(label)).color(palette.text));
            if !description.is_empty() {
                ui.label(
                    egui::RichText::new(description)
                        .size(super::theme::FONT_SMALL)
                        .color(palette.text_dim),
                );
            }
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), control);
    });
}

/// Horizontal tab bar; returns `true` when the selection changed.
pub fn tabs(ui: &mut egui::Ui, palette: &Palette, labels: &[&str], selected: &mut usize) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        for (index, label) in labels.iter().enumerate() {
            let active = index == *selected;
            let response = ui.add(
                egui::Button::new(egui::RichText::new(tr(label)).color(if active {
                    palette.text
                } else {
                    palette.text_dim
                }))
                .frame(false),
            );
            if active {
                let rect = response.rect;
                let bar = Rect::from_min_size(
                    Pos2::new(rect.left(), rect.bottom() + 1.0),
                    Vec2::new(rect.width(), 2.5),
                );
                ui.painter()
                    .rect_filled(bar, CornerRadius::same(2), palette.accent);
            }
            if response.clicked() && index != *selected {
                *selected = index;
                changed = true;
            }
        }
    });
    changed
}

/// Icon representing a recorded operation.
pub fn operation_icon(kind: crate::models::history::OperationKind) -> Icon {
    use crate::models::history::OperationKind as K;
    match kind {
        K::Uninstall => Icon::Uninstall,
        K::Cleanup => Icon::Trash,
        K::Restore => Icon::Restore,
        K::Purge => Icon::Trash,
        K::ComponentChange => Icon::Components,
        K::Scan => Icon::Scan,
    }
}

/// Draw a check box column cell; returns `true` when toggled.
pub fn check_cell(ui: &mut egui::Ui, checked: &mut bool) -> bool {
    ui.add(egui::Checkbox::without_text(checked)).clicked()
}

/// Key/value pair inside a grid with the key in dim colour.
pub fn grid_row(ui: &mut egui::Ui, palette: &Palette, key: &str, value: impl Into<String>) {
    ui.label(egui::RichText::new(tr(key)).color(palette.text_dim));
    ui.label(egui::RichText::new(value.into()).color(palette.text));
    ui.end_row();
}

/// Two side-by-side cards; `ratio` is the share of the first column (0.0-1.0).
pub fn two_columns<R>(
    ui: &mut egui::Ui,
    ratio: f32,
    left: impl FnOnce(&mut egui::Ui) -> R,
    right: impl FnOnce(&mut egui::Ui),
) -> R {
    let width = ui.available_width();
    let gap = ui.spacing().item_spacing.x;
    let left_width = (width - gap) * ratio.clamp(0.2, 0.8);
    let result = ui.horizontal_top(|ui| {
        ui.set_max_width(left_width);
        let value = left(ui);
        ui.set_max_width(width - left_width - gap);
        right(ui);
        value
    });
    result.inner
}

/// Fill a table header row with translated, bold column titles.
#[macro_export]
macro_rules! table_header {
    ($header:ident, [$($text:literal),* $(,)?]) => {
        for text in [$($text),*] {
            $header.col(|ui| {
                ui.strong(egui::RichText::new($crate::ui::tr(text)));
            });
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::i18n;

    #[test]
    fn icons_map_from_kinds() {
        use crate::models::scan_result::ComponentKind;
        assert_eq!(Icon::kind(ComponentKind::Service), Icon::Server);
        assert_eq!(Icon::kind(ComponentKind::Directory), Icon::Folder);
        assert_eq!(Icon::kind(ComponentKind::RegistryValue), Icon::Registry);
        assert!(Icon::Settings != Icon::About);
        assert_eq!(align_center(), Align2::CENTER_CENTER);
        assert_eq!(tr("Uninstall"), "Uninstall");
        let _ = i18n::is_chinese();
        let _ = Color32::WHITE;
    }

    #[test]
    fn statuses_and_operations_map_to_visuals() {
        use crate::models::history::{OperationKind, OperationStatus};
        let palette = Palette::dark();
        assert_eq!(
            status_color(&palette, OperationStatus::Success),
            palette.success
        );
        assert_eq!(
            status_color(&palette, OperationStatus::Partial),
            palette.warning
        );
        assert_eq!(
            status_color(&palette, OperationStatus::Failed),
            palette.danger
        );
        assert_eq!(
            status_color(&palette, OperationStatus::Cancelled),
            palette.text_dim
        );
        assert_eq!(operation_icon(OperationKind::Uninstall), Icon::Uninstall);
        assert_eq!(operation_icon(OperationKind::Restore), Icon::Restore);
        assert_eq!(operation_icon(OperationKind::Scan), Icon::Scan);
        assert_eq!(
            operation_icon(OperationKind::ComponentChange),
            Icon::Components
        );
    }
}
