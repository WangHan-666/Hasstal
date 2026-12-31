//! Design system: colours, typography, spacing and reusable visual tokens for the dark
//! (default) and light themes.
//!
//! The look is flat and calm: deep neutral surfaces, hairline borders, one violet accent,
//! rounded controls and generous spacing. Widgets get their look from the widget styles
//! below, so pages and components only need the palette.

use egui::{Color32, CornerRadius, Margin, Stroke, Vec2};

/// Semantic palette of one theme.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Palette {
    pub background: Color32,
    pub surface: Color32,
    pub surface_alt: Color32,
    pub border: Color32,
    pub text: Color32,
    pub text_dim: Color32,
    pub accent: Color32,
    pub accent_hover: Color32,
    pub accent_text: Color32,
    pub success: Color32,
    pub warning: Color32,
    pub danger: Color32,
    pub info: Color32,
    pub dark: bool,
}

impl Palette {
    pub fn dark() -> Self {
        Palette {
            background: Color32::from_rgb(0x20, 0x20, 0x20),
            surface: Color32::from_rgb(0x2b, 0x2b, 0x2b),
            surface_alt: Color32::from_rgb(0x35, 0x35, 0x35),
            border: Color32::from_rgb(0x45, 0x45, 0x45),
            text: Color32::from_rgb(0xf2, 0xf2, 0xf2),
            text_dim: Color32::from_rgb(0xab, 0xab, 0xab),
            accent: Color32::from_rgb(0x0f, 0x6c, 0xbd),
            accent_hover: Color32::from_rgb(0x28, 0x86, 0xde),
            accent_text: Color32::from_rgb(0x6c, 0xb8, 0xf6),
            success: Color32::from_rgb(0x6c, 0xcb, 0x5f),
            warning: Color32::from_rgb(0xf2, 0xc6, 0x61),
            danger: Color32::from_rgb(0xff, 0x8a, 0x80),
            info: Color32::from_rgb(0x6c, 0xb8, 0xf6),
            dark: true,
        }
    }

    pub fn light() -> Self {
        Palette {
            background: Color32::from_rgb(0xf3, 0xf3, 0xf3),
            surface: Color32::from_rgb(0xff, 0xff, 0xff),
            surface_alt: Color32::from_rgb(0xe9, 0xe9, 0xe9),
            border: Color32::from_rgb(0xd1, 0xd1, 0xd1),
            text: Color32::from_rgb(0x1a, 0x1a, 0x1a),
            text_dim: Color32::from_rgb(0x5c, 0x5c, 0x5c),
            accent: Color32::from_rgb(0x0f, 0x6c, 0xbd),
            accent_hover: Color32::from_rgb(0x0c, 0x59, 0x99),
            accent_text: Color32::from_rgb(0x0c, 0x59, 0x99),
            success: Color32::from_rgb(0x0f, 0x7b, 0x3f),
            warning: Color32::from_rgb(0x8a, 0x53, 0x00),
            danger: Color32::from_rgb(0xc4, 0x2b, 0x1c),
            info: Color32::from_rgb(0x0c, 0x59, 0x99),
            dark: false,
        }
    }

    pub fn for_dark(dark: bool) -> Self {
        if dark {
            Self::dark()
        } else {
            Self::light()
        }
    }

    /// Colour for a confidence level.
    pub fn confidence(&self, confidence: crate::models::scan_result::Confidence) -> Color32 {
        use crate::models::scan_result::Confidence;
        match confidence {
            Confidence::High => self.success,
            Confidence::Medium => self.warning,
            Confidence::Low => self.text_dim,
        }
    }
}

/// Typography sizes (points).
pub const FONT_SMALL: f32 = 12.0;
pub const FONT_BODY: f32 = 14.0;
pub const FONT_BUTTON: f32 = 13.5;
pub const FONT_HEADING: f32 = 19.0;
pub const FONT_TITLE: f32 = 24.0;

/// Layout metrics in points.
pub const ITEM_SPACING: Vec2 = Vec2::new(10.0, 8.0);
pub const ROW_HEIGHT: f32 = 26.0;
pub const STATUS_HEIGHT: f32 = 26.0;

/// Hairline used for card borders and separators (half-strength border colour).
pub fn hairline(palette: &Palette) -> Stroke {
    Stroke::new(1.0, palette.border.gamma_multiply(0.6))
}

/// Use the Windows UI font, with a Chinese fallback. A missing file is skipped and the
/// built-in egui fonts stay in use.
pub fn install_fonts(ctx: &egui::Context) {
    let dir = std::env::var_os("SystemRoot")
        .map(std::path::PathBuf::from)
        .unwrap_or_default()
        .join("Fonts");
    let mut fonts = egui::FontDefinitions::default();
    for (file, first) in [("segoeui.ttf", true), ("msyh.ttc", false)] {
        let Ok(bytes) = std::fs::read(dir.join(file)) else {
            continue;
        };
        fonts
            .font_data
            .insert(file.to_string(), egui::FontData::from_owned(bytes).into());
        for family in fonts.families.values_mut() {
            let at = if first { 0 } else { family.len() };
            family.insert(at, file.to_string());
        }
    }
    ctx.set_fonts(fonts);
}

/// Apply the complete theme to the context and select the theme preference
/// (dark, light or following the system).
pub fn apply(ctx: &egui::Context, preference: egui::ThemePreference) {
    let mut style = (*ctx.global_style()).clone();
    style.visuals = visuals(preference != egui::ThemePreference::Light);
    style.spacing = spacing();
    style.text_styles = text_styles();
    style.animation_time = 0.12;
    style.always_scroll_the_only_direction = false;
    style.scroll_animation = egui::style::ScrollAnimation::none();
    // egui keeps one style per theme plus a global override; all three carry the palette
    // so that the look does not depend on how a widget resolves its style.
    ctx.all_styles_mut(|theme_style| *theme_style = style.clone());
    ctx.set_global_style(style);
    ctx.set_theme(preference);
}

fn visuals(dark: bool) -> egui::Visuals {
    let p = Palette::for_dark(dark);
    let mut visuals = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    visuals.panel_fill = p.background;
    visuals.window_fill = p.surface;
    visuals.window_stroke = hairline(&p);
    visuals.window_corner_radius = CornerRadius::same(8);
    visuals.faint_bg_color = p.surface_alt;
    visuals.extreme_bg_color = if dark {
        Color32::from_rgb(0x1a, 0x1a, 0x1a)
    } else {
        Color32::WHITE
    };
    visuals.override_text_color = Some(p.text);
    visuals.hyperlink_color = p.accent_text;
    visuals.warn_fg_color = p.warning;
    visuals.error_fg_color = p.danger;
    visuals.selection.bg_fill = p.accent.gamma_multiply(0.3);
    visuals.selection.stroke.color = p.accent_text;
    visuals.button_frame = true;
    let widgets = &mut visuals.widgets;
    for set in [
        &mut widgets.inactive,
        &mut widgets.hovered,
        &mut widgets.active,
    ] {
        set.corner_radius = CornerRadius::same(4);
        set.fg_stroke = Stroke::new(1.0, p.text);
        set.bg_stroke = Stroke::NONE;
    }
    // Flat controls: the fill carries the state, strokes stay off.
    widgets.inactive.weak_bg_fill = p.surface_alt;
    widgets.inactive.bg_fill = p.surface_alt;
    widgets.hovered.weak_bg_fill = p.border.gamma_multiply(0.45);
    widgets.hovered.bg_fill = p.border.gamma_multiply(0.45);
    widgets.hovered.bg_stroke = Stroke::new(1.0, p.accent.gamma_multiply(0.45));
    widgets.active.weak_bg_fill = p.accent.gamma_multiply(0.3);
    widgets.active.bg_fill = p.accent.gamma_multiply(0.7);
    widgets.active.bg_stroke = Stroke::new(1.0, p.accent);
    widgets.noninteractive.bg_stroke = hairline(&p);
    widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text_dim);
    widgets.noninteractive.weak_bg_fill = p.surface;
    widgets.noninteractive.corner_radius = CornerRadius::same(4);
    visuals
}

fn spacing() -> egui::style::Spacing {
    egui::style::Spacing {
        item_spacing: ITEM_SPACING,
        button_padding: Vec2::new(12.0, 6.0),
        indent: 20.0,
        interact_size: Vec2::new(32.0, 26.0),
        text_edit_width: 280.0,
        window_margin: Margin::same(16),
        icon_width: 18.0,
        tooltip_width: 380.0,
        ..Default::default()
    }
}

fn text_styles() -> std::collections::BTreeMap<egui::TextStyle, egui::FontId> {
    use egui::{FontId, TextStyle};
    [
        (TextStyle::Small, FontId::proportional(FONT_SMALL)),
        (TextStyle::Body, FontId::proportional(FONT_BODY)),
        (TextStyle::Button, FontId::proportional(FONT_BUTTON)),
        (TextStyle::Heading, FontId::proportional(FONT_HEADING)),
        (TextStyle::Monospace, FontId::monospace(13.0)),
        (
            TextStyle::Name("Title".into()),
            FontId::proportional(FONT_TITLE),
        ),
        (TextStyle::Name("Card".into()), FontId::proportional(28.0)),
    ]
    .into_iter()
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn palettes_and_text_styles_are_defined() {
        let dark = Palette::dark();
        let light = Palette::light();
        assert!(dark.dark && !light.dark);
        assert_ne!(dark.background, light.background);
        assert_eq!(Palette::for_dark(true), dark);
        assert!(dark.confidence(crate::models::scan_result::Confidence::High) == dark.success);
        assert!(light.confidence(crate::models::scan_result::Confidence::Medium) == light.warning);
        let styles = text_styles();
        assert!(styles.contains_key(&egui::TextStyle::Body));
        assert!(styles[&egui::TextStyle::Heading].size == FONT_HEADING);
        let spacing = spacing();
        assert_eq!(spacing.item_spacing, ITEM_SPACING);
        assert!(spacing.icon_width >= 16.0, "roomy checkbox and combo icons");
        let dark_visuals = visuals(true);
        assert_eq!(dark_visuals.panel_fill, dark.background);
        assert_eq!(dark_visuals.override_text_color, Some(dark.text));
        assert_eq!(
            dark_visuals.widgets.inactive.bg_stroke,
            Stroke::NONE,
            "inactive controls stay flat"
        );
        assert_eq!(
            dark_visuals.widgets.hovered.bg_stroke.color,
            dark.accent.gamma_multiply(0.45),
            "hover is announced by a soft accent hairline"
        );
        let light_visuals = visuals(false);
        assert_eq!(light_visuals.panel_fill, light.background);
        assert_eq!(light_visuals.override_text_color, Some(light.text));
        assert_eq!(hairline(&dark).width, 1.0);
    }

    #[test]
    fn apply_sets_the_theme_preference() {
        let ctx = egui::Context::default();
        apply(&ctx, egui::ThemePreference::Dark);
        assert_eq!(ctx.theme(), egui::Theme::Dark);
        assert_eq!(
            ctx.style_of(egui::Theme::Dark).visuals.panel_fill,
            Palette::dark().background
        );
        apply(&ctx, egui::ThemePreference::Light);
        assert_eq!(ctx.theme(), egui::Theme::Light);
        assert_eq!(
            ctx.style_of(egui::Theme::Light).visuals.panel_fill,
            Palette::light().background
        );
        assert_eq!(
            ctx.style_of(egui::Theme::Dark).visuals.panel_fill,
            Palette::light().background,
            "both themes carry the same palette"
        );
        assert_eq!(
            ctx.global_style().text_styles[&egui::TextStyle::Button].size,
            FONT_BUTTON
        );
    }
}
