//! Design system: colours, typography, spacing and reusable visual tokens for the dark
//! (default) and light themes.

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
            background: Color32::from_rgb(0x14, 0x16, 0x1b),
            surface: Color32::from_rgb(0x1d, 0x21, 0x28),
            surface_alt: Color32::from_rgb(0x26, 0x2b, 0x34),
            border: Color32::from_rgb(0x33, 0x39, 0x45),
            text: Color32::from_rgb(0xe8, 0xea, 0xed),
            text_dim: Color32::from_rgb(0x9a, 0xa3, 0xaf),
            accent: Color32::from_rgb(0x3b, 0x82, 0xf6),
            accent_hover: Color32::from_rgb(0x60, 0xa5, 0xfa),
            accent_text: Color32::from_rgb(0x93, 0xc5, 0xfd),
            success: Color32::from_rgb(0x34, 0xd3, 0x99),
            warning: Color32::from_rgb(0xfb, 0xbf, 0x24),
            danger: Color32::from_rgb(0xf8, 0x71, 0x71),
            info: Color32::from_rgb(0x60, 0xa5, 0xfa),
            dark: true,
        }
    }

    pub fn light() -> Self {
        Palette {
            background: Color32::from_rgb(0xf3, 0xf4, 0xf6),
            surface: Color32::WHITE,
            surface_alt: Color32::from_rgb(0xe9, 0xec, 0xf1),
            border: Color32::from_rgb(0xd0, 0xd5, 0xdd),
            text: Color32::from_rgb(0x1f, 0x24, 0x2b),
            text_dim: Color32::from_rgb(0x5b, 0x64, 0x70),
            accent: Color32::from_rgb(0x25, 0x63, 0xeb),
            accent_hover: Color32::from_rgb(0x1d, 0x4e, 0xd8),
            accent_text: Color32::from_rgb(0x1e, 0x40, 0xaf),
            success: Color32::from_rgb(0x05, 0x96, 0x6e),
            warning: Color32::from_rgb(0xb4, 0x53, 0x09),
            danger: Color32::from_rgb(0xdc, 0x26, 0x26),
            info: Color32::from_rgb(0x25, 0x63, 0xeb),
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
pub const FONT_SMALL: f32 = 11.5;
pub const FONT_BODY: f32 = 13.5;
pub const FONT_BUTTON: f32 = 13.0;
pub const FONT_HEADING: f32 = 20.0;
pub const FONT_TITLE: f32 = 26.0;

/// Layout metrics in points.
pub const SIDEBAR_WIDTH: f32 = 208.0;
pub const HEADER_HEIGHT: f32 = 52.0;
pub const ITEM_SPACING: Vec2 = Vec2::new(8.0, 6.0);
pub const ROW_HEIGHT: f32 = 22.0;

/// Apply the complete theme to the context and select the theme preference
/// (dark, light or following the system).
pub fn apply(ctx: &egui::Context, preference: egui::ThemePreference) {
    let mut style = (*ctx.global_style()).clone();
    style.visuals = visuals(preference != egui::ThemePreference::Light);
    style.spacing = spacing();
    style.text_styles = text_styles();
    style.animation_time = 0.08;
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
    visuals.window_stroke = Stroke::new(1.0, p.border);
    visuals.window_corner_radius = CornerRadius::same(10);
    visuals.faint_bg_color = p.surface_alt;
    visuals.extreme_bg_color = if dark {
        Color32::from_rgb(0x10, 0x12, 0x16)
    } else {
        Color32::WHITE
    };
    visuals.override_text_color = Some(p.text);
    visuals.hyperlink_color = p.accent_text;
    visuals.warn_fg_color = p.warning;
    visuals.error_fg_color = p.danger;
    visuals.selection.bg_fill = p.accent.gamma_multiply(0.35);
    visuals.selection.stroke.color = p.accent_text;
    visuals.button_frame = true;
    let widgets = &mut visuals.widgets;
    for (set, factor) in [
        &mut widgets.inactive,
        &mut widgets.hovered,
        &mut widgets.active,
    ]
    .iter_mut()
    .zip([0.0f32, 1.0, 2.0])
    {
        set.weak_bg_fill = p.surface_alt;
        set.bg_fill = p.accent.gamma_multiply(0.75 + factor * 0.1);
        set.bg_stroke = Stroke::new(1.0, p.border);
        set.fg_stroke = Stroke::new(1.0, p.text);
    }
    widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    widgets.noninteractive.weak_bg_fill = p.surface;
    visuals
}

fn spacing() -> egui::style::Spacing {
    egui::style::Spacing {
        item_spacing: ITEM_SPACING,
        button_padding: Vec2::new(10.0, 5.0),
        indent: 18.0,
        interact_size: Vec2::new(28.0, 24.0),
        text_edit_width: 260.0,
        window_margin: Margin::same(14),
        tooltip_width: 360.0,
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
        (TextStyle::Monospace, FontId::monospace(12.5)),
        (
            TextStyle::Name("Title".into()),
            FontId::proportional(FONT_TITLE),
        ),
        (TextStyle::Name("Card".into()), FontId::proportional(30.0)),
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
        let visuals = visuals(true);
        assert_eq!(visuals.panel_fill, dark.background);
        assert_eq!(visuals.override_text_color, Some(dark.text));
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
