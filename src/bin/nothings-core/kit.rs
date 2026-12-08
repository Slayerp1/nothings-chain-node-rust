//! Look and feel, the same system as the explorer site: black or white carries the window,
//! colour is kept for actions, data and state; Geist and Geist Mono; small, square controls.

use eframe::egui::{self, Align2, Color32, CornerRadius, FontFamily, FontId, Pos2, Rect, Response, RichText, Sense, Shape, Stroke, StrokeKind, Vec2};
use std::collections::VecDeque;
use std::sync::Arc;

/// The colours of one theme.
#[derive(Clone, Copy)]
pub struct Pal {
    pub bg: Color32,
    pub panel: Color32,
    pub raise: Color32,
    pub line: Color32,
    pub line2: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub green: Color32,
    pub orange: Color32,
    pub pink: Color32,
    pub yellow: Color32,
    /// Text on a filled colour button.
    pub on: Color32,
}

pub const DARK: Pal = Pal {
    bg: Color32::from_rgb(0, 0, 0),
    panel: Color32::from_rgb(7, 7, 7),
    raise: Color32::from_rgb(17, 17, 17),
    line: Color32::from_rgb(31, 31, 31),
    line2: Color32::from_rgb(51, 51, 51),
    text: Color32::from_rgb(237, 237, 237),
    muted: Color32::from_rgb(133, 133, 133),
    green: Color32::from_rgb(0, 226, 138),
    orange: Color32::from_rgb(255, 145, 20),
    pink: Color32::from_rgb(255, 61, 127),
    yellow: Color32::from_rgb(255, 208, 0),
    on: Color32::from_rgb(0, 0, 0),
};

pub const LIGHT: Pal = Pal {
    bg: Color32::from_rgb(255, 255, 255),
    panel: Color32::from_rgb(255, 255, 255),
    raise: Color32::from_rgb(245, 245, 245),
    line: Color32::from_rgb(228, 228, 228),
    line2: Color32::from_rgb(207, 207, 207),
    text: Color32::from_rgb(10, 10, 10),
    muted: Color32::from_rgb(107, 107, 107),
    green: Color32::from_rgb(0, 145, 90),
    orange: Color32::from_rgb(216, 106, 0),
    pink: Color32::from_rgb(214, 32, 95),
    yellow: Color32::from_rgb(156, 122, 0),
    on: Color32::from_rgb(255, 255, 255),
};

/// The palette the window is drawn in right now.
pub fn pal(ui: &egui::Ui) -> Pal {
    if ui.visuals().dark_mode { DARK } else { LIGHT }
}

const SANS_STRONG: &str = "sans-strong";
const MONO_STRONG: &str = "mono-strong";

/// Geist and Geist Mono are bundled (SIL OFL, `assets/fonts`); system fonts fill in what they
/// lack, such as Cyrillic in Geist Mono.
pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let mut add = |name: &str, bytes: Vec<u8>| {
        fonts.font_data.insert(name.into(), Arc::new(egui::FontData::from_owned(bytes)));
    };
    add("geist", include_bytes!("../../../assets/fonts/Geist-Regular.ttf").to_vec());
    add("geist-semibold", include_bytes!("../../../assets/fonts/Geist-SemiBold.ttf").to_vec());
    add("geist-mono", include_bytes!("../../../assets/fonts/GeistMono-Regular.ttf").to_vec());
    add("geist-mono-medium", include_bytes!("../../../assets/fonts/GeistMono-Medium.ttf").to_vec());
    let system = |list: &[&str]| list.iter().find_map(|p| std::fs::read(p).ok());
    let sans_fallback = system(&[r"C:\Windows\Fonts\segoeui.ttf", "/System/Library/Fonts/Supplemental/Arial.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"]);
    let mono_fallback = system(&[r"C:\Windows\Fonts\CascadiaMono.ttf", r"C:\Windows\Fonts\consola.ttf", "/System/Library/Fonts/Menlo.ttc", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"]);
    if let Some(b) = sans_fallback {
        add("sans-fallback", b);
    }
    if let Some(b) = mono_fallback {
        add("mono-fallback", b);
    }
    let have = |n: &str, fonts: &egui::FontDefinitions| fonts.font_data.contains_key(n);
    let family = |first: &str, fallback: &str, fonts: &egui::FontDefinitions| {
        let mut list = vec![first.to_string()];
        if have(fallback, fonts) {
            list.push(fallback.into());
        }
        list
    };
    let sans = family("geist", "sans-fallback", &fonts);
    let sans_strong = family("geist-semibold", "sans-fallback", &fonts);
    let mono = family("geist-mono", "mono-fallback", &fonts);
    let mono_strong = family("geist-mono-medium", "mono-fallback", &fonts);
    // egui's own fonts stay at the end of each list (emoji and symbols).
    for (fam, mut list) in [(FontFamily::Proportional, sans), (FontFamily::Monospace, mono)] {
        let rest = fonts.families.remove(&fam).unwrap_or_default();
        list.extend(rest);
        fonts.families.insert(fam, list);
    }
    let symbols = fonts.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    for (name, mut list) in [(SANS_STRONG, sans_strong), (MONO_STRONG, mono_strong)] {
        list.extend(symbols.iter().filter(|f| !list.contains(f)).cloned().collect::<Vec<_>>());
        fonts.families.insert(FontFamily::Name(name.into()), list);
    }
    ctx.set_fonts(fonts);
}

pub fn install_theme(ctx: &egui::Context, dark: bool) {
    let p = if dark { DARK } else { LIGHT };
    let mut v = if dark { egui::Visuals::dark() } else { egui::Visuals::light() };
    v.panel_fill = p.bg;
    v.window_fill = p.panel;
    v.extreme_bg_color = p.panel; // text fields
    v.faint_bg_color = p.raise;
    v.override_text_color = Some(p.text);
    v.window_corner_radius = CornerRadius::same(4);
    v.window_stroke = Stroke::new(1.0, p.line);
    v.selection.bg_fill = p.green.gamma_multiply(0.35);
    v.selection.stroke = Stroke::new(1.0, p.green);
    v.hyperlink_color = p.green;
    v.text_cursor.stroke = Stroke::new(1.5, p.green);
    for w in [&mut v.widgets.noninteractive, &mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active, &mut v.widgets.open] {
        w.corner_radius = CornerRadius::same(3);
        w.expansion = 0.0;
    }
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.line);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.inactive.bg_fill = p.raise;
    v.widgets.inactive.weak_bg_fill = p.raise;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, p.line2);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.hovered.bg_fill = p.raise;
    v.widgets.hovered.weak_bg_fill = p.raise;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, p.text);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.active.bg_fill = p.green;
    v.widgets.active.weak_bg_fill = p.green;
    v.widgets.active.bg_stroke = Stroke::new(1.0, p.green);
    v.widgets.active.fg_stroke = Stroke::new(1.0, p.on);
    ctx.set_visuals(v);
    ctx.all_styles_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8.0, 8.0);
        s.spacing.button_padding = egui::vec2(10.0, 5.0);
        s.spacing.interact_size.y = 26.0;
        s.spacing.scroll.bar_width = 5.0;
        s.text_styles.insert(egui::TextStyle::Body, FontId::proportional(13.0));
        s.text_styles.insert(egui::TextStyle::Button, FontId::monospace(11.0));
        s.text_styles.insert(egui::TextStyle::Heading, FontId::new(15.0, FontFamily::Name(MONO_STRONG.into())));
        s.text_styles.insert(egui::TextStyle::Small, FontId::proportional(11.0));
        s.text_styles.insert(egui::TextStyle::Monospace, FontId::monospace(12.0));
    });
}

// ───────────── text ─────────────

pub fn mono(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).family(FontFamily::Monospace).size(size)
}

/// Monospace, medium weight: numbers and headings.
pub fn mono_strong(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).family(FontFamily::Name(MONO_STRONG.into())).size(size)
}

pub fn sans_strong(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).family(FontFamily::Name(SANS_STRONG.into())).size(size)
}

/// The small uppercase label of the site.
pub fn caps(ui: &egui::Ui, text: &str) -> RichText {
    mono(text.to_uppercase(), 10.5).extra_letter_spacing(0.9).color(pal(ui).muted)
}

pub fn muted(ui: &egui::Ui, text: impl Into<String>) -> RichText {
    RichText::new(text).color(pal(ui).muted)
}

// ───────────── controls ─────────────

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Plain,
    Green,
    Orange,
    Pink,
}

/// A small square button with an uppercase mono label. Green is filled; the others are outlined.
pub fn btn(ui: &mut egui::Ui, text: &str, tone: Tone, enabled: bool) -> Response {
    btn_sized(ui, text, tone, enabled, 0.0)
}

/// Like `btn`, at least `min_width` wide (for buttons that share a row).
pub fn btn_sized(ui: &mut egui::Ui, text: &str, tone: Tone, enabled: bool, min_width: f32) -> Response {
    let p = pal(ui);
    let h = touch_height(ui);
    let font = FontId::new(11.0, FontFamily::Name(MONO_STRONG.into()));
    let label = text.to_uppercase();
    let galley = ui.painter().layout_no_wrap(label.clone(), font.clone(), p.text);
    let size = egui::vec2((galley.size().x + 20.0 + label.chars().count() as f32 * 0.55).max(min_width), h);
    let (rect, resp) = ui.allocate_exact_size(size, if enabled { Sense::click() } else { Sense::hover() });
    let (fill, stroke, color) = match tone {
        Tone::Green => (p.green, p.green, p.on),
        Tone::Orange => (Color32::TRANSPARENT, p.orange, p.orange),
        Tone::Pink => (Color32::TRANSPARENT, p.pink, p.pink),
        Tone::Plain => (Color32::TRANSPARENT, p.line2, p.text),
    };
    let hovered = enabled && resp.hovered();
    let (fill, color) = match (tone, hovered) {
        (Tone::Orange | Tone::Pink, true) => (stroke, p.on),
        _ => (fill, color),
    };
    let stroke = if hovered && tone == Tone::Plain { p.text } else { stroke };
    let alpha = if enabled { 1.0 } else { 0.35 };
    ui.painter().rect_filled(rect, 3.0, fill.gamma_multiply(alpha));
    ui.painter().rect_stroke(rect, 3.0, Stroke::new(1.0, stroke.gamma_multiply(alpha)), StrokeKind::Inside);
    ui.painter().text(rect.center(), Align2::CENTER_CENTER, label, font, color.gamma_multiply(alpha));
    if enabled { resp.on_hover_cursor(egui::CursorIcon::PointingHand) } else { resp }
}

/// Bigger targets when the window is phone-narrow.
pub fn touch_height(ui: &egui::Ui) -> f32 {
    if ui.ctx().content_rect().width() < 560.0 { 34.0 } else { 26.0 }
}

/// A row of options in one bordered strip; the chosen one is filled green. True when it changed.
pub fn seg<T: PartialEq + Copy>(ui: &mut egui::Ui, value: &mut T, options: &[(T, &str, bool)]) -> bool {
    let p = pal(ui);
    let h = touch_height(ui) - 2.0;
    let font = FontId::monospace(10.5);
    let widths: Vec<f32> = options.iter().map(|(_, l, _)| ui.painter().layout_no_wrap(l.to_uppercase(), font.clone(), p.text).size().x + 20.0).collect();
    let (rect, _) = ui.allocate_exact_size(egui::vec2(widths.iter().sum::<f32>(), h), Sense::hover());
    ui.painter().rect_stroke(rect, 3.0, Stroke::new(1.0, p.line2), StrokeKind::Inside);
    let mut x = rect.left();
    let mut changed = false;
    for (i, ((opt, label, enabled), w)) in options.iter().zip(widths).enumerate() {
        let cell = Rect::from_min_size(Pos2::new(x, rect.top()), egui::vec2(w, h));
        let resp = ui.interact(cell, ui.scope_id().with(("seg", label)), if *enabled { Sense::click() } else { Sense::hover() });
        let on = *value == *opt;
        if on {
            ui.painter().rect_filled(cell.shrink(1.0), 2.0, p.green);
        } else if resp.hovered() && *enabled {
            ui.painter().rect_filled(cell.shrink(1.0), 2.0, p.raise);
        }
        if i > 0 {
            ui.painter().line_segment([cell.left_top(), cell.left_bottom()], Stroke::new(1.0, p.line2));
        }
        let color = if on {
            p.on
        } else if *enabled {
            p.muted
        } else {
            p.muted.gamma_multiply(0.4)
        };
        ui.painter().text(cell.center(), Align2::CENTER_CENTER, label.to_uppercase(), font.clone(), color);
        if resp.clicked() && !on {
            *value = *opt;
            changed = true;
        }
        x += w;
    }
    changed
}

/// A small outlined uppercase label in one colour.
pub fn tag(ui: &mut egui::Ui, text: &str, color: Color32) {
    let font = FontId::new(9.5, FontFamily::Name(MONO_STRONG.into()));
    let galley = ui.painter().layout_no_wrap(text.to_uppercase(), font, color);
    let (rect, _) = ui.allocate_exact_size(galley.size() + egui::vec2(10.0, 4.0), Sense::hover());
    ui.painter().rect_stroke(rect, 2.0, Stroke::new(1.0, color), StrokeKind::Inside);
    ui.painter().galley(rect.min + egui::vec2(5.0, 2.0), galley, color);
}

pub fn dot(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(9.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 3.5, color);
}

/// A single-line text field in the site's style (the visuals do most of it).
pub fn field(ui: &mut egui::Ui, text: &mut String, width: f32, hint: &str) -> Response {
    let h = touch_height(ui);
    ui.add(egui::TextEdit::singleline(text).desired_width(width).margin(egui::Margin::symmetric(9, ((h - 15.0) / 2.0) as i8)).font(FontId::monospace(12.0)).hint_text(hint))
}

// ───────────── panels ─────────────

/// A bordered panel with an optional heading row (caps title on the left, controls on the right).
pub fn panel<R>(ui: &mut egui::Ui, title: Option<&str>, actions: impl FnOnce(&mut egui::Ui), body: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let p = pal(ui);
    egui::Frame::new()
        .fill(p.panel)
        .stroke(Stroke::new(1.0, p.line))
        .corner_radius(CornerRadius::same(4))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.0;
            if let Some(title) = title {
                egui::Frame::new().inner_margin(egui::Margin::symmetric(10, 4)).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.set_min_height(26.0);
                        ui.label(caps(ui, title));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            actions(ui);
                        });
                    });
                });
                hline(ui);
            }
            ui.spacing_mut().item_spacing.y = 8.0;
            body(ui)
        })
        .inner
}

/// Padding inside a panel.
pub fn pad<R>(ui: &mut egui::Ui, body: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::new().inner_margin(egui::Margin::symmetric(10, 9)).show(ui, body).inner
}

pub fn hline(ui: &mut egui::Ui) {
    let p = pal(ui);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), Sense::hover());
    ui.painter().line_segment([rect.left_center(), rect.right_center()], Stroke::new(1.0, p.line));
}

/// Figures in one bordered strip, split evenly: `(label, value, colour)`.
pub fn stats(ui: &mut egui::Ui, items: &[(&str, String, Color32)]) {
    let p = pal(ui);
    let n = items.len().max(1) as f32;
    let w = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(egui::vec2(w, 44.0), Sense::hover());
    ui.painter().rect_stroke(rect, 4.0, Stroke::new(1.0, p.line), StrokeKind::Inside);
    for (i, (label, value, color)) in items.iter().enumerate() {
        let x = rect.left() + w * i as f32 / n;
        if i > 0 {
            ui.painter().line_segment([Pos2::new(x, rect.top()), Pos2::new(x, rect.bottom())], Stroke::new(1.0, p.line));
        }
        ui.painter().text(Pos2::new(x + 10.0, rect.top() + 8.0), Align2::LEFT_TOP, label.to_uppercase(), FontId::monospace(9.5), p.muted);
        ui.painter().text(Pos2::new(x + 10.0, rect.bottom() - 7.0), Align2::LEFT_BOTTOM, value, FontId::new(14.0, FontFamily::Name(MONO_STRONG.into())), *color);
    }
}

// ───────────── tables ─────────────

/// One column: header, share of the width, right-aligned or not.
pub struct Col<'a> {
    pub head: &'a str,
    pub share: f32,
    pub right: bool,
}

pub fn col(head: &str, share: f32, right: bool) -> Col<'_> {
    Col { head, share, right }
}

/// A plain table: caps header, 30-pixel rows, hairlines between rows. Cells are rich text.
pub fn table(ui: &mut egui::Ui, cols: &[Col<'_>], rows: Vec<Vec<RichText>>) {
    let p = pal(ui);
    let w = ui.available_width();
    let total: f32 = cols.iter().map(|c| c.share).sum();
    let xs: Vec<(f32, f32)> = cols
        .iter()
        .scan(0.0, |acc, c| {
            let start = *acc;
            *acc += w * c.share / total;
            Some((start, *acc))
        })
        .collect();
    let row = |ui: &mut egui::Ui, h: f32, cells: Vec<RichText>, head: bool| {
        let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, h), Sense::hover());
        if resp.hovered() && !head {
            ui.painter().rect_filled(rect, 0.0, p.raise);
        }
        for ((c, (x0, x1)), cell) in cols.iter().zip(&xs).zip(cells) {
            let cell_rect = Rect::from_min_max(Pos2::new(rect.left() + x0 + 10.0, rect.top()), Pos2::new(rect.left() + x1 - 10.0, rect.bottom()));
            let mut child = ui.new_child(egui::UiBuilder::new().max_rect(cell_rect).layout(if c.right {
                egui::Layout::right_to_left(egui::Align::Center)
            } else {
                egui::Layout::left_to_right(egui::Align::Center)
            }));
            child.add(egui::Label::new(cell).truncate());
        }
        ui.painter().line_segment([rect.left_bottom(), rect.right_bottom()], Stroke::new(1.0, p.line));
    };
    ui.spacing_mut().item_spacing.y = 0.0;
    let heads = cols.iter().map(|c| mono(c.head.to_uppercase(), 9.5).extra_letter_spacing(0.9).color(p.muted)).collect();
    row(ui, 26.0, heads, true);
    for cells in rows {
        row(ui, 30.0, cells, false);
    }
}

// ───────────── charts ─────────────

fn chart_box(ui: &mut egui::Ui, height: f32) -> Rect {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), height), Sense::hover());
    rect
}

/// A filled line over `capacity` slots; the newest point at the right edge.
pub fn area(ui: &mut egui::Ui, data: &VecDeque<f32>, capacity: usize, color: Color32, height: f32) {
    let rect = chart_box(ui, height);
    if data.len() < 2 {
        return;
    }
    let max = data.iter().copied().fold(1e-9f32, f32::max) * 1.12;
    let step = rect.width() / (capacity.max(2) as f32 - 1.0);
    let off = (capacity.saturating_sub(data.len())) as f32 * step;
    let pts: Vec<Pos2> = data.iter().enumerate().map(|(i, v)| Pos2::new(rect.left() + off + i as f32 * step, rect.bottom() - (rect.height() - 2.0) * v / max)).collect();
    for w in pts.windows(2) {
        ui.painter().add(Shape::convex_polygon(vec![w[0], w[1], Pos2::new(w[1].x, rect.bottom()), Pos2::new(w[0].x, rect.bottom())], color.gamma_multiply(0.14), Stroke::NONE));
    }
    ui.painter().add(Shape::line(pts, Stroke::new(1.5, color)));
}

/// One bar per value, evenly across the width.
pub fn bars(ui: &mut egui::Ui, data: &[f32], color: Color32, height: f32) {
    let rect = chart_box(ui, height);
    if data.is_empty() {
        return;
    }
    let max = data.iter().copied().fold(1e-9f32, f32::max) * 1.05;
    let slot = rect.width() / data.len() as f32;
    for (i, v) in data.iter().enumerate() {
        let h = (rect.height() * v / max).max(1.0);
        let r = Rect::from_min_size(Pos2::new(rect.left() + i as f32 * slot + slot * 0.15, rect.bottom() - h), egui::vec2(slot * 0.7, h));
        ui.painter().rect_filled(r, 0.0, color);
    }
}

/// A QR code for `text`, black on white whatever the theme, `px` wide.
pub fn qr(ui: &mut egui::Ui, text: &str, px: f32) {
    let Ok(code) = qrcode::QrCode::new(text.as_bytes()) else { return };
    let n = code.width();
    let quiet = 2.0;
    let cell = px / (n as f32 + 2.0 * quiet);
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(px), Sense::hover());
    ui.painter().rect_filled(rect, 4.0, Color32::WHITE);
    for (i, c) in code.to_colors().into_iter().enumerate() {
        if c == qrcode::Color::Dark {
            let (x, y) = ((i % n) as f32, (i / n) as f32);
            let min = rect.min + egui::vec2((x + quiet) * cell, (y + quiet) * cell);
            ui.painter().rect_filled(Rect::from_min_size(min, Vec2::splat(cell + 0.5)), 0.0, Color32::BLACK);
        }
    }
}
