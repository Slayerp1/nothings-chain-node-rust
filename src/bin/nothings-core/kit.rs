//! Look and feel, the same system as the explorer site: black or white carries the window,
//! colour is kept for actions, data and state; Geist for words, Geist Mono for figures.
//!
//! Type scale 12 / 14 / 16 / 20 / 28 px; spacing on a 4 px grid (4, 8, 12, 16, 24, 32);
//! labels in sentence case. One filled button per place: the thing to do next.

use crate::icons::{self as ic, Icon};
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
const ICONS: &str = "icons";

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
    add("lucide", include_bytes!("../../../assets/fonts/lucide.ttf").to_vec());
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
    fonts.families.insert(FontFamily::Name(ICONS.into()), vec!["lucide".into()]);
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
        s.spacing.button_padding = egui::vec2(12.0, 6.0);
        s.spacing.interact_size.y = 32.0;
        s.spacing.scroll.bar_width = 6.0;
        s.text_styles.insert(egui::TextStyle::Body, FontId::proportional(14.0));
        s.text_styles.insert(egui::TextStyle::Button, FontId::proportional(13.0));
        s.text_styles.insert(egui::TextStyle::Heading, FontId::new(20.0, FontFamily::Name(SANS_STRONG.into())));
        s.text_styles.insert(egui::TextStyle::Small, FontId::proportional(12.0));
        s.text_styles.insert(egui::TextStyle::Monospace, FontId::monospace(12.5));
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

/// A field or column label: small, muted, in sentence case.
pub fn caps(ui: &egui::Ui, text: &str) -> RichText {
    RichText::new(text).size(12.5).color(pal(ui).muted)
}

pub fn muted(ui: &egui::Ui, text: impl Into<String>) -> RichText {
    RichText::new(text).color(pal(ui).muted)
}

// ───────────── icons ─────────────

/// Paint `icon` centred in `rect`.
pub fn paint_icon(ui: &egui::Ui, rect: Rect, icon: Icon, size: f32, color: Color32) {
    let galley = ui.painter().layout_no_wrap(icon.0.to_string(), FontId::new(size, FontFamily::Name(ICONS.into())), color);
    // The glyph fills the em box; centre that box, not the line with its gaps.
    let pos = rect.center() - galley.size() / 2.0;
    ui.painter().galley(pos, galley, color);
}

/// An icon on its own, `size` px square.
pub fn icon(ui: &mut egui::Ui, icon: Icon, size: f32, color: Color32) -> Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    paint_icon(ui, rect, icon, size, color);
    resp
}

/// An empty state: a large muted icon over a line of text.
pub fn empty(ui: &mut egui::Ui, icon_: Icon, text: &str) {
    let p = pal(ui);
    ui.vertical_centered(|ui| {
        ui.add_space(8.0);
        icon(ui, icon_, 28.0, p.muted);
        ui.add_space(4.0);
        ui.add(egui::Label::new(RichText::new(text).color(p.muted).size(13.0)).wrap());
        ui.add_space(4.0);
    });
}

/// The icon that goes with a label, for buttons, tabs and panel titles in either language.
/// Matched on how the label starts, most specific first.
pub fn icon_for(label: &str) -> Option<Icon> {
    const RULES: &[(&[&str], Icon)] = &[
        (&["✕"], ic::X),
        (&["your addresses", "ваши адреса"], ic::LIST),
        (&["your key for contracts", "ваш ключ"], ic::KEY_ROUND),
        (&["your recovery phrase", "ваша фраза", "restore", "восстанов", "i have a phrase", "у меня есть фраза", "set a password", "установить пароль", "change", "сменить"], ic::KEY_ROUND),
        (&["remove password", "снять пароль", "unlock", "unban", "разблок"], ic::LOCK_OPEN),
        (&["set password"], ic::KEY_ROUND),
        (&["banned", "заблокированные"], ic::BAN),
        (&["lock", "заблок"], ic::LOCK),
        (&["review payment", "проверить платёж"], ic::FILE_CHECK),
        (&["payment details", "детали платежа"], ic::RECEIPT),
        (&["payment to sign", "платёж для подписи", "prepare and sign", "подготовить и подписать", "sign with my key", "подписать моим ключом"], ic::PEN_LINE),
        (&["combine signatures", "объединить подписи"], ic::MERGE),
        (&["confirm", "подтверд", "send", "отправ"], ic::SEND),
        (&["receive", "получить", "show my address", "показать мой адрес", "address", "адрес", "qr"], ic::QR_CODE),
        (&["copy", "копир"], ic::COPY),
        (&["save file", "сохранить файл", "save…", "в файл"], ic::DOWNLOAD),
        (&["save", "сохран"], ic::SAVE),
        (&["from a file", "из файла"], ic::FOLDER_OPEN),
        (&["open the release page", "открыть страницу"], ic::EXTERNAL_LINK),
        (&["attach", "прикреп"], ic::PAPERCLIP),
        (&["close", "закрыть", "cancel", "отмена"], ic::X),
        (&["really remove", "точно убрать", "remove", "убрать", "clear", "очист"], ic::TRASH_2),
        (&["create a new wallet", "создать кошелёк", "wallet", "кошелёк"], ic::WALLET),
        (&["add", "добав", "new contract", "новый контракт", "create", "создать"], ic::PLUS),
        (&["connect", "подключ"], ic::PLUG),
        (&["start mining", "начать майнинг", "mining", "майнинг", "miner", "майнер"], ic::PICKAXE),
        (&["start the chain again", "начать цепочку заново", "try again", "повторить"], ic::ROTATE_CCW),
        (&["switch and restart", "переключить", "check now", "проверить сейчас", "updates", "обновления"], ic::REFRESH_CW),
        (&["show the 24 words", "показать 24 слова"], ic::EYE),
        (&["hide", "скрыть"], ic::EYE_OFF),
        (&["continue", "продолжить"], ic::ARROW_RIGHT),
        (&["back", "назад"], ic::ARROW_LEFT),
        (&["skip this version", "пропустить версию"], ic::SKIP_FORWARD),
        (&["yes, check", "да, проверять"], ic::CHECK),
        (&["rename", "имя"], ic::PENCIL),
        (&["spend", "потратить", "spends from", "списание с"], ic::COINS),
        (&["activity", "операции"], ic::ACTIVITY),
        (&["appearance", "внешний вид"], ic::SUN),
        (&["data", "данные"], ic::HARD_DRIVE),
        (&["getting started", "с чего начать"], ic::SPARKLES),
        (&["how to begin", "как начать", "what is inside", "что внутри"], ic::BOX),
        (&["hashrate", "хешрейт"], ic::GAUGE),
        (&["latest blocks", "последние блоки"], ic::BLOCKS),
        (&["network", "сеть"], ic::GLOBE),
        (&["node log", "журнал", "log"], ic::SCROLL_TEXT),
        (&["reachability", "доступность"], ic::RADIO_TOWER),
        (&["security", "безопасность", "how it is protected", "как это защищено"], ic::SHIELD),
        (&["something went wrong", "что-то пошло не так", "that is not a valid", "это не корректная"], ic::CIRCLE_ALERT),
        (&["startup", "запуск"], ic::POWER),
        (&["this machine", "этот компьютер"], ic::MONITOR),
        (&["contracts", "контракты", "add a partner", "добавить контракт"], ic::FILE_SIGNATURE),
        (&["peers", "пиры"], ic::USERS),
        (&["node", "узел"], ic::HOUSE),
        (&["settings", "настройки"], ic::SETTINGS),
        (&["notifications", "уведомления"], ic::BELL),
        (&["start", "старт"], ic::PLAY),
        (&["stop", "стоп"], ic::SQUARE),
    ];
    let l = label.trim().to_lowercase();
    RULES.iter().find(|(keys, _)| keys.iter().any(|k| l.starts_with(k))).map(|(_, i)| *i)
}

// ───────────── controls ─────────────

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Plain,
    Green,
    Orange,
    Pink,
}

/// A button with a sentence-case label. Green is filled (the next step); the others are outlined.
pub fn btn(ui: &mut egui::Ui, text: &str, tone: Tone, enabled: bool) -> Response {
    btn_sized(ui, text, tone, enabled, 0.0)
}

/// Like `btn`, at least `min_width` wide (for buttons that share a row). The icon comes from
/// the label (`icon_for`).
pub fn btn_sized(ui: &mut egui::Ui, text: &str, tone: Tone, enabled: bool, min_width: f32) -> Response {
    btn_with(ui, icon_for(text), text, tone, enabled, min_width)
}

/// A button with a chosen icon (or none). A label of just "✕" shows the icon alone.
pub fn btn_with(ui: &mut egui::Ui, icon_: Option<Icon>, text: &str, tone: Tone, enabled: bool, min_width: f32) -> Response {
    const ICON: f32 = 15.0;
    const GAP: f32 = 6.0;
    let p = pal(ui);
    let h = touch_height(ui);
    let font = FontId::new(13.0, FontFamily::Name(SANS_STRONG.into()));
    let label = if text == "✕" && icon_.is_some() { String::new() } else { text.to_string() };
    let galley = ui.painter().layout_no_wrap(label.clone(), font.clone(), p.text);
    let lead = match (icon_.is_some(), label.is_empty()) {
        (true, true) => ICON,
        (true, false) => ICON + GAP,
        _ => 0.0,
    };
    let pad = if label.is_empty() { h - ICON } else { 28.0 };
    let size = egui::vec2((galley.size().x + lead + pad).max(min_width), h);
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
    ui.painter().rect_filled(rect, 5.0, fill.gamma_multiply(alpha));
    ui.painter().rect_stroke(rect, 5.0, Stroke::new(1.0, stroke.gamma_multiply(alpha)), StrokeKind::Inside);
    if resp.has_focus() {
        ui.painter().rect_stroke(rect.expand(2.0), 7.0, Stroke::new(1.5, p.green), StrokeKind::Outside);
    }
    let color = color.gamma_multiply(alpha);
    let content = galley.size().x + lead;
    let left = rect.center().x - content / 2.0;
    if let Some(i) = icon_ {
        paint_icon(ui, Rect::from_center_size(Pos2::new(left + ICON / 2.0, rect.center().y), Vec2::splat(ICON)), i, ICON, color);
    }
    if !label.is_empty() {
        ui.painter().text(Pos2::new(left + lead, rect.center().y), Align2::LEFT_CENTER, label, font, color);
    }
    if enabled { resp.on_hover_cursor(egui::CursorIcon::PointingHand) } else { resp }
}

/// Bigger targets when the window is phone-narrow.
pub fn touch_height(ui: &egui::Ui) -> f32 {
    if ui.ctx().content_rect().width() < 560.0 { 40.0 } else { 32.0 }
}

/// A row of options in one bordered strip; the chosen one is filled green. True when it changed.
pub fn seg<T: PartialEq + Copy>(ui: &mut egui::Ui, value: &mut T, options: &[(T, &str, bool)]) -> bool {
    let p = pal(ui);
    let h = touch_height(ui) - 2.0;
    let font = FontId::proportional(13.0);
    let widths: Vec<f32> = options.iter().map(|(_, l, _)| ui.painter().layout_no_wrap(l.to_string(), font.clone(), p.text).size().x + 24.0).collect();
    let (rect, _) = ui.allocate_exact_size(egui::vec2(widths.iter().sum::<f32>(), h), Sense::hover());
    ui.painter().rect_stroke(rect, 5.0, Stroke::new(1.0, p.line2), StrokeKind::Inside);
    let mut x = rect.left();
    let mut changed = false;
    for ((opt, label, enabled), w) in options.iter().zip(widths) {
        let cell = Rect::from_min_size(Pos2::new(x, rect.top()), egui::vec2(w, h));
        let resp = ui.interact(cell, ui.scope_id().with(("seg", label)), if *enabled { Sense::click() } else { Sense::hover() });
        let on = *value == *opt;
        if on {
            ui.painter().rect_filled(cell.shrink(2.0), 4.0, p.green);
        } else if resp.hovered() && *enabled {
            ui.painter().rect_filled(cell.shrink(2.0), 4.0, p.raise);
        }
        let color = if on {
            p.on
        } else if *enabled {
            p.muted
        } else {
            p.muted.gamma_multiply(0.4)
        };
        ui.painter().text(cell.center(), Align2::CENTER_CENTER, label.to_string(), font.clone(), color);
        if resp.clicked() && !on {
            *value = *opt;
            changed = true;
        }
        x += w;
    }
    changed
}

/// A small outlined label in one colour (a state, a network).
pub fn tag(ui: &mut egui::Ui, text: &str, color: Color32) {
    let font = FontId::new(12.0, FontFamily::Name(SANS_STRONG.into()));
    let galley = ui.painter().layout_no_wrap(text.to_string(), font, color);
    let (rect, _) = ui.allocate_exact_size(galley.size() + egui::vec2(16.0, 6.0), Sense::hover());
    ui.painter().rect_filled(rect, 10.0, color.gamma_multiply(0.12));
    ui.painter().galley(rect.min + egui::vec2(8.0, 3.0), galley, color);
}

pub fn dot(ui: &mut egui::Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(9.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 3.5, color);
}

/// A single-line text field in the site's style (the visuals do most of it).
pub fn field(ui: &mut egui::Ui, text: &mut String, width: f32, hint: &str) -> Response {
    let h = touch_height(ui);
    ui.add(egui::TextEdit::singleline(text).desired_width(width).margin(egui::Margin::symmetric(10, ((h - 16.0) / 2.0) as i8)).font(FontId::monospace(13.0)).hint_text(hint))
}

// ───────────── panels ─────────────

/// A bordered panel with an optional heading row (title on the left, controls on the right).
pub fn panel<R>(ui: &mut egui::Ui, title: Option<&str>, actions: impl FnOnce(&mut egui::Ui), body: impl FnOnce(&mut egui::Ui) -> R) -> R {
    let p = pal(ui);
    egui::Frame::new()
        .fill(p.panel)
        .stroke(Stroke::new(1.0, p.line))
        .corner_radius(CornerRadius::same(8))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.0;
            if let Some(title) = title {
                egui::Frame::new().inner_margin(egui::Margin::symmetric(16, 10)).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.set_min_height(32.0);
                        if let Some(i) = icon_for(title) {
                            icon(ui, i, 16.0, p.muted);
                            ui.add_space(2.0);
                        }
                        ui.label(sans_strong(title, 15.0));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            actions(ui);
                        });
                    });
                });
                hline(ui);
            }
            ui.spacing_mut().item_spacing.y = 12.0;
            body(ui)
        })
        .inner
}

/// Padding inside a panel.
pub fn pad<R>(ui: &mut egui::Ui, body: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::new().inner_margin(egui::Margin::symmetric(16, 16)).show(ui, body).inner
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
    let (rect, _) = ui.allocate_exact_size(egui::vec2(w, 64.0), Sense::hover());
    ui.painter().rect_filled(rect, 8.0, p.panel);
    ui.painter().rect_stroke(rect, 8.0, Stroke::new(1.0, p.line), StrokeKind::Inside);
    for (i, (label, value, color)) in items.iter().enumerate() {
        let x = rect.left() + w * i as f32 / n;
        if i > 0 {
            ui.painter().line_segment([Pos2::new(x, rect.top()), Pos2::new(x, rect.bottom())], Stroke::new(1.0, p.line));
        }
        ui.painter().text(Pos2::new(x + 16.0, rect.top() + 12.0), Align2::LEFT_TOP, *label, FontId::proportional(12.5), p.muted);
        ui.painter().text(Pos2::new(x + 16.0, rect.bottom() - 10.0), Align2::LEFT_BOTTOM, value, FontId::new(18.0, FontFamily::Name(MONO_STRONG.into())), *color);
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

/// A plain table: a muted header, 36-pixel rows, hairlines between rows. Cells are rich text.
pub fn table(ui: &mut egui::Ui, cols: &[Col<'_>], rows: Vec<Vec<RichText>>) {
    table_pick(ui, cols, rows, false);
}

/// `table`, with rows that can be clicked: the index of the one clicked this frame.
pub fn table_pick(ui: &mut egui::Ui, cols: &[Col<'_>], rows: Vec<Vec<RichText>>, clickable: bool) -> Option<usize> {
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
    let row = |ui: &mut egui::Ui, h: f32, cells: Vec<RichText>, head: bool| -> bool {
        let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, h), if clickable && !head { Sense::click() } else { Sense::hover() });
        if resp.hovered() && !head {
            ui.painter().rect_filled(rect, 0.0, p.raise);
        }
        let clicked = clickable && !head && resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked();
        for ((c, (x0, x1)), cell) in cols.iter().zip(&xs).zip(cells) {
            let cell_rect = Rect::from_min_max(Pos2::new(rect.left() + x0 + 16.0, rect.top()), Pos2::new(rect.left() + x1 - 16.0, rect.bottom()));
            let mut child = ui.new_child(egui::UiBuilder::new().max_rect(cell_rect).layout(if c.right {
                egui::Layout::right_to_left(egui::Align::Center)
            } else {
                egui::Layout::left_to_right(egui::Align::Center)
            }));
            child.add(egui::Label::new(cell).truncate());
        }
        ui.painter().line_segment([rect.left_bottom(), rect.right_bottom()], Stroke::new(1.0, p.line));
        clicked
    };
    ui.spacing_mut().item_spacing.y = 0.0;
    let heads = cols.iter().map(|c| RichText::new(c.head).size(12.5).color(p.muted)).collect();
    row(ui, 32.0, heads, true);
    let mut picked = None;
    for (i, cells) in rows.into_iter().enumerate() {
        if row(ui, 36.0, cells, false) {
            picked = Some(i);
        }
    }
    picked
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
