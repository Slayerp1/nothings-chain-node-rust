//! The window's own frame instead of the system one: a title bar that moves the window (double
//! click maximises), minimise / maximise / close buttons, a thin border, and edges that resize.

use super::App;
use crate::icons;
use crate::kit::{self, pal};
use eframe::egui::{self, Color32, CursorIcon, Rect, Sense, Stroke, StrokeKind, ViewportCommand, viewport::ResizeDirection};

/// How far in from the window edge a press starts a resize.
const EDGE: f32 = 5.0;
/// Width of one window button.
const BUTTON: f32 = 46.0;
/// Height of the bar on screens without the app header.
pub(super) const BAR: f32 = 36.0;

fn maximized(ctx: &egui::Context) -> bool {
    ctx.input(|i| i.viewport().maximized.unwrap_or(false))
}

impl App {
    /// The border and the resize edges. Called first in every frame, so the edges take the press
    /// before anything under them.
    pub(super) fn window_frame(&mut self, ctx: &egui::Context) {
        if maximized(ctx) || ctx.input(|i| i.viewport().fullscreen.unwrap_or(false)) {
            return;
        }
        let rect = ctx.content_rect();
        let p = if ctx.global_style().visuals.dark_mode { kit::DARK } else { kit::LIGHT };
        ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, egui::Id::unique("window-border"))).rect_stroke(rect, 0.0, Stroke::new(1.0, p.line2), StrokeKind::Inside);
        let Some(pos) = ctx.input(|i| i.pointer.hover_pos()) else { return };
        let (l, r, t, b) = (pos.x - rect.left() < EDGE, rect.right() - pos.x < EDGE, pos.y - rect.top() < EDGE, rect.bottom() - pos.y < EDGE);
        let dir = match (l, r, t, b) {
            (true, _, true, _) => ResizeDirection::NorthWest,
            (_, true, true, _) => ResizeDirection::NorthEast,
            (true, _, _, true) => ResizeDirection::SouthWest,
            (_, true, _, true) => ResizeDirection::SouthEast,
            (true, ..) => ResizeDirection::West,
            (_, true, ..) => ResizeDirection::East,
            (_, _, true, _) => ResizeDirection::North,
            (.., true) => ResizeDirection::South,
            _ => return,
        };
        ctx.set_cursor_icon(match dir {
            ResizeDirection::NorthWest | ResizeDirection::SouthEast => CursorIcon::ResizeNwSe,
            ResizeDirection::NorthEast | ResizeDirection::SouthWest => CursorIcon::ResizeNeSw,
            ResizeDirection::West | ResizeDirection::East => CursorIcon::ResizeHorizontal,
            _ => CursorIcon::ResizeVertical,
        });
        if ctx.input(|i| i.pointer.primary_pressed()) {
            ctx.send_viewport_cmd(ViewportCommand::BeginResize(dir));
        }
    }

    /// Make `rect` move the window. Call before the widgets drawn on it, so they stay clickable.
    pub(super) fn drag_area(ui: &mut egui::Ui, rect: Rect) {
        let resp = ui.interact(rect, ui.scope_id().with("title-drag"), Sense::click_and_drag());
        if resp.double_clicked() {
            let m = maximized(ui.ctx());
            ui.ctx().send_viewport_cmd(ViewportCommand::Maximized(!m));
        } else if resp.dragged_by(egui::PointerButton::Primary) && ui.input(|i| i.pointer.delta() != egui::Vec2::ZERO) {
            // Only once the pointer moves: the system's move loop takes the button, and a
            // second click of a double click would never arrive.
            ui.ctx().send_viewport_cmd(ViewportCommand::StartDrag);
        }
    }

    /// Minimise, maximise / restore and close, right to left, filling the bar's height.
    pub(super) fn window_buttons(&self, ui: &mut egui::Ui, height: f32) {
        let p = pal(ui);
        let ctx = ui.ctx().clone();
        let m = maximized(&ctx);
        let items = [
            (icons::X, self.t("Close", "Закрыть"), true),
            (if m { icons::COPY } else { icons::SQUARE }, if m { self.t("Restore", "Восстановить") } else { self.t("Maximize", "Развернуть") }, false),
            (icons::MINUS, self.t("Minimize", "Свернуть"), false),
        ];
        for (i, (glyph, tip, close)) in items.into_iter().enumerate() {
            let (rect, resp) = ui.allocate_exact_size(egui::vec2(BUTTON, height), Sense::click());
            let hover = resp.hovered();
            let (fill, color) = match (close, hover) {
                (true, true) => (Color32::from_rgb(196, 43, 28), Color32::WHITE),
                (false, true) => (p.raise, p.text),
                _ => (Color32::TRANSPARENT, p.muted),
            };
            ui.painter().rect_filled(rect, 0.0, fill);
            kit::paint_icon(ui, rect, glyph, if glyph == icons::SQUARE || glyph == icons::COPY { 13.0 } else { 16.0 }, color);
            if resp.on_hover_text(tip).clicked() {
                ctx.send_viewport_cmd(match i {
                    0 => ViewportCommand::Close,
                    1 => ViewportCommand::Maximized(!m),
                    _ => ViewportCommand::Minimized(true),
                });
            }
        }
    }

    /// A bare title bar for the screens without the app header (welcome, lock, start-up).
    pub(super) fn title_bar(&mut self, ui: &mut egui::Ui) {
        let p = pal(ui);
        egui::Panel::top("title-bar").exact_size(BAR).frame(egui::Frame::new().fill(p.bg)).show(ui, |ui| {
            let rect = ui.max_rect();
            Self::drag_area(ui, rect);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                self.window_buttons(ui, BAR);
            });
        });
    }
}
