//! Notifications: a short toast in the corner for what just happened, and the list of all of
//! them behind the bell in the status bar. Events come from the actions in the window and from
//! comparing each snapshot of the node with the one before.

use super::App;
use crate::engine::{self, LogKind, Snapshot, coins};
use crate::icons::{self, Icon};
use crate::kit::{self, Pal, mono, pal};
use eframe::egui::{self, Color32, RichText};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

const KEEP: usize = 100;
const TOAST: Duration = Duration::from_secs(6);
const TOAST_ERROR: Duration = Duration::from_secs(12);
const TOASTS_AT_ONCE: usize = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Info,
    Good,
    Warn,
    Error,
}

impl Kind {
    fn color(self, p: &Pal) -> Color32 {
        match self {
            Kind::Info => p.muted,
            Kind::Good => p.green,
            Kind::Warn => p.orange,
            Kind::Error => p.pink,
        }
    }

    fn icon(self) -> Icon {
        match self {
            Kind::Info => icons::INFO,
            Kind::Good => icons::CIRCLE_CHECK,
            Kind::Warn => icons::TRIANGLE_ALERT,
            Kind::Error => icons::CIRCLE_ALERT,
        }
    }
}

pub struct Note {
    pub kind: Kind,
    pub title: String,
    pub body: String,
    /// Unix seconds, for the list.
    pub at: u64,
    shown: Instant,
    dismissed: bool,
}

/// Everything the notifications keep between frames.
#[derive(Default)]
pub struct Notes {
    list: VecDeque<Note>,
    pub unread: usize,
    pub open: bool,
    /// What the last snapshot held, to tell what is new: confirmations by txid.
    seen_tx: Option<HashMap<String, u64>>,
    /// The newest log line already looked at.
    seen_log: Option<(u64, String)>,
}

impl Notes {
    pub fn push(&mut self, kind: Kind, title: impl Into<String>, body: impl Into<String>) {
        let title = title.into();
        // The same message twice in a row only refreshes the first.
        if let Some(last) = self.list.back_mut()
            && last.title == title
            && last.shown.elapsed() < TOAST
        {
            last.shown = Instant::now();
            return;
        }
        self.list.push_back(Note { kind, title, body: body.into(), at: engine::now(), shown: Instant::now(), dismissed: false });
        if self.list.len() > KEEP {
            self.list.pop_front();
        }
        if !self.open {
            self.unread += 1;
        }
    }

    pub fn clear(&mut self) {
        self.list.clear();
        self.unread = 0;
    }
}

impl App {
    /// Turn what changed in the node since the last frame into notifications.
    pub(super) fn watch_events(&mut self, s: &Snapshot) {
        let ru = self.ru();
        // Payments: a new one, and the first confirmation of one.
        let now: HashMap<String, u64> = s.activity.iter().map(|r| (r.txid.clone(), r.confirmations)).collect();
        if let Some(before) = &self.notes.seen_tx {
            let mut fresh = Vec::new();
            for r in &s.activity {
                let was = before.get(&r.txid).copied();
                let amount = coins(r.amount);
                let file = r.attachment.as_ref().map(|a| a.name.clone());
                match (r.kind, was) {
                    ("received", None) => fresh.push((
                        Kind::Good,
                        if ru { format!("Входящий платёж: {amount} NTH") } else { format!("Incoming payment: {amount} NTH") },
                        match &file {
                            Some(f) => {
                                if ru {
                                    format!("С файлом {f}. Ждёт подтверждения.")
                                } else {
                                    format!("With the file {f}. Waiting for confirmation.")
                                }
                            }
                            None => (if ru { "Ждёт подтверждения в блоке." } else { "Waiting to be confirmed in a block." }).to_string(),
                        },
                    )),
                    ("received" | "sent", Some(0)) if r.confirmations >= 1 => fresh.push((
                        Kind::Good,
                        if r.kind == "sent" {
                            if ru { format!("Отправка подтверждена: {amount} NTH") } else { format!("Payment confirmed: {amount} NTH sent") }
                        } else if ru {
                            format!("Платёж подтверждён: {amount} NTH")
                        } else {
                            format!("Payment confirmed: {amount} NTH received")
                        },
                        (if ru { "Он записан в блок и не может быть отменён." } else { "It is in a block now and cannot be undone." }).to_string(),
                    )),
                    _ => {}
                }
            }
            for (k, t, b) in fresh {
                self.notes.push(k, t, b);
            }
        }
        self.notes.seen_tx = Some(now);
        // The node's own journal: found blocks, finished swaps, warnings.
        let start = match &self.notes.seen_log {
            Some((t, text)) => s.log.iter().rposition(|l| l.time == *t && l.text == *text).map_or(0, |i| i + 1),
            None => s.log.len(),
        };
        let lines: Vec<_> = s.log[start.min(s.log.len())..].iter().map(|l| (l.kind, if ru { l.ru.clone() } else { l.text.clone() })).collect();
        if let Some(l) = s.log.last() {
            self.notes.seen_log = Some((l.time, l.text.clone()));
        }
        for (kind, text) in lines {
            match kind {
                LogKind::Found => self.notes.push(Kind::Good, if ru { "Найден блок" } else { "Block found" }, text),
                LogKind::Warn => self.notes.push(Kind::Warn, if ru { "Внимание" } else { "Heads up" }, text),
                _ if text.contains("swap") || text.contains("обмен") => self.notes.push(Kind::Info, if ru { "Обмен" } else { "Swap" }, text),
                _ => {}
            }
        }
    }

    /// The toasts in the bottom right corner.
    pub(super) fn toasts(&mut self, ctx: &egui::Context) {
        let live: Vec<usize> = self
            .notes
            .list
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, n)| !n.dismissed && n.shown.elapsed() < if n.kind == Kind::Error { TOAST_ERROR } else { TOAST })
            .map(|(i, _)| i)
            .take(TOASTS_AT_ONCE)
            .collect();
        if live.is_empty() {
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(250));
        let mut close = None;
        let mut open_list = false;
        egui::Area::new(egui::Id::unique("toasts")).anchor(egui::Align2::RIGHT_BOTTOM, egui::vec2(-16.0, -44.0)).order(egui::Order::Foreground).show(ctx, |ui| {
            let p = pal(ui);
            ui.set_width(340.0);
            for i in live.into_iter().rev() {
                let n = &self.notes.list[i];
                let r = egui::Frame::new().fill(p.raise).stroke(egui::Stroke::new(1.0, p.line2)).corner_radius(6).inner_margin(egui::Margin::symmetric(16, 12)).show(ui, |ui| {
                    ui.set_width(308.0);
                    ui.horizontal_top(|ui| {
                        kit::icon(ui, n.kind.icon(), 18.0, n.kind.color(&p));
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 4.0;
                            ui.set_width(270.0);
                            ui.label(kit::sans_strong(&n.title, 14.0));
                            if !n.body.is_empty() {
                                ui.add(egui::Label::new(RichText::new(&n.body).color(p.muted).size(12.5)).wrap());
                            }
                        });
                    });
                });
                let resp = ui.interact(r.response.rect, ui.scope_id().with(("toast", i)), egui::Sense::click());
                if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                    close = Some(i);
                    open_list = true;
                }
                ui.add_space(8.0);
            }
        });
        if let Some(i) = close {
            self.notes.list[i].dismissed = true;
        }
        if open_list {
            self.notes.open = true;
            self.notes.unread = 0;
        }
    }

    /// The list of every notification, as a side panel.
    pub(super) fn notes_panel(&mut self, ui: &mut egui::Ui) {
        if !self.notes.open {
            return;
        }
        let p = pal(ui);
        let ru = self.ru();
        let mut close = false;
        let mut clear = false;
        egui::Panel::right("notes").resizable(false).exact_size(340.0).frame(egui::Frame::new().fill(p.panel).stroke(egui::Stroke::new(1.0, p.line)).inner_margin(egui::Margin::same(16))).show(
            ui,
            |ui| {
                ui.horizontal(|ui| {
                    kit::icon(ui, icons::BELL, 18.0, p.muted);
                    ui.label(kit::sans_strong(if ru { "Уведомления" } else { "Notifications" }, 17.0));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        close = kit::btn(ui, if ru { "Закрыть" } else { "Close" }, kit::Tone::Plain, true).clicked();
                        clear = !self.notes.list.is_empty() && kit::btn(ui, if ru { "Очистить" } else { "Clear" }, kit::Tone::Plain, true).clicked();
                    });
                });
                ui.add_space(12.0);
                if self.notes.list.is_empty() {
                    ui.add_space(24.0);
                    kit::empty(
                        ui,
                        icons::BELL_OFF,
                        if ru {
                            "Пока ничего. Здесь появятся входящие платежи, найденные блоки, подтверждения и ошибки."
                        } else {
                            "Nothing yet. Incoming payments, found blocks, confirmations and errors show up here."
                        },
                    );
                    return;
                }
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for n in self.notes.list.iter().rev() {
                        egui::Frame::new().inner_margin(egui::Margin::symmetric(0, 10)).show(ui, |ui| {
                            ui.horizontal_top(|ui| {
                                kit::icon(ui, n.kind.icon(), 16.0, n.kind.color(&p));
                                ui.vertical(|ui| {
                                    ui.spacing_mut().item_spacing.y = 3.0;
                                    ui.horizontal(|ui| {
                                        ui.label(kit::sans_strong(&n.title, 13.5));
                                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| ui.label(mono(super::clock(n.at), 11.0).color(p.muted)));
                                    });
                                    if !n.body.is_empty() {
                                        ui.add(egui::Label::new(RichText::new(&n.body).color(p.muted).size(12.5)).wrap());
                                    }
                                });
                            });
                        });
                        kit::hline(ui);
                    }
                });
            },
        );
        if close {
            self.notes.open = false;
        }
        if clear {
            self.notes.clear();
        }
    }
}
