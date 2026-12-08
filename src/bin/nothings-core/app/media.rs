//! Payment details and the files they carry: a picture is shown in the window, any file can be
//! saved to disk. Received files are never opened or run by the app.

use super::App;
use crate::engine::{self, ActRow, coins};
use crate::files;
use crate::kit::{self, Tone, mono, pal};
use eframe::egui::{self, RichText};
use nothings_chain::attachment::Attachment;
use std::collections::HashMap;

/// Pictures already turned into textures, by txid (None: could not be read).
#[derive(Default)]
pub(super) struct Media {
    textures: HashMap<String, Option<egui::TextureHandle>>,
    /// The payment whose details are open.
    pub open: Option<String>,
    pub note: Option<(bool, String)>,
}

impl Media {
    fn texture(&mut self, ctx: &egui::Context, key: &str, a: &Attachment) -> Option<egui::TextureHandle> {
        if !self.textures.contains_key(key) {
            if self.textures.len() > 64 {
                self.textures.clear();
            }
            let t = files::decode(&a.data).map(|img| {
                let img = if img.width().max(img.height()) > 1600 { img.thumbnail(1600, 1600) } else { img };
                let rgba = img.to_rgba8();
                let color = egui::ColorImage::from_rgba_unmultiplied([rgba.width() as usize, rgba.height() as usize], rgba.as_raw());
                ctx.load_texture(format!("attachment-{key}"), color, egui::TextureOptions::LINEAR)
            });
            self.textures.insert(key.to_string(), t);
        }
        self.textures.get(key).cloned().flatten()
    }
}

/// "12.4 KB".
pub(super) fn size_text(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MB", bytes as f64 / 1_048_576.0)
    }
}

impl App {
    /// The picture or the file card of an attachment, with a Save button.
    pub(super) fn attachment_card(&mut self, ui: &mut egui::Ui, key: &str, a: &Attachment) {
        let p = pal(ui);
        let ru = self.ru();
        if a.is_image()
            && let Some(tex) = self.media.texture(ui.ctx(), key, a)
        {
            let size = tex.resolution_vec2();
            let w = ui.available_width().min(520.0).min(size.x);
            let scale = w / size.x.max(1.0);
            ui.add(egui::Image::new(&tex).fit_to_exact_size(egui::vec2(w, size.y * scale)).corner_radius(4));
        }
        ui.horizontal_wrapped(|ui| {
            ui.label(kit::sans_strong(&a.name, 13.5));
            ui.label(mono(format!("{} · {}", a.kind, size_text(a.data.len())), 11.5).color(p.muted));
        });
        if kit::btn(ui, if ru { "Сохранить файл…" } else { "Save file…" }, Tone::Plain, true).clicked() {
            let picked = rfd::FileDialog::new().set_file_name(&a.name).save_file();
            if let Some(path) = picked {
                self.media.note = Some(match std::fs::write(&path, &a.data) {
                    Ok(()) => (false, if ru { format!("Сохранено: {}", path.display()) } else { format!("Saved to {}", path.display()) }),
                    Err(e) => (true, if ru { format!("Не удалось сохранить: {e}") } else { format!("Cannot save it: {e}") }),
                });
            }
        }
        if !a.is_image() {
            ui.label(
                RichText::new(if ru {
                    "Файл от другого человека: открывайте его, только если доверяете отправителю."
                } else {
                    "A file from someone else: open it only if you trust the sender."
                })
                .color(p.muted)
                .size(12.0),
            );
        }
    }

    /// Everything about one payment.
    pub(super) fn payment_details(&mut self, ui: &mut egui::Ui, r: &ActRow) {
        let p = pal(ui);
        let ru = self.ru();
        let mut close = false;
        let mut copy = None;
        let title = if ru { "Детали платежа" } else { "Payment details" };
        kit::panel(
            ui,
            Some(title),
            |ui| close = kit::btn(ui, if ru { "Закрыть" } else { "Close" }, Tone::Plain, true).clicked(),
            |ui| {
                kit::pad(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 10.0;
                    let (kind, sign, color) = match r.kind {
                        "mined" => (if ru { "Награда за блок" } else { "Block reward" }, "+", p.yellow),
                        "received" => (if ru { "Получено" } else { "Received" }, "+", p.green),
                        "sent" => (if ru { "Отправлено" } else { "Sent" }, "−", p.pink),
                        _ => (if ru { "Перевод себе" } else { "To yourself" }, "", p.muted),
                    };
                    ui.horizontal(|ui| {
                        ui.label(kit::sans_strong(kind, 15.0));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| ui.label(kit::mono_strong(format!("{sign}{} NTH", coins(r.amount)), 18.0).color(color)));
                    });
                    let status = match (r.height, r.time) {
                        (Some(h), Some(t)) => {
                            if ru {
                                format!("Блок {h} · {} UTC · подтверждений: {}", engine::time_text(t), r.confirmations)
                            } else {
                                format!("Block {h} · {} UTC · {} confirmations", engine::time_text(t), r.confirmations)
                            }
                        }
                        _ => (if ru { "Ждёт подтверждения в блоке" } else { "Waiting to be confirmed in a block" }).into(),
                    };
                    ui.label(RichText::new(status).color(if r.height.is_some() { p.muted } else { p.orange }).size(13.0));
                    let mut line = |ui: &mut egui::Ui, label: &str, value: &str| {
                        ui.label(RichText::new(label).color(p.muted).size(12.5));
                        ui.horizontal(|ui| {
                            ui.add(egui::Label::new(mono(value, 12.0)).wrap());
                            if kit::btn(ui, if ru { "Копировать" } else { "Copy" }, Tone::Plain, true).clicked() {
                                copy = Some(value.to_string());
                            }
                        });
                    };
                    if !r.counterparty.is_empty() {
                        line(ui, if ru { "Получатель" } else { "Recipient" }, &r.counterparty);
                    }
                    line(ui, if ru { "Номер транзакции (txid)" } else { "Transaction id (txid)" }, &r.txid);
                    if !r.memo.is_empty() {
                        ui.label(RichText::new(if ru { "Заметка" } else { "Note" }).color(p.muted).size(12.5));
                        ui.add(egui::Label::new(RichText::new(&r.memo).size(13.5)).wrap());
                    }
                    if let Some(a) = r.attachment.clone() {
                        ui.label(RichText::new(if ru { "Вложение" } else { "Attachment" }).color(p.muted).size(12.5));
                        self.attachment_card(ui, &r.txid, &a);
                    }
                    if let Some((err, text)) = &self.media.note {
                        ui.label(RichText::new(text).color(if *err { p.pink } else { p.green }).size(12.5));
                    }
                })
            },
        );
        if let Some(text) = copy {
            ui.ctx().copy_text(text);
            self.notes.push(super::notify::Kind::Info, if ru { "Скопировано" } else { "Copied" }, String::new());
        }
        if close {
            self.media.open = None;
            self.media.note = None;
        }
    }
}
