//! The Nothings Core window: a node console in the style of the explorer site.
//!
//! Header with the tabs (Node, Wallet, Mining, Peers, Log, Settings), a status line, then the tab. The
//! layout follows the window: two columns when it is wide, one when it is narrow, the tabs on a
//! row of their own on a phone-sized window; the log and the charts take up the height there is.

mod contracts_view;
mod media;
mod notify;
mod security;
mod updates;
mod window;

use crate::engine::{self, Config, Core, Lang, LogKind, Mode, Theme, ZOOMS, coins, rate_text, time_text};
use crate::files;
use crate::icons;
use crate::kit::{self, Pal, Tone, caps, col, mono, mono_strong, pal};
use crate::update::Release;
use eframe::egui::{self, Align, Color32, Layout, RichText};
use nothings_chain::attachment::Attachment;
use nothings_chain::mempool::FeeSpeed;
use nothings_chain::network::Network;
use nothings_chain::wallet::Wallet;
use notify::Kind;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Node,
    Wallet,
    Mining,
    Peers,
    Log,
    Settings,
}

/// The sections of the Wallet tab.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WalletView {
    Activity,
    Send,
    Receive,
    Addresses,
    Coins,
    Contracts,
}

enum Screen {
    Welcome,
    NewWallet { wallet: Wallet, phrase: Zeroizing<String>, written: bool },
    Restore { text: Zeroizing<String>, err: Option<String> },
    Starting,
    Running,
    Failed(String),
}

enum GpuInfo {
    Probing,
    Found(String),
    Missing(String),
}

/// How fast a payment should confirm.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Speed {
    Slow,
    #[default]
    Normal,
    Fast,
    /// A rate the owner types.
    Custom,
}

#[derive(Default)]
struct SendForm {
    to: String,
    amount: String,
    memo: String,
    speed: Speed,
    /// Units per 1000 bytes, for `Speed::Custom`.
    custom_rate: String,
    /// Send every spendable coin; the fee comes out of the amount.
    all: bool,
    /// A file going with the payment, already made small.
    file: Option<files::Packed>,
    quote: Option<engine::Quote>,
    /// Fee rate and height (as the window last saw them) the quote was made at: when either
    /// moves, the payment is priced again.
    priced_at: (u64, u64),
    /// The fee changed while the payment was on review: (old fee, new fee).
    repriced: Option<(u64, u64)>,
    /// Asked again before a payment from a wallet with a password is signed.
    password: Zeroizing<String>,
    note: Option<(bool, String)>, // (is_error, text)
}

impl SendForm {
    /// Drop the payment on review and the typed password (when the wallet locks).
    fn forget(&mut self) {
        self.quote = None;
        self.repriced = None;
        self.password = Default::default();
    }
}

/// Where the look for a new release stands.
enum UpdateState {
    Idle,
    Checking,
    UpToDate(u64),
    Found(Release),
    Failed(String),
}

pub struct App {
    dir: PathBuf,
    /// The folder came from `--dir`: the first-start screen does not offer to change it.
    fixed_dir: bool,
    /// Outcome of the last folder change: (is_error, text).
    dir_note: Option<(bool, String)>,
    net: Network,
    cfg: Config,
    core: Option<Core>,
    pending: Arc<Mutex<Option<Result<Core, String>>>>,
    screen: Screen,
    tab: Tab,
    gpu: Arc<Mutex<GpuInfo>>,
    send: SendForm,
    new_peer: String,
    net_note: Option<String>,
    /// The address last copied to the clipboard.
    copied: Option<String>,
    auto_started: bool,
    wallet_view: WalletView,
    /// Which address the Receive section shows.
    receive_index: usize,
    /// Outcome of the last address action: (is_error, text).
    wallet_note: Option<(bool, String)>,
    /// Theme and scale last handed to egui.
    applied_dark: Option<bool>,
    applied_zoom: f32,
    /// The Contracts section.
    con: contracts_view::State,
    /// The wallet password: lock screen, settings, idle time.
    sec: security::State,
    notes: notify::Notes,
    media: media::Media,
    update: Arc<Mutex<UpdateState>>,
    update_at: Option<Instant>,
    /// Asked to switch to another network: waiting for a second click.
    switch_to: Option<Network>,
    /// Confirmed: restart on this network after the frame.
    switch_go: Option<Network>,
}

/// Window widths where the layout changes.
const WIDE: f32 = 980.0;
const NARROW: f32 = 760.0;
const PHONE: f32 = 560.0;

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, dir: PathBuf, fixed_dir: bool, net: Network) -> App {
        let cfg = Config::load(&dir);
        kit::install_fonts(&cc.egui_ctx);

        let gpu = Arc::new(Mutex::new(GpuInfo::Probing));
        {
            let (gpu, ctx) = (gpu.clone(), cc.egui_ctx.clone());
            std::thread::spawn(move || {
                let r = match nothings_chain::gpu::Gpu::new() {
                    Ok(g) => GpuInfo::Found(g.name.clone()),
                    Err(e) => GpuInfo::Missing(e),
                };
                *gpu.lock().unwrap() = r;
                ctx.request_repaint();
            });
        }

        let mut app = App {
            dir,
            fixed_dir,
            dir_note: None,
            net,
            cfg,
            core: None,
            pending: Arc::new(Mutex::new(None)),
            screen: Screen::Welcome,
            tab: Tab::Node,
            gpu,
            send: SendForm::default(),
            new_peer: String::new(),
            net_note: None,
            copied: None,
            auto_started: false,
            wallet_view: WalletView::Activity,
            receive_index: 0,
            wallet_note: None,
            applied_dark: None,
            applied_zoom: 0.0,
            con: Default::default(),
            sec: Default::default(),
            notes: Default::default(),
            media: Default::default(),
            update: Arc::new(Mutex::new(UpdateState::Idle)),
            update_at: None,
            switch_to: None,
            switch_go: None,
        };
        app.apply_look(&cc.egui_ctx);
        if engine::has_wallet(&app.dir) {
            app.launch(&cc.egui_ctx);
        }
        app
    }

    fn t(&self, en: &'static str, ru: &'static str) -> &'static str {
        if self.cfg.lang == Lang::Ru { ru } else { en }
    }

    /// Open the chain and start the node on a worker thread (opening can take a while).
    fn launch(&mut self, ctx: &egui::Context) {
        self.screen = Screen::Starting;
        let (dir, net, cfg, slot, ctx) = (self.dir.clone(), self.net, self.cfg.clone(), self.pending.clone(), ctx.clone());
        std::thread::spawn(move || {
            let repaint = {
                let ctx = ctx.clone();
                move || ctx.request_repaint()
            };
            let r = Core::start(&dir, net, &cfg, repaint);
            *slot.lock().unwrap() = Some(r);
            ctx.request_repaint();
        });
    }

    fn gpu_name(&self) -> Option<String> {
        match &*self.gpu.lock().unwrap() {
            GpuInfo::Found(n) => Some(n.clone()),
            _ => None,
        }
    }

    fn ru(&self) -> bool {
        self.cfg.lang == Lang::Ru
    }

    /// Hand the theme (following the system when asked) and the interface scale to egui
    /// whenever they differ from what it has.
    fn apply_look(&mut self, ctx: &egui::Context) {
        let dark = match self.cfg.theme {
            Theme::Dark => true,
            Theme::Light => false,
            Theme::System => ctx.system_theme() != Some(egui::Theme::Light),
        };
        if self.applied_dark != Some(dark) {
            kit::install_theme(ctx, dark);
            self.applied_dark = Some(dark);
        }
        if self.applied_zoom != self.cfg.zoom {
            ctx.set_zoom_factor(self.cfg.zoom);
            self.applied_zoom = self.cfg.zoom;
        }
    }

    /// The language strip on the setup screens (the console has it in Settings).
    fn prefs(&mut self, ui: &mut egui::Ui) {
        if kit::seg(ui, &mut self.cfg.lang, &[(Lang::Ru, "RU", true), (Lang::En, "EN", true)]) {
            self.cfg.save(&self.dir);
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.apply_look(&ctx);
        self.window_frame(&ctx);
        self.con.forget_secret(&ctx);
        self.watch_idle(&ctx);
        self.watch_updates(&ctx);
        if let Some(r) = self.pending.lock().unwrap().take() {
            match r {
                Ok(c) => {
                    self.core = Some(c);
                    self.screen = Screen::Running;
                }
                Err(e) => self.screen = Screen::Failed(e),
            }
        }
        match std::mem::replace(&mut self.screen, Screen::Welcome) {
            Screen::Running => {
                self.screen = Screen::Running;
                if let Some(core) = self.core.take() {
                    if engine::is_unlocked(&self.dir) {
                        self.running(ui, &core);
                    } else {
                        let p = pal(ui);
                        self.title_bar(ui);
                        egui::CentralPanel::default().frame(egui::Frame::new().fill(p.bg).inner_margin(egui::Margin::same(24))).show(ui, |ui| self.lock_screen(ui));
                    }
                    match self.switch_go.take() {
                        // Stop this network's node (it saves its state), then start the other.
                        Some(net) => {
                            drop(core);
                            self.net = net;
                            self.auto_started = false;
                            self.send = SendForm::default();
                            self.media = Default::default();
                            self.con = Default::default();
                            self.launch(&ctx);
                        }
                        None => self.core = Some(core),
                    }
                }
            }
            other => {
                self.screen = other;
                let p = pal(ui);
                self.title_bar(ui);
                egui::CentralPanel::default().frame(egui::Frame::new().fill(p.bg).inner_margin(egui::Margin::same(16))).show(ui, |ui| {
                    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| self.setup(ui, &ctx));
                });
            }
        }
        self.toasts(&ctx);
        ctx.request_repaint_after(Duration::from_millis(500));
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        engine::lock_wallet(&self.dir);
    }
}

/// The Nothings mark: four quarters around a cross-shaped gap, drawn in the text colour.
/// Geometry from `logotype-website.svg` (a 45.87-unit square).
fn logo(ui: &mut egui::Ui, size: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let unit = size / 45.87;
    let (gap0, gap1, full) = (21.5, 24.37, 45.87);
    let (outer, inner) = (17.91, 3.59);
    // (x0, y0, x1, y1, corner radii top-left, top-right, bottom-right, bottom-left)
    let quarters = [
        (0.0, 0.0, gap0, gap0, [outer, 0.0, inner, 0.0]),
        (gap1, 0.0, full, gap0, [0.0, outer, 0.0, inner]),
        (0.0, gap1, gap0, full, [0.0, inner, 0.0, outer]),
        (gap1, gap1, full, full, [inner, 0.0, 0.0, 0.0]),
    ];
    let color = pal(ui).text;
    for (x0, y0, x1, y1, radii) in quarters {
        let corners = [(x0, y0, 180.0f32), (x1, y0, 270.0), (x1, y1, 0.0), (x0, y1, 90.0)];
        let mut points = Vec::new();
        for ((cx, cy, start), r) in corners.into_iter().zip(radii) {
            // the centre of each rounding sits `r` inside the corner
            let (ox, oy) = (if cx == x0 { cx + r } else { cx - r }, if cy == y0 { cy + r } else { cy - r });
            for step in 0..=8 {
                let a = (start + 90.0 * step as f32 / 8.0).to_radians();
                points.push(rect.min + egui::vec2(ox + r * a.cos(), oy + r * a.sin()) * unit);
            }
        }
        ui.painter().add(egui::Shape::convex_polygon(points, color, egui::Stroke::NONE));
    }
}

fn brand(ui: &mut egui::Ui, size: f32) {
    let p = pal(ui);
    ui.spacing_mut().item_spacing.x = 8.0;
    logo(ui, size);
    // Not selectable, so a press on the name moves the window like the rest of the title bar.
    ui.add(egui::Label::new(mono_strong("NOTHINGS", 12.0).extra_letter_spacing(1.0)).selectable(false));
    ui.add(egui::Label::new(mono("CORE", 12.0).extra_letter_spacing(1.0).color(p.muted)).selectable(false));
}

/// "14:02:37" in UTC.
fn clock(t: u64) -> String {
    let s = t % 86_400;
    format!("{:02}:{:02}:{:02}", s / 3600, s % 3600 / 60, s % 60)
}

fn ago(t: u64, ru: bool) -> String {
    let d = engine::now().saturating_sub(t);
    let u = if ru { ["с", "м", "ч", "д"] } else { ["s", "m", "h", "d"] };
    match d {
        0..60 => format!("{d}{}", u[0]),
        60..3600 => format!("{}{}", d / 60, u[1]),
        3600..86_400 => format!("{}{}", d / 3600, u[2]),
        _ => format!("{}{}", d / 86_400, u[3]),
    }
}

fn duration(secs: u64, ru: bool) -> String {
    let (h, m) = if ru { ("ч", "мин") } else { ("h", "m") };
    if secs < 3600 { format!("{} {m}", secs / 60) } else { format!("{} {h} {} {m}", secs / 3600, secs % 3600 / 60) }
}

/// "Nreg3yEUeW…4Vtx9tN7Zf": both ends of an address, for narrow places.
fn short(addr: &str, keep: usize) -> String {
    if addr.chars().count() <= keep * 2 + 1 { addr.to_string() } else { format!("{}…{}", &addr[..keep], &addr[addr.len() - keep..]) }
}

/// Open a folder in the system file manager.
fn open_folder(path: &std::path::Path) {
    let program = if cfg!(windows) {
        "explorer"
    } else if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let _ = std::process::Command::new(program).arg(path).spawn();
}

/// A row of underlined tabs; returns true when the selection changed.
fn tab_strip<T: PartialEq + Copy>(ui: &mut egui::Ui, current: &mut T, items: &[(T, &str)], height: f32) -> bool {
    let p = pal(ui);
    let mut changed = false;
    ui.spacing_mut().item_spacing.x = 0.0;
    for (value, name) in items {
        let font = egui::FontId::proportional(14.0);
        let galley = ui.painter().layout_no_wrap(name.to_string(), font.clone(), p.text);
        let icon = kit::icon_for(name);
        let lead = if icon.is_some() { 22.0 } else { 0.0 };
        let (rect, resp) = ui.allocate_exact_size(egui::vec2(galley.size().x + lead + 28.0, height), egui::Sense::click());
        let on = *current == *value;
        let color = if on || resp.hovered() { p.text } else { p.muted };
        let left = rect.center().x - (galley.size().x + lead) / 2.0;
        if let Some(i) = icon {
            kit::paint_icon(ui, egui::Rect::from_center_size(egui::pos2(left + 8.0, rect.center().y), egui::Vec2::splat(16.0)), i, 16.0, if on { p.green } else { color });
        }
        ui.painter().text(egui::pos2(left + lead, rect.center().y), egui::Align2::LEFT_CENTER, *name, font, color);
        if on {
            ui.painter().rect_filled(egui::Rect::from_min_max(egui::pos2(rect.left() + 6.0, rect.bottom() - 2.0), rect.right_bottom() - egui::vec2(6.0, 0.0)), 1.0, p.green);
        }
        if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() && !on {
            *current = *value;
            changed = true;
        }
    }
    changed
}

// ───────────── wallet setup ─────────────

impl App {
    fn setup(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = pal(ui);
        ui.horizontal(|ui| {
            brand(ui, 18.0);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| self.prefs(ui));
        });
        ui.add_space(28.0);
        ui.vertical_centered(|ui| {
            ui.set_max_width(ui.available_width().min(640.0));
            ui.with_layout(Layout::top_down(Align::Min), |ui| {
                if self.net.is_test() {
                    kit::tag(ui, self.t("test network: coins have no value", "тестовая сеть: монеты ничего не стоят"), p.orange);
                    ui.add_space(6.0);
                }
                match std::mem::replace(&mut self.screen, Screen::Welcome) {
                    Screen::Welcome => self.welcome(ui),
                    Screen::NewWallet { wallet, phrase, written } => self.new_wallet(ui, ctx, wallet, phrase, written),
                    Screen::Restore { text, err } => self.restore(ui, ctx, text, err),
                    Screen::Starting => {
                        kit::panel(ui, None, |_| {}, |ui| {
                            kit::pad(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.spinner();
                                    ui.label(mono(self.t("Starting the node and opening the chain…", "Запуск узла и открытие цепочки…"), 12.0));
                                });
                            })
                        });
                        self.screen = Screen::Starting;
                    }
                    Screen::Failed(e) => {
                        let mut retry = false;
                        let mut fresh = false;
                        let old_chain = e.contains("genesis mismatch");
                        kit::panel(ui, Some(self.t("Something went wrong", "Что-то пошло не так")), |_| {}, |ui| {
                            kit::pad(ui, |ui| {
                                if old_chain {
                                    ui.label(RichText::new(self.t(
                                        "The chain in this data folder was made by an older, incompatible version. Your wallet is not affected: the 24 words, addresses and contracts stay. Start the chain again: the old one is renamed, not deleted, and the node syncs anew.",
                                        "Цепочка в этой папке данных создана старой несовместимой версией. Кошелёк это не затрагивает: 24 слова, адреса и контракты остаются. Начните цепочку заново: старая будет переименована, а не удалена, и узел синхронизируется снова.",
                                    )));
                                    ui.add_space(6.0);
                                    ui.label(RichText::new(&e).color(p.muted).size(12.0));
                                    fresh = kit::btn(ui, self.t("Start the chain again", "Начать цепочку заново"), Tone::Green, true).clicked();
                                } else {
                                    ui.label(RichText::new(&e).color(p.pink));
                                    retry = kit::btn(ui, self.t("Try again", "Повторить"), Tone::Green, true).clicked();
                                }
                            })
                        });
                        if fresh {
                            match engine::set_aside_chain(&self.dir, self.net) {
                                Ok(()) => self.launch(ctx),
                                Err(err) => self.screen = Screen::Failed(err),
                            }
                        } else if retry {
                            if engine::has_wallet(&self.dir) { self.launch(ctx) } else { self.screen = Screen::Welcome }
                        } else {
                            self.screen = Screen::Failed(e);
                        }
                    }
                    Screen::Running => self.screen = Screen::Running,
                }
            });
        });
    }

    /// The first screen: what Nothings Core is, what it will do on this computer, how to begin.
    fn welcome(&mut self, ui: &mut egui::Ui) {
        let p = pal(ui);
        let mut next = None;
        ui.spacing_mut().item_spacing.y = 12.0;
        ui.add_space(8.0);
        ui.label(kit::sans_strong("Nothings Core", 26.0));
        ui.label(RichText::new(self.t(
            "The desktop app of the Nothings network. It keeps your own copy of the chain, holds your coins and can mine new ones. No account, no server in between: everything runs on this computer.",
            "Приложение сети Nothings для компьютера. Оно хранит вашу копию блокчейна, держит ваши монеты и может майнить новые. Без аккаунта и без посредника: всё работает на этом компьютере.",
        )).size(14.0).color(p.muted));
        let parts = [
            (
                self.t("Full node", "Полный узел"),
                self.t(
                    "Downloads the chain from other nodes and checks every block itself, so nobody has to be trusted.",
                    "Скачивает цепочку у других узлов и сам проверяет каждый блок, поэтому никому не нужно доверять.",
                ),
                p.green,
            ),
            (
                self.t("Wallet", "Кошелёк"),
                self.t(
                    "Your coins belong to a 24-word phrase that only you have. Send, receive, use as many addresses as you like.",
                    "Монеты принадлежат фразе из 24 слов, которая есть только у вас. Отправляйте, получайте, заводите сколько угодно адресов.",
                ),
                p.orange,
            ),
            (
                self.t("Miner", "Майнер"),
                self.t(
                    "Uses the processor or the graphics card to find new blocks and earn NTH. Off until you start it.",
                    "Использует процессор или видеокарту, чтобы находить новые блоки и получать NTH. Выключен, пока вы его не запустите.",
                ),
                p.pink,
            ),
        ];
        kit::panel(
            ui,
            Some(self.t("What is inside", "Что внутри")),
            |_| {},
            |ui| {
                kit::pad(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 10.0;
                    for (name, text, color) in parts {
                        ui.horizontal_top(|ui| {
                            ui.vertical(|ui| {
                                ui.add_space(5.0);
                                kit::dot(ui, color);
                            });
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 2.0;
                                ui.label(kit::sans_strong(name, 14.0));
                                ui.label(RichText::new(text).color(p.muted).size(12.5));
                            });
                        });
                    }
                })
            },
        );
        self.folder_panel(ui);
        let steps = [
            self.t("Create a wallet, or restore one from its phrase.", "Создайте кошелёк или восстановите его по фразе."),
            self.t("Write the 24 words on paper. They are the only way back to your coins.", "Запишите 24 слова на бумагу. Только по ним можно вернуть монеты."),
            self.t("The node connects and catches up with the network.", "Узел подключится к сети и догонит цепочку."),
            self.t("Receive coins on your address or start mining.", "Получайте монеты на свой адрес или запустите майнинг."),
        ];
        kit::panel(
            ui,
            Some(self.t("How to begin", "Как начать")),
            |_| {},
            |ui| {
                kit::pad(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 6.0;
                    for (i, step) in steps.into_iter().enumerate() {
                        ui.horizontal_top(|ui| {
                            ui.label(mono_strong(format!("{}", i + 1), 12.0).color(p.green));
                            ui.add(egui::Label::new(RichText::new(step).size(13.0)).wrap());
                        });
                    }
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        if kit::btn(ui, self.t("Create a new wallet", "Создать кошелёк"), Tone::Green, true).clicked() {
                            next = Some(true);
                        }
                        if kit::btn(ui, self.t("I have a phrase", "У меня есть фраза"), Tone::Orange, true).clicked() {
                            next = Some(false);
                        }
                    });
                })
            },
        );
        self.screen = match next {
            Some(true) => {
                let (wallet, phrase) = Wallet::generate();
                Screen::NewWallet { wallet, phrase, written: false }
            }
            Some(false) => Screen::Restore { text: Zeroizing::new(String::new()), err: None },
            None => Screen::Welcome,
        };
    }

    /// First start: where the chain and the wallet will live, with the free space on that disk.
    fn folder_panel(&mut self, ui: &mut egui::Ui) {
        let p = pal(ui);
        const GB: u64 = 1_000_000_000;
        let free = engine::free_space(&self.dir);
        let (free_text, free_color) = match free {
            Some(b) if b < 2 * GB => (format!("{:.1} GB", b as f64 / GB as f64), p.pink),
            Some(b) if b < 10 * GB => (format!("{:.1} GB", b as f64 / GB as f64), p.orange),
            Some(b) => (format!("{:.0} GB", b as f64 / GB as f64), p.green),
            None => ("—".into(), p.muted),
        };
        let has_wallet = engine::has_wallet(&self.dir);
        let texts = (
            self.t("Data folder", "Папка данных"),
            self.t("free on this disk", "свободно на диске"),
            self.t("Choose another folder…", "Выбрать другую папку…"),
            self.t("Use the default", "По умолчанию"),
            self.t(
                "The node keeps the whole chain here, and it grows as the network lives. Pick a disk with room to spare: at least 10 GB free is a good start.",
                "Узел хранит здесь всю цепочку, и она растёт вместе с сетью. Выберите диск с запасом места: для начала хватит 10 ГБ свободного места.",
            ),
            self.t("A wallet is already in this folder: it will be opened.", "В этой папке уже есть кошелёк: он и откроется."),
            self.t("Open this wallet", "Открыть этот кошелёк"),
            self.t("Little space left on this disk. Choose another one.", "На этом диске мало места. Лучше выбрать другой."),
        );
        let (mut pick, mut reset, mut open) = (false, false, false);
        let is_default = self.dir == engine::default_dir();
        kit::panel(
            ui,
            Some(texts.0),
            |_| {},
            |ui| {
                kit::pad(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 6.0;
                    ui.add(egui::Label::new(mono_strong(self.dir.display().to_string(), 12.0)).wrap());
                    ui.horizontal(|ui| {
                        ui.label(mono_strong(free_text, 12.0).color(free_color));
                        ui.label(mono(texts.1, 12.5).color(p.muted));
                    });
                    if free.is_some_and(|b| b < 10 * GB) {
                        ui.label(RichText::new(texts.7).color(free_color).size(12.0));
                    }
                    ui.label(RichText::new(texts.4).color(p.muted).size(12.0));
                    if has_wallet {
                        ui.label(RichText::new(texts.5).color(p.green).size(12.0));
                    }
                    if let Some((is_err, text)) = &self.dir_note {
                        ui.label(RichText::new(text).color(if *is_err { p.pink } else { p.green }).size(12.0));
                    }
                    if self.fixed_dir {
                        ui.label(RichText::new(self.t("Set with --dir on the command line.", "Задана параметром --dir в командной строке.")).color(p.muted).size(12.5));
                    }
                    ui.horizontal_wrapped(|ui| {
                        if has_wallet {
                            open = kit::btn(ui, texts.6, Tone::Green, true).clicked();
                        }
                        pick = kit::btn(ui, texts.2, Tone::Plain, !self.fixed_dir).clicked();
                        if !is_default && !self.fixed_dir {
                            reset = kit::btn(ui, texts.3, Tone::Plain, true).clicked();
                        }
                    });
                })
            },
        );
        let chosen = if pick {
            let start = self.dir.ancestors().find(|a| a.exists()).map(|a| a.to_path_buf()).unwrap_or_else(engine::default_dir);
            rfd::FileDialog::new().set_title(texts.0).set_directory(start).pick_folder().map(|f| engine::data_dir_in(&f))
        } else if reset {
            Some(engine::default_dir())
        } else {
            None
        };
        if let Some(dir) = chosen {
            self.move_to(dir);
        }
        if open {
            self.launch(ui.ctx());
        }
    }

    /// Switch the data folder before a wallet is made: check it can be written, keep the
    /// settings chosen so far, and remember it for the next starts.
    fn move_to(&mut self, dir: PathBuf) {
        if dir == self.dir {
            return;
        }
        if let Err(e) = engine::check_dir(&dir) {
            self.dir_note = Some((true, format!("{} {}: {e}", self.t("Cannot write to", "Нельзя записать в"), dir.display())));
            return;
        }
        if let Err(e) = engine::remember_dir(&dir) {
            self.dir_note = Some((true, e));
            return;
        }
        let keep = (self.cfg.lang, self.cfg.theme, self.cfg.zoom);
        self.cfg = Config::load(&dir);
        (self.cfg.lang, self.cfg.theme, self.cfg.zoom) = keep;
        self.cfg.save(&dir);
        self.dir = dir;
        self.dir_note = None;
    }

    /// The optional password under the create and restore forms.
    fn setup_password(&mut self, ui: &mut egui::Ui) {
        let p = pal(ui);
        let ru = self.ru();
        ui.add_space(8.0);
        kit::hline(ui);
        ui.add_space(4.0);
        ui.label(kit::sans_strong(self.t("Password for this computer", "Пароль на этом компьютере"), 15.0));
        ui.label(RichText::new(self.t(
            "Recommended. It encrypts the wallet file, and the app asks for it at start and before every payment. The 24 words restore the wallet anywhere, with or without it. Leave both fields empty for no password.",
            "Рекомендуется. Пароль шифрует файл кошелька, приложение спрашивает его при запуске и перед каждым платежом. 24 слова восстанавливают кошелёк где угодно, с паролем или без. Оставьте оба поля пустыми, чтобы обойтись без пароля.",
        )).color(p.muted).size(13.0));
        let w = ui.available_width().min(360.0);
        self.sec.setup.fields(ui, ru, w);
    }

    fn new_wallet(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, wallet: Wallet, phrase: Zeroizing<String>, mut written: bool) {
        let mut next = None;
        kit::panel(
            ui,
            Some(self.t("Your recovery phrase", "Ваша фраза восстановления")),
            |_| {},
            |ui| {
                kit::pad(ui, |ui| {
                    ui.label(kit::muted(
                        ui,
                        self.t(
                            "Write these 24 words on paper, in order. Anyone with them can spend your coins; without them nobody can recover them.",
                            "Запишите эти 24 слова на бумагу по порядку. Тот, у кого они есть, может потратить ваши монеты; без них монеты не вернуть.",
                        ),
                    ));
                    let cols = if ui.available_width() < 420.0 { 2 } else { 4 };
                    egui::Grid::new("phrase").num_columns(cols).spacing([18.0, 8.0]).show(ui, |ui| {
                        for (i, w) in phrase.split_whitespace().enumerate() {
                            ui.label(mono(format!("{:>2}", i + 1), 12.0).color(pal(ui).muted));
                            ui.label(mono_strong(w, 13.0));
                            if i % (cols / 2) == cols / 2 - 1 {
                                ui.end_row();
                            }
                        }
                    });
                    ui.checkbox(&mut written, self.t("I wrote the phrase on paper", "Я записал фразу на бумагу"));
                    self.setup_password(ui);
                    let ok = written && self.sec.setup.result(self.ru()).is_ok();
                    ui.horizontal(|ui| {
                        if kit::btn(ui, self.t("Continue", "Продолжить"), Tone::Green, ok).clicked() {
                            next = Some(true);
                        }
                        if kit::btn(ui, self.t("Back", "Назад"), Tone::Plain, true).clicked() {
                            next = Some(false);
                        }
                    });
                })
            },
        );
        match next {
            Some(true) => {
                let pw = self.sec.setup.result(self.ru()).ok().flatten().map(str::to_string).map(Zeroizing::new);
                match engine::write_wallet(&self.dir, &wallet, pw.as_deref().map(String::as_str)) {
                    Ok(()) => {
                        self.sec.setup.clear();
                        self.launch(ctx)
                    }
                    Err(e) => self.screen = Screen::Failed(e),
                }
            }
            Some(false) => {
                self.sec.setup.clear();
                self.screen = Screen::Welcome
            }
            None => self.screen = Screen::NewWallet { wallet, phrase, written },
        }
    }

    fn restore(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, mut text: Zeroizing<String>, mut err: Option<String>) {
        let mut next = None;
        kit::panel(
            ui,
            Some(self.t("Restore a wallet", "Восстановление кошелька")),
            |_| {},
            |ui| {
                kit::pad(ui, |ui| {
                    ui.label(kit::muted(ui, self.t("Type or paste your 24 words, separated by spaces.", "Введите или вставьте 24 слова через пробел.")));
                    ui.add(egui::TextEdit::multiline(&mut *text).desired_rows(4).desired_width(f32::INFINITY).font(egui::FontId::monospace(12.0)).margin(egui::Margin::same(9)));
                    if let Some(e) = &err {
                        ui.label(RichText::new(e).color(pal(ui).pink));
                    }
                    self.setup_password(ui);
                    let ok = self.sec.setup.result(self.ru()).is_ok();
                    ui.horizontal(|ui| {
                        if kit::btn(ui, self.t("Restore", "Восстановить"), Tone::Green, ok).clicked() {
                            next = Some(true);
                        }
                        if kit::btn(ui, self.t("Back", "Назад"), Tone::Plain, true).clicked() {
                            next = Some(false);
                        }
                    });
                })
            },
        );
        match next {
            Some(true) => match Wallet::from_phrase(&text) {
                Ok(w) => {
                    let pw = self.sec.setup.result(self.ru()).ok().flatten().map(str::to_string).map(Zeroizing::new);
                    match engine::write_wallet(&self.dir, &w, pw.as_deref().map(String::as_str)) {
                        Ok(()) => {
                            self.sec.setup.clear();
                            self.launch(ctx)
                        }
                        Err(e) => self.screen = Screen::Failed(e),
                    }
                }
                Err(_) => {
                    err = Some(self.t("That is not a valid 24-word phrase.", "Это не корректная фраза из 24 слов.").to_string());
                    self.screen = Screen::Restore { text, err };
                }
            },
            Some(false) => self.screen = Screen::Welcome,
            None => self.screen = Screen::Restore { text, err },
        }
    }
}

// ───────────── the console ─────────────

impl App {
    fn tabs(&mut self, ui: &mut egui::Ui) {
        let items = [
            (Tab::Node, self.t("Node", "Узел")),
            (Tab::Wallet, self.t("Wallet", "Кошелёк")),
            (Tab::Mining, self.t("Mining", "Майнинг")),
            (Tab::Peers, self.t("Peers", "Пиры")),
            (Tab::Log, self.t("Log", "Журнал")),
            (Tab::Settings, self.t("Settings", "Настройки")),
        ];
        let h = if ui.ctx().content_rect().width() < PHONE { 40.0 } else { 44.0 };
        tab_strip(ui, &mut self.tab, &items, h);
    }

    fn running(&mut self, ui: &mut egui::Ui, core: &Core) {
        if !self.auto_started && self.cfg.mine_on_start {
            self.auto_started = true;
            core.start_mining(self.cfg.mode, self.cfg.threads);
        }
        let s = core.snap.lock().unwrap();
        self.watch_events(&s);
        self.take_dropped_files(ui.ctx());
        let p = pal(ui);
        let width = ui.ctx().content_rect().width();
        let sealed = engine::wallet_sealed(&self.dir);
        let (mut lock, mut bell) = (false, false);

        egui::Panel::top("head").frame(egui::Frame::new().fill(p.bg).inner_margin(egui::Margin { left: 16, right: 0, top: 0, bottom: 0 })).show(ui, |ui| {
            // The header is the title bar too: its empty space moves the window.
            let bar = egui::Rect::from_min_size(ui.max_rect().min, egui::vec2(ui.max_rect().width(), 56.0));
            Self::drag_area(ui, bar);
            ui.horizontal(|ui| {
                ui.set_min_height(56.0);
                brand(ui, 20.0);
                ui.add_space(16.0);
                if width >= NARROW {
                    self.tabs(ui);
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    self.window_buttons(ui, 56.0);
                    ui.add_space(12.0);
                    ui.spacing_mut().item_spacing.x = 8.0;
                    let unread = self.notes.unread;
                    let label = match (unread, width < NARROW) {
                        (0, true) => String::new(),
                        (0, false) => self.t("Notifications", "Уведомления").to_string(),
                        (n, true) => n.to_string(),
                        (n, false) => format!("{} · {n}", self.t("Notifications", "Уведомления")),
                    };
                    bell = kit::btn_with(ui, Some(icons::BELL), &label, if unread > 0 { Tone::Orange } else { Tone::Plain }, true, 0.0).clicked();
                    if sealed {
                        lock = kit::btn(ui, self.t("Lock", "Заблокировать"), Tone::Plain, true)
                            .on_hover_text(self.t("Lock the wallet now. The node keeps running.", "Заблокировать кошелёк сейчас. Узел продолжит работать."))
                            .clicked();
                    }
                    if self.net.is_test() {
                        kit::tag(ui, self.net.name(), p.orange);
                    }
                });
            });
            if width < NARROW {
                kit::hline(ui);
                egui::ScrollArea::horizontal().id_salt("tabs").scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden).show(ui, |ui| {
                    ui.horizontal(|ui| self.tabs(ui));
                });
            }
        });

        // The status bar: is the node in step with the network, and is anything running.
        egui::Panel::bottom("status").frame(egui::Frame::new().fill(p.panel).inner_margin(egui::Margin::symmetric(16, 8))).show(ui, |ui| {
            let r = ui.max_rect().expand2(egui::vec2(16.0, 8.0));
            ui.painter().with_clip_rect(r).hline(r.x_range(), r.top() + 0.5, egui::Stroke::new(1.0, p.line));
            egui::ScrollArea::horizontal().id_salt("status").scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden).show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    let (color, glyph, state) = if s.fatal.is_some() {
                        (p.pink, icons::CIRCLE_ALERT, self.t("Node stopped", "Узел остановлен").to_string())
                    } else if s.peers.is_empty() {
                        (p.orange, icons::RADIO_TOWER, self.t("Looking for peers", "Поиск пиров").to_string())
                    } else if s.best_peer_height > s.height {
                        (p.orange, icons::REFRESH_CW, format!("{} {} / {}", self.t("Syncing", "Синхронизация"), s.height, s.best_peer_height))
                    } else {
                        (p.green, icons::CIRCLE_CHECK, self.t("In sync", "Синхронизировано").to_string())
                    };
                    kit::icon(ui, glyph, 14.0, color);
                    ui.label(RichText::new(state).size(12.5));
                    let item = |ui: &mut egui::Ui, glyph: icons::Icon, label: &str, value: String, c: Color32| {
                        ui.add_space(16.0);
                        kit::icon(ui, glyph, 14.0, p.muted);
                        ui.label(RichText::new(label).size(12.5).color(p.muted));
                        ui.label(mono_strong(value, 12.5).color(c));
                    };
                    item(ui, icons::BLOCKS, self.t("Block", "Блок"), s.height.to_string(), p.text);
                    item(ui, icons::USERS, self.t("Peers", "Пиры"), s.peers.len().to_string(), if s.peers.is_empty() { p.orange } else { p.text });
                    if s.mining {
                        item(ui, icons::PICKAXE, self.t("Mining", "Майнинг"), rate_text(s.hashrate), p.green);
                    }
                    if sealed {
                        ui.add_space(16.0);
                        kit::icon(ui, icons::LOCK_OPEN, 14.0, p.muted);
                        ui.label(RichText::new(self.t("Wallet unlocked", "Кошелёк разблокирован")).size(12.5).color(p.muted));
                    }
                });
            });
        });
        self.notes_panel(ui);

        let margin = if width < PHONE { 12 } else { 24 };
        egui::CentralPanel::default().frame(egui::Frame::new().fill(p.bg).inner_margin(egui::Margin::same(margin))).show(ui, |ui| {
            if let Some(e) = &s.fatal {
                ui.label(RichText::new(format!("{}: {e}", self.t("The node stopped", "Узел остановился"))).color(p.pink));
            }
            // As Bitcoin Core does: most miners voting for a rule this build does not know
            // means a newer release is out, and this one may soon follow a weaker chain.
            if s.unknown_votes > 50 {
                let text = if self.ru() {
                    format!("{} из последних 100 блоков голосуют за изменение правил, которого эта версия не знает. Обновите Nothings Core.", s.unknown_votes)
                } else {
                    format!("{} of the last 100 nonblocks vote for a rule change this version does not know. Update Nothings Core.", s.unknown_votes)
                };
                ui.label(RichText::new(text).color(p.orange));
            }
            if let Some(Release { version, .. }) = self.found_release()
                && self.cfg.skip_version != version
            {
                self.update_banner(ui);
            }
            if self.cfg.check_updates.is_none() {
                self.update_question(ui);
            }
            if self.password_banner(ui) {
                self.tab = Tab::Settings;
            }
            let height = ui.available_height();
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| match self.tab {
                Tab::Node => self.node_tab(ui, core, &s, height),
                Tab::Wallet => self.wallet_tab(ui, core, &s),
                Tab::Mining => self.mining_tab(ui, core, &s, height),
                Tab::Peers => self.peers_tab(ui, core, &s),
                Tab::Log => self.log_tab(ui, &s, height),
                Tab::Settings => self.settings_tab(ui, core),
            });
        });
        drop(s);
        if lock {
            self.lock_now();
        }
        if bell {
            self.notes.open = !self.notes.open;
            self.notes.unread = 0;
        }
    }

    /// A file dropped on the window goes with the next payment.
    fn take_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).filter(|p| !p.as_os_str().is_empty()).collect());
        if let Some(path) = dropped.into_iter().next() {
            self.tab = Tab::Wallet;
            self.wallet_view = WalletView::Send;
            self.attach(&path);
        }
    }

    /// Pack a file for the payment being written.
    fn attach(&mut self, path: &std::path::Path) {
        let ru = self.ru();
        match files::pack(path, &self.send.memo) {
            Ok(packed) => {
                self.send.forget();
                self.send.file = Some(packed);
                self.send.note = None;
            }
            Err(e) => self.notes.push(Kind::Error, if ru { "Файл не прикреплён" } else { "File not attached" }, e.text(ru)),
        }
    }

    // ── Node ──

    fn node_tab(&mut self, ui: &mut egui::Ui, core: &Core, s: &engine::Snapshot, height: f32) {
        let width = ui.available_width();
        if width >= WIDE {
            let side = 330.0;
            let left = width - side - 12.0;
            // The charts get a share of the height; the log takes what is left.
            let chart_h = ((height - 360.0) * 0.28).clamp(44.0, 120.0);
            let peers_h = 26.0 + 34.0 + 30.0 * s.peers.len().clamp(1, 4) as f32;
            let log_h = (height - (chart_h + 60.0) - peers_h - 34.0 - 30.0).max(150.0);
            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(egui::vec2(left, height), Layout::top_down(Align::Min), |ui| {
                    ui.spacing_mut().item_spacing.y = 12.0;
                    self.charts(ui, s, chart_h, true);
                    self.log_panel(ui, core, s, log_h, true);
                    self.peers_panel(ui, s, 4, true);
                });
                ui.add_space(12.0);
                ui.allocate_ui_with_layout(egui::vec2(side, height), Layout::top_down(Align::Min), |ui| {
                    ui.spacing_mut().item_spacing.y = 12.0;
                    self.intro_card(ui, s);
                    self.wallet_card(ui, s);
                    self.machine(ui, core);
                });
            });
        } else {
            ui.spacing_mut().item_spacing.y = 10.0;
            self.intro_card(ui, s);
            self.wallet_card(ui, s);
            self.charts(ui, s, if width < PHONE { 44.0 } else { 56.0 }, width >= PHONE);
            self.log_panel(ui, core, s, (height * 0.4).clamp(150.0, 320.0), width >= PHONE);
            self.peers_panel(ui, s, 4, true);
            self.machine(ui, core);
        }
    }

    /// "Getting started": the three things to do after the first launch, ticked off as they
    /// happen, until the owner hides the card.
    fn intro_card(&mut self, ui: &mut egui::Ui, s: &engine::Snapshot) {
        if !self.cfg.show_intro {
            return;
        }
        let p = pal(ui);
        let has_coins = s.spendable + s.immature > 0 || !s.activity.is_empty();
        let steps = [
            (
                !s.peers.is_empty(),
                self.t("Join the network", "Подключиться к сети"),
                self.t("Add a node you know so the chain stays current.", "Добавьте известный узел, чтобы цепочка обновлялась."),
                self.t("Peers", "Пиры"),
                Tab::Peers,
            ),
            (has_coins, self.t("Get coins", "Получить монеты"), self.t("Share your address to be paid.", "Дайте свой адрес, чтобы вам заплатили."), self.t("Address", "Адрес"), Tab::Wallet),
            (
                s.mining || s.found > 0,
                self.t("Start mining", "Запустить майнинг"),
                self.t("Earn NTH with the CPU or GPU.", "Зарабатывайте NTH на CPU или видеокарте."),
                self.t("Mining", "Майнинг"),
                Tab::Mining,
            ),
        ];
        let hide = self.t("Hide", "Скрыть");
        let (mut close, mut go) = (false, None);
        kit::panel(
            ui,
            Some(self.t("Getting started", "С чего начать")),
            |ui| close = kit::btn(ui, hide, Tone::Plain, true).clicked(),
            |ui| {
                kit::pad(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 8.0;
                    for (i, (done, title, text, action, tab)) in steps.into_iter().enumerate() {
                        ui.horizontal(|ui| {
                            let mark = if done { mono_strong("✓", 12.0).color(p.green) } else { mono_strong(format!("{}", i + 1), 12.0).color(p.muted) };
                            ui.label(mark);
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 1.0;
                                ui.label(kit::sans_strong(title, 13.0).color(if done { p.muted } else { p.text }));
                                ui.label(RichText::new(text).color(p.muted).size(12.5));
                            });
                            if !done {
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if kit::btn(ui, action, Tone::Plain, true).clicked() {
                                        go = Some(tab);
                                    }
                                });
                            }
                        });
                    }
                })
            },
        );
        if let Some(tab) = go {
            self.tab = tab;
            if tab == Tab::Wallet {
                self.wallet_view = WalletView::Receive;
            }
        }
        if close {
            self.cfg.show_intro = false;
            self.cfg.save(&self.dir);
        }
    }

    /// Hashrate, time between nonblocks and the mempool: in a row, or stacked.
    fn charts(&self, ui: &mut egui::Ui, s: &engine::Snapshot, chart_h: f32, row: bool) {
        let p = pal(ui);
        let gap = s.gaps.iter().rev().take(10).sum::<f32>() / s.gaps.len().clamp(1, 10) as f32;
        let gap_text = if s.gaps.is_empty() {
            "—".into()
        } else if gap < 90.0 {
            format!("{gap:.0} s")
        } else {
            format!("{:.1} min", gap / 60.0)
        };
        let hashrate = self.t("Hashrate", "Хешрейт");
        let between = self.t("Block time", "Время блока");
        let pool = self.t("Mempool", "Мемпул");
        let cell = |ui: &mut egui::Ui, which: u8| {
            kit::panel(
                ui,
                None,
                |_| {},
                |ui| {
                    kit::pad(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 3.0;
                        match which {
                            0 => {
                                ui.label(caps(ui, hashrate));
                                ui.label(mono_strong(if s.mining { rate_text(s.hashrate) } else { "—".into() }, 17.0).color(p.green));
                                kit::area(ui, &s.history, engine::HISTORY, p.green, chart_h);
                            }
                            1 => {
                                ui.label(caps(ui, between));
                                ui.label(mono_strong(gap_text.clone(), 17.0).color(p.orange));
                                kit::bars(ui, &s.gaps, p.orange, chart_h);
                            }
                            _ => {
                                ui.label(caps(ui, pool));
                                ui.label(mono_strong(format!("{} tx", s.mempool), 17.0).color(p.pink));
                                kit::area(ui, &s.mempool_history, engine::HISTORY, p.pink, chart_h);
                            }
                        }
                    })
                },
            );
        };
        if row {
            ui.columns(3, |cols| {
                for (i, c) in cols.iter_mut().enumerate() {
                    cell(c, i as u8);
                }
            });
        } else {
            for i in 0..3 {
                cell(ui, i);
            }
        }
    }

    fn log_panel(&mut self, ui: &mut egui::Ui, core: &Core, s: &engine::Snapshot, height: f32, controls: bool) {
        let ru = self.ru();
        let title = if s.mining { self.t("Miner log · UTC", "Журнал майнера · UTC") } else { self.t("Node log · UTC", "Журнал узла · UTC") };
        let has_gpu = self.gpu_name().is_some();
        let (stop, start) = (self.t("Stop", "Стоп"), self.t("Start", "Старт"));
        let both = self.t("Both", "Оба");
        let mut mode = self.cfg.mode;
        let locked = s.mining || s.mining_busy;
        kit::panel(
            ui,
            Some(title),
            |ui| {
                if s.mining_busy {
                    ui.spinner();
                } else if s.mining {
                    if kit::btn(ui, stop, Tone::Pink, true).clicked() {
                        core.stop_mining();
                    }
                } else if kit::btn(ui, start, Tone::Green, true).clicked() {
                    core.start_mining(mode, self.cfg.threads);
                }
                if controls {
                    ui.add_enabled_ui(!locked, |ui| {
                        kit::seg(ui, &mut mode, &[(Mode::Both, both, has_gpu), (Mode::Gpu, "GPU", has_gpu), (Mode::Cpu, "CPU", true)]);
                    });
                }
            },
            |ui| log_lines(ui, s, height, 60, ru),
        );
        if mode != self.cfg.mode {
            self.cfg.mode = mode;
            self.cfg.save(&self.dir);
        }
    }

    fn peers_panel(&mut self, ui: &mut egui::Ui, s: &engine::Snapshot, limit: usize, compact: bool) {
        let p = pal(ui);
        let title = format!("{} · {}", self.t("Peers", "Пиры"), s.peers.len());
        let add = self.t("Add peer", "Добавить");
        let narrow = ui.available_width() < PHONE;
        let mut go = false;
        let empty = if compact {
            self.t("No peers yet. Add one on the Peers tab.", "Пиров пока нет. Добавьте на вкладке «Пиры».")
        } else {
            self.t("No peers yet. Enter a node address below to connect.", "Пиров пока нет. Введите адрес узла ниже, чтобы подключиться.")
        };
        kit::panel(
            ui,
            Some(&title),
            |ui| {
                if compact {
                    go = kit::btn(ui, add, Tone::Plain, true).clicked()
                }
            },
            |ui| {
                if s.peers.is_empty() {
                    kit::pad(ui, |ui| kit::empty(ui, icons::USERS, empty));
                    return;
                }
                let rows = s
                    .peers
                    .iter()
                    .take(limit)
                    .map(|(addr, height, inbound)| {
                        let mut r = vec![mono(addr.to_string(), 12.5)];
                        if !narrow {
                            r.push(mono(if *inbound { "in" } else { "out" }, 12.5).color(p.muted));
                        }
                        let behind = *height < s.height;
                        r.push(mono(height.to_string(), 12.5).color(if behind { p.orange } else { p.text }));
                        r
                    })
                    .collect();
                let mut cols = vec![col(self.t("Address", "Адрес"), 3.0, false)];
                if !narrow {
                    cols.push(col(self.t("Direction", "Направление"), 1.2, false));
                }
                cols.push(col(self.t("Height", "Высота"), 1.0, true));
                kit::table(ui, &cols, rows);
            },
        );
        if go {
            self.tab = Tab::Peers;
        }
    }

    fn wallet_card(&mut self, ui: &mut egui::Ui, s: &engine::Snapshot) {
        let p = pal(ui);
        let (send, receive) = (self.t("Send", "Отправить"), self.t("Receive", "Получить"));
        let mut go = None;
        kit::panel(
            ui,
            Some(self.t("Wallet", "Кошелёк")),
            |_| {},
            |ui| {
                kit::pad(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    ui.horizontal(|ui| {
                        ui.label(mono_strong(coins(s.spendable), 24.0));
                        ui.label(mono("NTH", 12.0).color(p.muted));
                    });
                    if s.immature > 0 {
                        ui.label(mono(format!("+ {} {}", coins(s.immature), self.t("maturing", "созревает")), 12.5).color(p.muted));
                    }
                    ui.add_space(6.0);
                    ui.columns(2, |c| {
                        let (w0, w1) = (c[0].available_width(), c[1].available_width());
                        if kit::btn_sized(&mut c[0], send, Tone::Green, true, w0).clicked() {
                            go = Some(WalletView::Send);
                        }
                        if kit::btn_sized(&mut c[1], receive, Tone::Orange, true, w1).clicked() {
                            go = Some(WalletView::Receive);
                        }
                    });
                })
            },
        );
        if let Some(view) = go {
            self.tab = Tab::Wallet;
            self.wallet_view = view;
        }
    }

    fn machine(&self, ui: &mut egui::Ui, core: &Core) {
        let p = pal(ui);
        let (listen, listen_color) = match (core.listen, &core.listen_error) {
            (Some(a), _) => (format!(":{}", a.port()), p.green),
            (None, Some(_)) => (self.t("port is taken", "порт занят").to_string(), p.orange),
            (None, None) => (self.t("off", "выкл.").to_string(), p.muted),
        };
        // What peers report our address to be; only meaningful when we accept peers.
        let (outside, outside_color) = match (core.listen, core.node.advertised()) {
            (Some(_), Some(a)) => (a.to_string(), p.green),
            (Some(_), None) => (self.t("asking peers…", "узнаю у пиров…").to_string(), p.muted),
            (None, _) => ("—".to_string(), p.muted),
        };
        let rows = [
            (self.t("data", "данные"), core.dir.display().to_string(), p.text),
            (self.t("listen", "входящие"), listen, listen_color),
            (self.t("address", "адрес в сети"), outside, outside_color),
            (self.t("uptime", "работает"), duration(engine::now().saturating_sub(core.started), self.ru()), p.text),
            (self.t("network", "сеть"), core.net.name.to_string(), p.orange),
            (self.t("version", "версия"), env!("CARGO_PKG_VERSION").to_string(), p.text),
        ];
        kit::panel(
            ui,
            Some(self.t("This machine", "Этот компьютер")),
            |_| {},
            |ui| {
                kit::pad(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 3.0;
                    for (k, v, c) in rows {
                        ui.horizontal(|ui| {
                            ui.label(mono(k, 12.5).color(p.muted));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.add(egui::Label::new(mono(v, 12.5).color(c)).truncate());
                            });
                        });
                    }
                })
            },
        );
    }

    // ── Wallet ──

    fn wallet_tab(&mut self, ui: &mut egui::Ui, core: &Core, s: &engine::Snapshot) {
        let p = pal(ui);
        let width = ui.available_width();
        ui.spacing_mut().item_spacing.y = 12.0;
        self.balance_strip(ui, s);
        let items = [
            (WalletView::Activity, self.t("Activity", "Операции")),
            (WalletView::Send, self.t("Send", "Отправить")),
            (WalletView::Receive, self.t("Receive", "Получить")),
            (WalletView::Addresses, self.t("Addresses", "Адреса")),
            (WalletView::Coins, self.t("Coins (UTXO)", "Монеты (UTXO)")),
            (WalletView::Contracts, self.t("Contracts", "Контракты")),
        ];
        let strip = ui.scope(|ui| {
            egui::ScrollArea::horizontal()
                .id_salt("wallet-views")
                .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden)
                .show(ui, |ui| ui.horizontal(|ui| tab_strip(ui, &mut self.wallet_view, &items, 34.0)).inner)
        });
        let r = strip.response.rect;
        ui.painter().hline(egui::Rangef::new(r.left(), r.left() + width), r.bottom() - 0.5, egui::Stroke::new(1.0, p.line));
        if strip.inner.inner {
            self.wallet_note = None;
        }
        let wide = width >= WIDE;
        match self.wallet_view {
            WalletView::Activity => {
                let open = self.media.open.clone().and_then(|id| s.activity.iter().position(|r| r.txid == id));
                match open {
                    Some(i) if wide => {
                        ui.columns(2, |c| {
                            self.activity_panel(&mut c[0], s);
                            self.payment_details(&mut c[1], &s.activity[i]);
                        });
                    }
                    Some(i) => {
                        self.payment_details(ui, &s.activity[i]);
                        self.activity_panel(ui, s);
                    }
                    None => self.activity_panel(ui, s),
                }
            }
            WalletView::Send => {
                if wide {
                    ui.columns(2, |c| {
                        self.send_panel(&mut c[0], core, s);
                        self.spend_from(&mut c[1], s);
                    });
                } else {
                    self.send_panel(ui, core, s);
                    self.spend_from(ui, s);
                }
            }
            WalletView::Receive => {
                if wide {
                    ui.columns(2, |c| {
                        self.receive_panel(&mut c[0], s);
                        self.address_picker(&mut c[1], core, s);
                    });
                } else {
                    self.receive_panel(ui, s);
                    self.address_picker(ui, core, s);
                }
            }
            WalletView::Addresses => self.addresses_panel(ui, core, s),
            WalletView::Coins => self.coins_panel(ui, s),
            WalletView::Contracts => self.contracts_tab(ui, core, s),
        }
    }

    /// Balance, maturing coins, addresses and outputs in one bordered strip.
    fn balance_strip(&self, ui: &mut egui::Ui, s: &engine::Snapshot) {
        let p = pal(ui);
        let pending: u64 = s.utxos.iter().filter(|u| u.reserved).map(|u| u.value).sum();
        let items = [
            (self.t("balance, NTH", "баланс, NTH"), coins(s.spendable), p.green),
            (self.t("maturing", "созревает"), coins(s.immature), if s.immature > 0 { p.orange } else { p.muted }),
            (self.t("in waiting payments", "в ожидающих"), coins(pending), if pending > 0 { p.orange } else { p.muted }),
            (self.t("addresses · coins", "адреса · монеты"), format!("{} · {}", s.addresses.len().max(1), s.utxos.len()), p.text),
        ];
        if ui.available_width() < PHONE {
            kit::stats(ui, &items[..2]);
            kit::stats(ui, &items[2..]);
        } else {
            kit::stats(ui, &items);
        }
    }

    /// Next to the send form: which addresses the payment can take coins from.
    fn spend_from(&self, ui: &mut egui::Ui, s: &engine::Snapshot) {
        let p = pal(ui);
        let note = self.t(
            "A payment takes coins from any of your addresses, largest first. Change returns to the primary address (#0). Mined coins can be spent once they mature.",
            "Платёж берёт монеты с любых ваших адресов, начиная с крупных. Сдача возвращается на основной адрес (#0). Намайненные монеты можно тратить после созревания.",
        );
        kit::panel(
            ui,
            Some(self.t("Spends from", "Списание с")),
            |_| {},
            |ui| {
                let rows = s
                    .addresses
                    .iter()
                    .enumerate()
                    .filter(|(_, a)| a.coins > 0)
                    .map(|(i, a)| vec![mono(format!("#{i}"), 12.5).color(p.muted), mono(short(&a.address, 8), 12.5), mono(coins(a.spendable), 12.5).color(p.green)])
                    .collect::<Vec<_>>();
                if rows.is_empty() {
                    kit::pad(ui, |ui| kit::empty(ui, icons::COINS, self.t("No coins yet.", "Монет пока нет.")));
                } else {
                    kit::table(ui, &[col("#", 0.4, false), col(self.t("Address", "Адрес"), 2.4, false), col(self.t("Spendable", "Доступно"), 1.4, true)], rows);
                }
                kit::pad(ui, |ui| ui.label(RichText::new(note).color(p.muted).size(12.5)));
            },
        );
    }

    fn receive_panel(&mut self, ui: &mut egui::Ui, s: &engine::Snapshot) {
        let p = pal(ui);
        let Some(row) = s.addresses.get(self.receive_index).or(s.addresses.first()) else {
            kit::panel(
                ui,
                Some(self.t("Receive", "Получить")),
                |_| {},
                |ui| {
                    kit::pad(ui, |ui| {
                        ui.spinner();
                    })
                },
            );
            return;
        };
        let index = s.addresses.iter().position(|a| a.address == row.address).unwrap_or(0);
        let address = row.address.clone();
        let copied = self.copied.as_deref() == Some(address.as_str());
        let copy = if copied { self.t("Copied", "Скопировано") } else { self.t("Copy address", "Копировать адрес") };
        let note = if index == 0 {
            self.t("Primary address: mining rewards and change arrive here too.", "Основной адрес: сюда же приходят награды за майнинг и сдача.")
        } else {
            self.t(
                "Any address can be given out many times; a fresh one per payer keeps payments apart.",
                "Любой адрес можно давать много раз; отдельный адрес на каждого плательщика помогает различать платежи.",
            )
        };
        let title = format!("{} · #{index}", self.t("Receive", "Получить"));
        let mut copy_now = false;
        kit::panel(
            ui,
            Some(&title),
            |_| {},
            |ui| {
                kit::pad(ui, |ui| {
                    let qr = ui.available_width().min(220.0);
                    ui.vertical_centered(|ui| kit::qr(ui, &address, qr));
                    ui.add(egui::Label::new(mono(&address, 12.0)).wrap());
                    ui.horizontal_wrapped(|ui| {
                        copy_now = kit::btn(ui, copy, if copied { Tone::Green } else { Tone::Orange }, true).clicked();
                        ui.label(mono(format!("{} {} NTH", self.t("holds", "на адресе"), coins(row.spendable + row.immature)), 12.5).color(p.muted));
                    });
                    ui.label(RichText::new(note).color(p.muted).size(12.5));
                })
            },
        );
        if copy_now {
            ui.ctx().copy_text(address.clone());
            self.copied = Some(address);
        }
    }

    /// Choose which address to show, or make a new one.
    fn address_picker(&mut self, ui: &mut egui::Ui, core: &Core, s: &engine::Snapshot) {
        let p = pal(ui);
        let new = self.t("New address", "Новый адрес");
        let mut make = false;
        let mut pick = None;
        kit::panel(
            ui,
            Some(self.t("Your addresses", "Ваши адреса")),
            |ui| make = kit::btn(ui, new, Tone::Green, true).clicked(),
            |ui| {
                egui::ScrollArea::vertical().id_salt("pick").max_height(300.0).show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    for (i, a) in s.addresses.iter().enumerate() {
                        let on = i == self.receive_index;
                        let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 30.0), egui::Sense::click());
                        if on || resp.hovered() {
                            ui.painter().rect_filled(rect, 0.0, p.raise);
                        }
                        if on {
                            ui.painter().rect_filled(egui::Rect::from_min_size(rect.min, egui::vec2(2.0, rect.height())), 0.0, p.green);
                        }
                        let font = egui::FontId::monospace(12.5);
                        ui.painter().text(rect.left_center() + egui::vec2(10.0, 0.0), egui::Align2::LEFT_CENTER, format!("#{i}"), font.clone(), p.muted);
                        let keep = if rect.width() < 420.0 { 6 } else { 12 };
                        ui.painter().text(rect.left_center() + egui::vec2(46.0, 0.0), egui::Align2::LEFT_CENTER, short(&a.address, keep), font.clone(), p.text);
                        ui.painter().text(rect.right_center() - egui::vec2(10.0, 0.0), egui::Align2::RIGHT_CENTER, coins(a.spendable + a.immature), font, if a.coins > 0 { p.green } else { p.muted });
                        ui.painter().hline(rect.x_range(), rect.bottom() - 0.5, egui::Stroke::new(1.0, p.line));
                        if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                            pick = Some(i);
                        }
                    }
                });
                if let Some((is_err, text)) = &self.wallet_note {
                    kit::pad(ui, |ui| ui.label(RichText::new(text).color(if *is_err { p.pink } else { p.green })));
                }
            },
        );
        if let Some(i) = pick {
            self.receive_index = i;
        }
        if make {
            self.make_address(core);
        }
    }

    fn make_address(&mut self, core: &Core) {
        match core.new_address() {
            Ok(a) => {
                self.receive_index = core.addresses().iter().position(|x| *x == a).unwrap_or(0);
                self.wallet_view = WalletView::Receive;
                self.wallet_note = Some((false, format!("{} #{}", self.t("Made address", "Создан адрес"), self.receive_index)));
            }
            Err(e) => self.wallet_note = Some((true, e.text(self.cfg.lang))),
        }
    }

    fn addresses_panel(&mut self, ui: &mut egui::Ui, core: &Core, s: &engine::Snapshot) {
        let p = pal(ui);
        let narrow = ui.available_width() < NARROW;
        let (new, find) = (self.t("New address", "Новый адрес"), self.t("Find older addresses", "Найти старые адреса"));
        let (mut make, mut scan, mut scan_bottom) = (false, false, false);
        let mut show = None;
        let mut copy = None;
        let title = format!("{} · {}", self.t("Addresses", "Адреса"), s.addresses.len());
        kit::panel(
            ui,
            Some(&title),
            |ui| {
                make = kit::btn(ui, new, Tone::Green, true).clicked();
                if !narrow {
                    scan = kit::btn(ui, find, Tone::Plain, true)
                        .on_hover_text(
                            self.t("After a restore: look at the first 100 addresses of the phrase for coins.", "После восстановления: проверить первые 100 адресов фразы на наличие монет."),
                        )
                        .clicked();
                }
            },
            |ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                let heads = [("#", 0.3, false), (self.t("Address", "Адрес"), 3.6, false), (self.t("Balance", "Баланс"), 1.3, true), (self.t("Coins", "Монет"), 0.6, true), ("", 1.6, true)];
                let total: f32 = heads.iter().filter(|h| !narrow || h.0 != self.t("Coins", "Монет")).map(|h| h.1).sum();
                let w = ui.available_width() - 20.0;
                let row = |ui: &mut egui::Ui, cells: &mut dyn FnMut(&mut egui::Ui, usize, f32)| {
                    egui::Frame::new().inner_margin(egui::Margin::symmetric(10, 0)).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.set_min_height(30.0);
                            ui.spacing_mut().item_spacing.x = 0.0;
                            for (i, h) in heads.iter().enumerate() {
                                if narrow && i == 3 {
                                    continue;
                                }
                                let cw = w * h.1 / total;
                                ui.allocate_ui_with_layout(egui::vec2(cw, 30.0), if h.2 { Layout::right_to_left(Align::Center) } else { Layout::left_to_right(Align::Center) }, |ui| {
                                    ui.set_min_size(egui::vec2(cw, 30.0));
                                    cells(ui, i, cw);
                                });
                            }
                        });
                    });
                    kit::hline(ui);
                };
                row(ui, &mut |ui, i, _| {
                    ui.label(caps(ui, heads[i].0));
                });
                for (n, a) in s.addresses.iter().enumerate() {
                    row(ui, &mut |ui, i, cw| match i {
                        0 => {
                            ui.label(mono(format!("#{n}"), 12.5).color(p.muted));
                        }
                        1 => {
                            let keep = ((cw / 7.0) as usize).saturating_sub(4) / 2;
                            let text = if keep * 2 + 1 >= a.address.len() { a.address.clone() } else { short(&a.address, keep.max(4)) };
                            ui.label(mono(text, 12.5)).on_hover_text(&a.address);
                        }
                        2 => {
                            if a.immature > 0 {
                                ui.label(mono(format!("+{}", coins(a.immature)), 12.5).color(p.orange));
                                ui.add_space(6.0);
                            }
                            ui.label(mono(coins(a.spendable), 12.5).color(if a.spendable > 0 { p.green } else { p.muted }));
                        }
                        3 => {
                            ui.label(mono(a.coins.to_string(), 12.5));
                        }
                        _ => {
                            ui.spacing_mut().item_spacing.x = 4.0;
                            let copied = self.copied.as_deref() == Some(a.address.as_str());
                            if kit::btn(ui, "QR", Tone::Orange, true).clicked() {
                                show = Some(n);
                            }
                            if kit::btn(ui, if copied { "✓" } else { self.t("Copy", "Копир.") }, if copied { Tone::Green } else { Tone::Plain }, true).clicked() {
                                copy = Some(a.address.clone());
                            }
                        }
                    });
                }
                if let Some((is_err, text)) = &self.wallet_note {
                    kit::pad(ui, |ui| ui.label(RichText::new(text).color(if *is_err { p.pink } else { p.green })));
                }
                kit::pad(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 8.0;
                    ui.label(
                        RichText::new(self.t(
                            "Every address comes from the same 24-word phrase, so the phrase restores all of them. They share one balance.",
                            "Все адреса получены из одной фразы из 24 слов, поэтому фраза восстанавливает их все. Баланс у них общий.",
                        ))
                        .color(p.muted)
                        .size(12.5),
                    );
                    if narrow {
                        scan_bottom = kit::btn(ui, find, Tone::Plain, true).clicked();
                    }
                });
            },
        );
        if let Some(a) = copy {
            ui.ctx().copy_text(a.clone());
            self.copied = Some(a);
        }
        if let Some(n) = show {
            self.receive_index = n;
            self.wallet_view = WalletView::Receive;
        }
        if make {
            self.make_address(core);
            self.wallet_view = WalletView::Addresses;
        }
        if scan || scan_bottom {
            self.wallet_note = Some(match core.rescan(100) {
                Ok((found, count)) => (
                    false,
                    if self.ru() {
                        format!("Проверено 100 адресов: найдено выходов {found}, адресов в работе {count}.")
                    } else {
                        format!("Looked at 100 addresses: {found} unspent outputs, {count} addresses in use.")
                    },
                ),
                Err(e) => (true, e.text(self.cfg.lang)),
            });
        }
    }

    /// Every unspent output of the wallet: what a payment can be built from.
    fn coins_panel(&self, ui: &mut egui::Ui, s: &engine::Snapshot) {
        let p = pal(ui);
        let narrow = ui.available_width() < NARROW;
        let title = format!("{} · {}", self.t("Unspent outputs", "Непотраченные выходы"), s.utxos.len());
        kit::panel(
            ui,
            Some(&title),
            |_| {},
            |ui| {
                if s.utxos.is_empty() {
                    kit::pad(ui, |ui| kit::empty(ui, icons::COINS, self.t("No coins yet. Start mining or receive a payment.", "Монет пока нет. Включите майнинг или получите платёж.")));
                    return;
                }
                let rows = s
                    .utxos
                    .iter()
                    .take(300)
                    .map(|u| {
                        let (word, color) = if u.reserved {
                            (self.t("spending", "тратится"), p.orange)
                        } else if u.maturing {
                            (self.t("maturing", "созревает"), p.orange)
                        } else {
                            (self.t("spendable", "доступна"), p.green)
                        };
                        let source = if u.coinbase { self.t("reward", "награда") } else { self.t("payment", "платёж") };
                        let mut cells = vec![mono(format!("{}…:{}", &u.txid[..if narrow { 8 } else { 16 }], u.vout), 12.5)];
                        if !narrow {
                            cells.push(mono(format!("#{}", u.address), 12.5).color(p.muted));
                            cells.push(mono(source, 12.5).color(if u.coinbase { p.yellow } else { p.muted }));
                        }
                        cells.push(mono(coins(u.value), 12.5).color(if u.maturing || u.reserved { p.muted } else { p.text }));
                        cells.push(mono(u.confirmations.to_string(), 12.5).color(p.muted));
                        cells.push(kit::sans_strong(word, 12.5).color(color));
                        cells
                    })
                    .collect();
                let mut cols = vec![col(self.t("Output", "Выход"), 2.2, false)];
                if !narrow {
                    cols.push(col(self.t("Address", "Адрес"), 0.6, false));
                    cols.push(col(self.t("Source", "Откуда"), 0.9, false));
                }
                cols.push(col(self.t("Amount", "Сумма"), 1.3, true));
                cols.push(col(self.t("Conf.", "Подтв."), 0.7, true));
                cols.push(col(self.t("State", "Статус"), 1.1, true));
                kit::table(ui, &cols, rows);
                kit::pad(ui, |ui| {
                    ui.label(
                        RichText::new(self.t(
                            "Each line is a coin you can spend whole: a payment uses as many as it needs and returns the change as a new one.",
                            "Каждая строка — монета, которая тратится целиком: платёж берёт столько, сколько нужно, а сдача возвращается новой монетой.",
                        ))
                        .color(p.muted)
                        .size(12.5),
                    );
                });
            },
        );
    }

    /// The fee speed as the engine takes it, or why the custom rate cannot be used.
    fn fee_speed(&self) -> Result<FeeSpeed, String> {
        Ok(match self.send.speed {
            Speed::Slow => FeeSpeed::Slow,
            Speed::Normal => FeeSpeed::Normal,
            Speed::Fast => FeeSpeed::Fast,
            Speed::Custom => match self.send.custom_rate.trim().parse::<u64>() {
                Ok(r) if r > 0 => FeeSpeed::Manual(r),
                _ => return Err(self.t("Fee: type a whole number of units per 1000 bytes, like 50.", "Комиссия: введите целое число единиц за 1000 байт, например 50.").into()),
            },
        })
    }

    /// The rate the payment would be priced at now, to notice when it moves.
    fn rate_now(&self, s: &engine::Snapshot) -> u64 {
        match self.send.speed {
            Speed::Slow => s.fee_rates[0],
            Speed::Normal => s.fee_rates[1],
            Speed::Fast => s.fee_rates[2],
            Speed::Custom => self.send.custom_rate.trim().parse().unwrap_or(0),
        }
    }

    /// The memo bytes: the note, or the attached file with the note inside it.
    fn send_memo(&self) -> Result<Vec<u8>, String> {
        let ru = self.ru();
        match &self.send.file {
            Some(f) => Attachment { note: self.send.memo.clone(), ..f.attachment.clone() }.encode().map_err(|e| match e {
                nothings_chain::attachment::AttachError::TooLarge(n) => {
                    if ru {
                        format!("Файл вместе с заметкой не помещается: {} из {}. Сократите заметку.", media::size_text(n), media::size_text(nothings_chain::attachment::MAX_MEMO_BYTES))
                    } else {
                        format!("The file and the note do not fit together: {} of {}. Shorten the note.", media::size_text(n), media::size_text(nothings_chain::attachment::MAX_MEMO_BYTES))
                    }
                }
                nothings_chain::attachment::AttachError::Empty => self.t("The file is empty.", "Файл пустой.").into(),
            }),
            None => Ok(self.send.memo.as_bytes().to_vec()),
        }
    }

    fn price(&self, core: &Core) -> Result<engine::Quote, String> {
        let speed = self.fee_speed()?;
        let memo = self.send_memo()?;
        let r = engine::SendRequest { to: &self.send.to, amount: &self.send.amount, memo: &memo, speed, all: self.send.all };
        core.prepare_send(&r).map_err(|e| e.text(self.cfg.lang))
    }

    fn send_panel(&mut self, ui: &mut egui::Ui, core: &Core, s: &engine::Snapshot) {
        let p = pal(ui);
        let ru = self.ru();
        let sealed = engine::wallet_sealed(&self.dir);
        // The network's fee rate moves with the pool, and new nonblocks change the coins: a
        // payment on review is priced again whenever either changes, never sent at a stale fee.
        let mut repriced_now = false;
        let rate_now = self.rate_now(s);
        if let Some(q) = &self.send.quote
            && self.send.priced_at != (rate_now, s.height)
        {
            let old = q.fee;
            self.send.priced_at = (rate_now, s.height);
            match self.price(core) {
                Ok(q) => {
                    if q.fee != old {
                        self.send.repriced = Some((old, q.fee));
                        repriced_now = true;
                    }
                    self.send.quote = Some(q);
                }
                Err(e) => {
                    self.send.forget();
                    self.send.note = Some((true, e));
                }
            }
        }
        let reviewing = self.send.quote.is_some();
        let hint = address_hint(self.net);
        let spacing = self.net_params_spacing(core);
        let mut action: Option<bool> = None; // Some(true) = review or confirm, Some(false) = cancel
        let (mut pick_file, mut drop_file) = (false, false);
        kit::panel(
            ui,
            Some(self.t("Send", "Отправить")),
            |_| {},
            |ui| {
                kit::pad(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 6.0;
                    let w = ui.available_width();
                    ui.label(caps(ui, self.t("To", "Кому")));
                    ui.add_enabled_ui(!reviewing, |ui| kit::field(ui, &mut self.send.to, w, hint));
                    ui.add_space(10.0);
                    ui.label(caps(ui, self.t("Amount, NTH", "Сумма, NTH")));
                    ui.horizontal(|ui| {
                        ui.add_enabled_ui(!reviewing && !self.send.all, |ui| {
                            let hint = if self.send.all { self.t("everything", "всё") } else { "0.0" };
                            kit::field(ui, &mut self.send.amount, 200.0_f32.min(w), hint)
                        });
                        let (label, tip) = (
                            self.t("Send everything", "Отправить всё"),
                            self.t(
                                "Every spendable coin goes; the fee is taken from the amount and nothing comes back as change.",
                                "Уходят все доступные монеты; комиссия вычитается из суммы, сдачи нет.",
                            ),
                        );
                        ui.add_enabled_ui(!reviewing, |ui| {
                            ui.checkbox(&mut self.send.all, label).on_hover_text(tip);
                        });
                    });
                    if self.send.all {
                        ui.label(
                            RichText::new(if ru {
                                format!("Доступно {} NTH; получатель получит это минус комиссию.", coins(s.spendable))
                            } else {
                                format!("{} NTH available; the recipient gets that minus the fee.", coins(s.spendable))
                            })
                            .color(p.muted)
                            .size(12.5),
                        );
                    }
                    ui.add_space(10.0);
                    ui.label(caps(ui, self.t("Note (optional, visible to everyone)", "Заметка (необязательно, видна всем)")));
                    ui.add_enabled_ui(!reviewing, |ui| kit::field(ui, &mut self.send.memo, w, ""));
                    // The file.
                    ui.add_space(10.0);
                    match &self.send.file {
                        None => {
                            ui.horizontal_wrapped(|ui| {
                                pick_file = ui.add_enabled_ui(!reviewing, |ui| kit::btn(ui, self.t("Attach a file or picture…", "Прикрепить файл или картинку…"), Tone::Plain, true).clicked()).inner;
                                ui.label(RichText::new(self.t("or drop it on the window", "или перетащите его в окно")).color(p.muted).size(12.5));
                            });
                        }
                        Some(f) => {
                            egui::Frame::new().fill(p.raise).corner_radius(6).inner_margin(egui::Margin::symmetric(12, 10)).show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.spacing_mut().item_spacing.y = 2.0;
                                        ui.label(kit::sans_strong(&f.attachment.name, 13.5));
                                        let how = match f.reencoded {
                                            Some((w, h, _)) => {
                                                if ru {
                                                    format!("{} → {} · уменьшено до {w}×{h}", media::size_text(f.original_bytes), media::size_text(f.memo.len()))
                                                } else {
                                                    format!("{} → {} · scaled to {w}×{h}", media::size_text(f.original_bytes), media::size_text(f.memo.len()))
                                                }
                                            }
                                            None if f.memo.len() + 64 < f.original_bytes => {
                                                format!("{} → {} {}", media::size_text(f.original_bytes), media::size_text(f.memo.len()), self.t("compressed", "после сжатия"))
                                            }
                                            None => media::size_text(f.memo.len()),
                                        };
                                        ui.label(mono(how, 12.5).color(p.muted));
                                    });
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        drop_file = ui.add_enabled_ui(!reviewing, |ui| kit::btn(ui, self.t("Remove", "Убрать"), Tone::Plain, true).clicked()).inner;
                                    });
                                });
                            });
                        }
                    }
                    ui.label(
                        RichText::new(self.t(
                            "Pictures are made smaller to fit; other files must fit in 32 KB after compression. Notes and files stay in the chain for good and anyone can read them.",
                            "Картинки уменьшаются сами; другие файлы должны уместиться в 32 КБ после сжатия. Заметки и файлы навсегда остаются в цепочке, и их может прочитать любой.",
                        ))
                        .color(p.muted)
                        .size(12.0),
                    );
                    // The fee.
                    ui.add_space(10.0);
                    ui.label(caps(ui, self.t("Fee", "Комиссия")));
                    let speeds = [
                        (Speed::Slow, self.t("Slow", "Медленная"), true),
                        (Speed::Normal, self.t("Normal", "Обычная"), true),
                        (Speed::Fast, self.t("Fast", "Быстрая"), true),
                        (Speed::Custom, self.t("Custom", "Своя"), true),
                    ];
                    ui.add_enabled_ui(!reviewing, |ui| kit::seg(ui, &mut self.send.speed, &speeds));
                    let minutes = |blocks: u64| (blocks * spacing).div_ceil(60);
                    let line = match self.send.speed {
                        Speed::Slow => Some((s.fee_rates[0], minutes(6))),
                        Speed::Normal => Some((s.fee_rates[1], minutes(2))),
                        Speed::Fast => Some((s.fee_rates[2], minutes(1))),
                        Speed::Custom => None,
                    };
                    match line {
                        Some((rate, min)) => {
                            let text = if ru {
                                format!("{rate} единиц за 1000 байт · обычно в течение ~{min} мин")
                            } else {
                                format!("{rate} units per 1000 bytes · usually within ~{min} min")
                            };
                            ui.label(RichText::new(text).color(p.muted).size(12.5));
                        }
                        None => {
                            ui.horizontal(|ui| {
                                ui.add_enabled_ui(!reviewing, |ui| kit::field(ui, &mut self.send.custom_rate, 120.0, &s.fee_rates[1].to_string()));
                                ui.label(
                                    RichText::new(if ru {
                                        format!("единиц за 1000 байт; сейчас обычная {}, быстрая {}", s.fee_rates[1], s.fee_rates[2])
                                    } else {
                                        format!("units per 1000 bytes; now normal {}, fast {}", s.fee_rates[1], s.fee_rates[2])
                                    })
                                    .color(p.muted)
                                    .size(12.5),
                                );
                            });
                        }
                    }
                    ui.add_space(12.0);
                    if let Some(q) = &self.send.quote {
                        kit::stats(
                            ui,
                            &[
                                (self.t("Recipient gets", "Получатель получит"), coins(q.amount), p.text),
                                (self.t("Fee", "Комиссия"), coins(q.fee), if self.send.repriced.is_some() { p.orange } else { p.text }),
                                (self.t("Total", "Итого"), coins(q.amount + q.fee), p.green),
                            ],
                        );
                        if let Some((old, new)) = self.send.repriced {
                            let text = if ru {
                                format!("Комиссия пересчитана: {} → {} NTH (изменилась ставка сети или монеты). Проверьте и подтвердите.", coins(old), coins(new))
                            } else {
                                format!("Fee updated: {} → {} NTH (the network rate or the coins changed). Check it and confirm.", coins(old), coins(new))
                            };
                            ui.label(RichText::new(text).color(p.orange).size(12.5));
                        }
                        // A fee out of proportion is almost always a typo.
                        if q.fee.saturating_mul(20) > q.amount || q.rate > s.fee_rates[2].saturating_mul(10) {
                            ui.label(
                                RichText::new(self.t(
                                    "The fee is high for this payment. Check the fee setting before you confirm.",
                                    "Комиссия велика для этого платежа. Проверьте настройку комиссии перед подтверждением.",
                                ))
                                .color(p.orange)
                                .size(12.5),
                            );
                        }
                        ui.label(RichText::new(self.t("Payments cannot be undone once sent.", "Отправленный платёж нельзя отменить.")).color(p.muted).size(12.5));
                        if sealed {
                            let hint = self.t("Wallet password", "Пароль кошелька");
                            let r = security::secret_field(ui, &mut self.send.password, 280.0_f32.min(w), hint);
                            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                action = Some(true);
                            }
                        }
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            if kit::btn(ui, self.t("Confirm and send", "Подтвердить и отправить"), Tone::Green, !sealed || !self.send.password.is_empty()).clicked() {
                                action = Some(true);
                            }
                            if kit::btn(ui, self.t("Cancel", "Отмена"), Tone::Plain, true).clicked() {
                                action = Some(false);
                            }
                        });
                    } else if kit::btn(ui, self.t("Review payment", "Проверить платёж"), Tone::Green, true).clicked() {
                        action = Some(true);
                    }
                    if let Some((is_err, text)) = &self.send.note {
                        ui.label(RichText::new(text).color(if *is_err { p.pink } else { p.green }).size(13.0));
                    }
                })
            },
        );
        if pick_file && let Some(path) = rfd::FileDialog::new().set_title(self.t("Attach a file", "Прикрепить файл")).pick_file() {
            self.attach(&path);
        }
        if drop_file {
            self.send.file = None;
        }
        if repriced_now && action == Some(true) {
            action = None; // the click was on the old fee
        }
        match (action, self.send.quote.is_some()) {
            (Some(true), true) => {
                if sealed && !engine::check_password(&self.dir, &self.send.password) {
                    self.send.password = Default::default();
                    self.send.note = Some((true, engine::PasswordError::Wrong.text(self.cfg.lang)));
                    return;
                }
                let q = self.send.quote.take().expect("quote");
                let (amount, fee) = (q.amount, q.fee);
                match core.send_quote(q) {
                    Ok(id) => {
                        self.send = SendForm { speed: self.send.speed, custom_rate: std::mem::take(&mut self.send.custom_rate), ..SendForm::default() };
                        let text = if ru { format!("Отправлено. Транзакция {}…", &id[..16]) } else { format!("Sent. Transaction {}…", &id[..16]) };
                        self.send.note = Some((false, text.clone()));
                        self.notes.push(
                            Kind::Good,
                            if ru { format!("Отправлено {} NTH", coins(amount)) } else { format!("Sent {} NTH", coins(amount)) },
                            if ru {
                                format!("Комиссия {} NTH. Ждёт подтверждения в блоке.", coins(fee))
                            } else {
                                format!("Fee {} NTH. Waiting to be confirmed in a block.", coins(fee))
                            },
                        );
                    }
                    Err(e) => {
                        self.send.password = Default::default();
                        let text = e.text(self.cfg.lang);
                        self.notes.push(Kind::Error, self.t("Not sent", "Не отправлено"), text.clone());
                        self.send.note = Some((true, text));
                    }
                }
            }
            (Some(true), false) => {
                self.send.note = None;
                match self.price(core) {
                    Ok(q) => {
                        self.send.priced_at = (self.rate_now(s), s.height);
                        self.send.repriced = None;
                        self.send.quote = Some(q);
                    }
                    Err(e) => self.send.note = Some((true, e)),
                }
            }
            (Some(false), _) => self.send.forget(),
            _ => {}
        }
    }

    /// Seconds between nonblocks on this network.
    fn net_params_spacing(&self, core: &Core) -> u64 {
        core.net.params.target_spacing_secs.max(1)
    }

    fn activity_panel(&mut self, ui: &mut egui::Ui, s: &engine::Snapshot) {
        let p = pal(ui);
        let narrow = ui.available_width() < NARROW;
        let mut picked = None;
        let mut go = None;
        kit::panel(
            ui,
            Some(self.t("Activity", "Операции")),
            |_| {},
            |ui| {
                if s.activity.is_empty() {
                    kit::pad(ui, |ui| {
                        kit::icon(ui, icons::INBOX, 28.0, p.muted);
                        ui.label(kit::sans_strong(self.t("No payments yet", "Платежей пока нет"), 15.0));
                        ui.label(kit::muted(
                            ui,
                            self.t("Share your address to get paid, or mine to earn the first coins.", "Дайте свой адрес, чтобы вам заплатили, или майните, чтобы заработать первые монеты."),
                        ));
                        ui.horizontal_wrapped(|ui| {
                            if kit::btn(ui, self.t("Show my address", "Показать мой адрес"), Tone::Green, true).clicked() {
                                go = Some(true);
                            }
                            if kit::btn(ui, self.t("Start mining", "Начать майнинг"), Tone::Plain, true).clicked() {
                                go = Some(false);
                            }
                        });
                    });
                    return;
                }
                let rows = s
                    .activity
                    .iter()
                    .map(|r| {
                        let (word, color, sign) = match r.kind {
                            "mined" => (self.t("reward", "награда"), p.yellow, "+"),
                            "received" => (self.t("in", "приход"), p.green, "+"),
                            "sent" => (self.t("out", "расход"), p.pink, "-"),
                            _ => (self.t("self", "себе"), p.muted, ""),
                        };
                        let money = if r.kind == "sent" {
                            p.pink
                        } else if r.kind == "self" {
                            p.muted
                        } else {
                            p.green
                        };
                        let mut cells = vec![kit::sans_strong(word, 12.5).color(color), mono(format!("{sign}{}", coins(r.amount)), 12.5).color(money)];
                        if !narrow {
                            let file = r.attachment.as_ref().map(|a| format!("{}: {} ", self.t("File", "Файл"), a.name)).unwrap_or_default();
                            let detail = if !r.memo.is_empty() {
                                format!("{file}{}", r.memo)
                            } else if !file.is_empty() {
                                file
                            } else if !r.counterparty.is_empty() {
                                r.counterparty.clone()
                            } else {
                                "—".into()
                            };
                            cells.push(RichText::new(detail).color(if r.attachment.is_some() { p.text } else { p.muted }).size(12.5));
                        }
                        let when = match (r.height, r.time) {
                            (Some(_), Some(t)) if r.confirmations >= 6 => ago(t, self.ru()),
                            (Some(_), _) => format!("{}/6", r.confirmations),
                            _ => self.t("pending", "ожидает").to_string(),
                        };
                        cells.push(mono(when, 12.5).color(if r.height.is_none() { p.orange } else { p.muted }));
                        cells
                    })
                    .collect();
                let mut cols = vec![col(self.t("Type", "Тип"), 1.0, false), col(self.t("Amount", "Сумма"), 1.6, true)];
                if !narrow {
                    cols.push(col(self.t("Counterparty / note", "Кому-от кого / заметка"), 3.0, false));
                }
                cols.push(col(self.t("Age", "Когда"), 0.9, true));
                picked = kit::table_pick(ui, &cols, rows, true);
                kit::pad(ui, |ui| {
                    ui.label(
                        RichText::new(self.t(
                            "Click a payment for its details, the full transaction id and any file sent with it.",
                            "Нажмите на платёж, чтобы увидеть детали, полный номер транзакции и приложенный файл.",
                        ))
                        .color(p.muted)
                        .size(12.0),
                    )
                });
            },
        );
        if let Some(i) = picked {
            self.media.open = s.activity.get(i).map(|r| r.txid.clone());
            self.media.note = None;
        }
        match go {
            Some(true) => self.wallet_view = WalletView::Receive,
            Some(false) => self.tab = Tab::Mining,
            None => {}
        }
    }

    // ── Mining ──

    fn mining_tab(&mut self, ui: &mut egui::Ui, core: &Core, s: &engine::Snapshot, height: f32) {
        let p = pal(ui);
        let has_gpu = self.gpu_name().is_some();
        let (dot, gpu_text, why) = match &*self.gpu.lock().unwrap() {
            GpuInfo::Probing => (p.muted, self.t("looking for a GPU…", "поиск видеокарты…").to_string(), String::new()),
            GpuInfo::Found(n) => (p.green, n.clone(), String::new()),
            GpuInfo::Missing(e) => (p.orange, self.t("no usable GPU (OpenCL): CPU only", "подходящей видеокарты (OpenCL) нет: только CPU").to_string(), e.clone()),
        };
        let locked = s.mining || s.mining_busy;
        let texts = (
            self.t("Mine with", "Майнить на"),
            self.t("CPU threads", "Потоков CPU"),
            self.t("Start mining", "Начать майнинг"),
            self.t("Stop mining", "Остановить"),
            self.t("Start mining when Nothings Core opens", "Начинать майнинг при запуске"),
        );
        let max_threads = std::thread::available_parallelism().map_or(4, |n| n.get());
        ui.spacing_mut().item_spacing.y = 12.0;
        let mut changed = false;
        kit::panel(
            ui,
            Some(self.t("Miner", "Майнер")),
            |_| {},
            |ui| {
                kit::pad(ui, |ui| {
                    let r = ui.horizontal(|ui| {
                        kit::dot(ui, dot);
                        ui.label(mono(gpu_text, 12.5));
                    });
                    if !why.is_empty() {
                        r.response.on_hover_text(why);
                    }
                    ui.add_enabled_ui(!locked, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(caps(ui, texts.0));
                            changed |= kit::seg(ui, &mut self.cfg.mode, &[(Mode::Cpu, "CPU", true), (Mode::Gpu, "GPU", has_gpu), (Mode::Both, "CPU + GPU", has_gpu)]);
                        });
                        if !has_gpu && self.cfg.mode != Mode::Cpu {
                            self.cfg.mode = Mode::Cpu;
                        }
                        if self.cfg.mode != Mode::Gpu {
                            ui.horizontal(|ui| {
                                ui.label(caps(ui, texts.1));
                                changed |= ui.add(egui::Slider::new(&mut self.cfg.threads, 1..=max_threads)).changed();
                            });
                        }
                    });
                    ui.horizontal_wrapped(|ui| {
                        if s.mining_busy {
                            ui.spinner();
                        } else if s.mining {
                            if kit::btn(ui, texts.3, Tone::Pink, true).clicked() {
                                core.stop_mining();
                            }
                        } else if kit::btn(ui, texts.2, Tone::Green, true).clicked() {
                            changed = true;
                            core.start_mining(self.cfg.mode, self.cfg.threads);
                        }
                        changed |= ui.checkbox(&mut self.cfg.mine_on_start, texts.4).changed();
                    });
                })
            },
        );
        if changed {
            self.cfg.save(&self.dir);
        }
        let eta = match s.eta_secs {
            Some(e) if e < 90.0 => format!("{e:.0} s"),
            Some(e) if e < 5400.0 => format!("{:.0} min", e / 60.0),
            Some(e) if e < 172_800.0 => format!("{:.1} h", e / 3600.0),
            Some(e) => format!("{:.1} d", e / 86_400.0),
            None => "—".into(),
        };
        let stats = [
            (self.t("found", "найдено"), s.found.to_string(), p.green),
            (self.t("stale", "устарели"), s.stale.to_string(), if s.stale > 0 { p.pink } else { p.text }),
            (self.t("next block", "до блока"), eta, p.text),
            (self.t("difficulty", "сложность"), format_difficulty(s.difficulty), p.text),
        ];
        let chart_h = (height * 0.32).clamp(70.0, 240.0);
        kit::panel(
            ui,
            Some(self.t("Hashrate", "Хешрейт")),
            |_| {},
            |ui| {
                kit::pad(ui, |ui| {
                    ui.label(mono_strong(if s.mining { rate_text(s.hashrate) } else { "—".into() }, 28.0).color(if s.mining { p.green } else { p.muted }));
                    kit::area(ui, &s.history, engine::HISTORY, p.green, chart_h);
                    ui.add_space(4.0);
                    if ui.available_width() < PHONE {
                        kit::stats(ui, &stats[..2]);
                        ui.add_space(6.0);
                        kit::stats(ui, &stats[2..]);
                    } else {
                        kit::stats(ui, &stats);
                    }
                })
            },
        );
        ui.label(
            RichText::new(
                self.t("Rewards are paid to your address. Mined coins can be spent after some blocks.", "Награды идут на ваш адрес. Намайненные монеты можно тратить через несколько блоков."),
            )
            .color(p.muted)
            .size(12.5),
        );
    }

    // ── Peers ──

    fn peers_tab(&mut self, ui: &mut egui::Ui, core: &Core, s: &engine::Snapshot) {
        let p = pal(ui);
        ui.spacing_mut().item_spacing.y = 12.0;
        self.peers_panel(ui, s, usize::MAX, false);
        let texts = (
            self.t("Connect to a node", "Подключиться к узлу"),
            self.t("Connect", "Подключить"),
            self.t("Saved, retried on every start", "Сохранённые, повторяются при запуске"),
            self.t("Incoming connections are set in Settings.", "Входящие подключения настраиваются в «Настройках»."),
            self.t("Write it like 192.168.0.10:9000", "Формат: 192.168.0.10:9000"),
        );
        let mut connect = false;
        let mut remove = None;
        kit::panel(
            ui,
            Some(texts.0),
            |_| {},
            |ui| {
                kit::pad(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        let r = kit::field(ui, &mut self.new_peer, 240.0, "192.168.0.10:9000");
                        connect = kit::btn(ui, texts.1, Tone::Green, true).clicked() || (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
                    });
                    if let Some(n) = &self.net_note {
                        ui.label(RichText::new(n).color(p.pink));
                    }
                    if !self.cfg.connect.is_empty() {
                        ui.label(caps(ui, texts.2));
                        for (i, c) in self.cfg.connect.iter().enumerate() {
                            ui.horizontal(|ui| {
                                ui.label(mono(c, 12.5));
                                if kit::btn(ui, "✕", Tone::Pink, true).clicked() {
                                    remove = Some(i);
                                }
                            });
                        }
                    }
                    ui.label(RichText::new(texts.3).color(p.muted).size(12.5));
                })
            },
        );
        if connect {
            match self.new_peer.trim().parse::<std::net::SocketAddr>() {
                Ok(a) => {
                    core.node.connect(a);
                    if !self.cfg.connect.contains(&a.to_string()) {
                        self.cfg.connect.push(a.to_string());
                        self.cfg.save(&self.dir);
                    }
                    self.new_peer.clear();
                    self.net_note = None;
                }
                Err(_) => self.net_note = Some(texts.4.to_string()),
            }
        }
        if let Some(i) = remove {
            self.cfg.connect.remove(i);
            self.cfg.save(&self.dir);
        }
        self.reach_panel(ui, core, s);
        self.bans_panel(ui, core, s);
    }

    /// Whether other nodes can dial this one, and where.
    fn reach_panel(&mut self, ui: &mut egui::Ui, core: &Core, s: &engine::Snapshot) {
        let p = pal(ui);
        let ru = self.ru();
        let (color, text) = match (&core.listen, &core.listen_error) {
            (Some(a), _) => (
                p.green,
                if ru {
                    format!("Узел принимает подключения на {a}. Из интернета он доступен, если порт {} перенаправлен на этот компьютер на роутере.", a.port())
                } else {
                    format!("The node accepts connections on {a}. From the internet it is reachable when port {} is forwarded to this computer on the router.", a.port())
                },
            ),
            (None, Some(e)) => (
                p.orange,
                if ru {
                    format!("Входящие подключения не работают: {e}. Порт занят другой программой; смените адрес в «Настройках».")
                } else {
                    format!("Incoming connections are off: {e}. Another program holds the port; change the address in Settings.")
                },
            ),
            (None, None) => (
                p.muted,
                self.t(
                    "Incoming connections are off. The node only dials out. Turn them on in Settings to help the network.",
                    "Входящие подключения выключены, узел только подключается сам. Включите их в «Настройках», чтобы помогать сети.",
                )
                .to_string(),
            ),
        };
        // `s` is the snapshot this frame already holds locked; locking it again would hang.
        let inbound = s.peers.iter().filter(|x| x.2).count();
        kit::panel(
            ui,
            Some(self.t("Reachability", "Доступность")),
            |_| {},
            |ui| {
                kit::pad(ui, |ui| {
                    ui.horizontal_top(|ui| {
                        kit::dot(ui, color);
                        ui.add(egui::Label::new(RichText::new(text).size(13.0)).wrap());
                    });
                    ui.label(RichText::new(if ru { format!("Входящих пиров сейчас: {inbound}.") } else { format!("Peers that dialled in now: {inbound}.") }).color(p.muted).size(12.5));
                })
            },
        );
    }

    /// Addresses the node refuses for a while, and why.
    fn bans_panel(&mut self, ui: &mut egui::Ui, core: &Core, s: &engine::Snapshot) {
        let p = pal(ui);
        let ru = self.ru();
        let mut unban = None;
        let title = format!("{} · {}", self.t("Banned addresses", "Заблокированные адреса"), s.bans.len());
        kit::panel(
            ui,
            Some(&title),
            |_| {},
            |ui| {
                if s.bans.is_empty() {
                    kit::pad(ui, |ui| {
                        kit::empty(
                            ui,
                            icons::SHIELD_CHECK,
                            self.t("None. A node that breaks the rules is shut out for a day and shows up here.", "Нет. Узел, нарушающий правила, блокируется на сутки и появляется здесь."),
                        )
                    });
                    return;
                }
                egui::Frame::new().inner_margin(egui::Margin::symmetric(16, 8)).show(ui, |ui| {
                    for (ip, until, why) in &s.bans {
                        ui.horizontal(|ui| {
                            ui.label(mono(ip.to_string(), 12.5));
                            ui.label(RichText::new(format!("{} · {} {} UTC", why, self.t("until", "до"), time_text(*until))).color(p.muted).size(12.5));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if kit::btn(ui, self.t("Unban", "Разблокировать"), Tone::Plain, true).clicked() {
                                    unban = Some(*ip);
                                }
                            });
                        });
                    }
                });
            },
        );
        if let Some(ip) = unban {
            core.unban(ip);
            self.notes.push(Kind::Info, if ru { format!("{ip} разблокирован") } else { format!("{ip} unbanned") }, String::new());
        }
    }

    // ── Settings ──

    fn settings_tab(&mut self, ui: &mut egui::Ui, core: &Core) {
        ui.spacing_mut().item_spacing.y = 16.0;
        if ui.available_width() >= WIDE {
            ui.columns(2, |c| {
                c[0].spacing_mut().item_spacing.y = 16.0;
                c[1].spacing_mut().item_spacing.y = 16.0;
                self.security_panel(&mut c[0]);
                self.look_panel(&mut c[0]);
                self.start_panel(&mut c[0]);
                self.network_panel(&mut c[1]);
                self.updates_panel(&mut c[1]);
                self.data_panel(&mut c[1], core);
            });
        } else {
            self.security_panel(ui);
            self.look_panel(ui);
            self.start_panel(ui);
            self.network_panel(ui);
            self.updates_panel(ui);
            self.data_panel(ui, core);
        }
    }

    /// A caption on the left, the control under it on a narrow window or beside it on a wide one.
    fn setting(ui: &mut egui::Ui, label: &str, hint: &str, control: impl FnOnce(&mut egui::Ui)) {
        let p = pal(ui);
        let stacked = ui.available_width() < 520.0;
        ui.horizontal(|ui| {
            ui.set_min_height(34.0);
            if stacked {
                ui.vertical(|ui| {
                    ui.label(kit::sans_strong(label, 13.0));
                    if !hint.is_empty() {
                        ui.label(RichText::new(hint).color(p.muted).size(12.5));
                    }
                    control(ui);
                });
            } else {
                ui.vertical(|ui| {
                    ui.set_max_width(ui.available_width() * 0.5);
                    ui.label(kit::sans_strong(label, 13.0));
                    if !hint.is_empty() {
                        ui.label(RichText::new(hint).color(p.muted).size(12.5));
                    }
                });
                ui.with_layout(Layout::right_to_left(Align::Center), control);
            }
        });
    }

    fn look_panel(&mut self, ui: &mut egui::Ui) {
        let mut changed = false;
        let texts = (
            self.t("Language", "Язык"),
            self.t("Theme", "Тема"),
            self.t("System follows the light or dark mode of the computer.", "Системная повторяет светлый или тёмный режим компьютера."),
            self.t("Interface scale", "Масштаб интерфейса"),
            self.t("Also Ctrl + and Ctrl −.", "Также Ctrl + и Ctrl −."),
        );
        let themes = [(Theme::System, self.t("System", "Системная"), true), (Theme::Light, self.t("Light", "Светлая"), true), (Theme::Dark, self.t("Dark", "Тёмная"), true)];
        kit::panel(
            ui,
            Some(self.t("Appearance", "Внешний вид")),
            |_| {},
            |ui| {
                kit::pad(ui, |ui| {
                    Self::setting(ui, texts.0, "", |ui| changed |= kit::seg(ui, &mut self.cfg.lang, &[(Lang::En, "English", true), (Lang::Ru, "Русский", true)]));
                    kit::hline(ui);
                    Self::setting(ui, texts.1, texts.2, |ui| changed |= kit::seg(ui, &mut self.cfg.theme, &themes));
                    kit::hline(ui);
                    let labels: Vec<String> = ZOOMS.iter().map(|z| format!("{:.0}%", z * 100.0)).collect();
                    let opts: Vec<(f32, &str, bool)> = ZOOMS.iter().zip(&labels).map(|(z, l)| (*z, l.as_str(), true)).collect();
                    Self::setting(ui, texts.3, texts.4, |ui| changed |= kit::seg(ui, &mut self.cfg.zoom, &opts));
                })
            },
        );
        if changed {
            self.cfg.save(&self.dir);
        }
    }

    fn start_panel(&mut self, ui: &mut egui::Ui) {
        let mut changed = false;
        let (label, hint) = (
            self.t("Mine on start", "Майнить при запуске"),
            self.t("Start the miner as soon as Nothings Core opens, with the settings of the Mining tab.", "Запускать майнер сразу при открытии Nothings Core, с настройками вкладки «Майнинг»."),
        );
        let opts = [(false, self.t("Off", "Выкл."), true), (true, self.t("On", "Вкл."), true)];
        kit::panel(
            ui,
            Some(self.t("Startup", "Запуск")),
            |_| {},
            |ui| {
                kit::pad(ui, |ui| Self::setting(ui, label, hint, |ui| changed |= kit::seg(ui, &mut self.cfg.mine_on_start, &opts)));
            },
        );
        if changed {
            self.cfg.save(&self.dir);
        }
    }

    fn network_panel(&mut self, ui: &mut egui::Ui) {
        let p = pal(ui);
        // The texts name the port of the network this window runs on.
        let port = self.net.default_port().to_string();
        let texts = (
            self.t("Accept incoming connections", "Принимать входящие подключения"),
            self.t(
                "Other nodes can connect to this computer, which makes the network stronger. Windows asks once whether to allow it. From the internet this works when port 9000 is forwarded to this computer on the router. Takes effect after a restart.",
                "Другие ноды смогут подключаться к этому компьютеру, это делает сеть устойчивее. Windows один раз спросит разрешение. Из интернета подключиться смогут, если на роутере порт 9000 перенаправлен на этот компьютер. Вступит в силу после перезапуска.",
            )
            .replace("9000", &port),
            self.t("Saved peers", "Сохранённые пиры"),
            self.t("Retried on every start. Add them on the Peers tab.", "Подключаются при каждом запуске. Добавляются на вкладке «Пиры»."),
        );
        let mut done = false;
        let opts = [(false, self.t("Off", "Выкл."), true), (true, self.t("On", "Вкл."), true)];
        let (addr_label, addr_hint) = (
            self.t("Listen address", "Адрес для входящих"),
            self.t("Empty = every network interface, port 9000. Change it only if that port is taken.", "Пусто = все сетевые интерфейсы, порт 9000. Меняйте, только если этот порт занят.")
                .replace("9000", &port),
        );
        let listen_hint = format!("0.0.0.0:{port}");
        let mut pick = self.net;
        let mut nets = vec![(Network::Mainnet, self.t("Main", "Основная"), true), (Network::Testnet, self.t("Test", "Тестовая"), true)];
        if self.net == Network::Regtest {
            nets.push((Network::Regtest, self.t("Local test", "Локальная"), true));
        }
        let (mut confirm, mut cancel) = (false, false);
        kit::panel(
            ui,
            Some(self.t("Network", "Сеть")),
            |_| {},
            |ui| {
                kit::pad(ui, |ui| {
                    Self::setting(
                        ui,
                        self.t("Which network", "Какая сеть"),
                        self.t(
                            "The test network has coins of no value, for trying things out. The wallet is the same on both.",
                            "В тестовой сети монеты ничего не стоят, она для проб. Кошелёк в обеих сетях один и тот же.",
                        ),
                        |ui| {
                            kit::seg(ui, &mut pick, &nets);
                        },
                    );
                    if let Some(to) = self.switch_to {
                        let text = if self.ru() {
                            format!("Узел остановится и запустится в сети «{}». Цепочки сетей хранятся отдельно, ничего не удаляется.", to.name())
                        } else {
                            format!("The node stops and starts again on {}. Each network keeps its own chain; nothing is deleted.", to.name())
                        };
                        ui.label(RichText::new(text).color(p.orange).size(12.5));
                        ui.horizontal(|ui| {
                            confirm = kit::btn(ui, self.t("Switch and restart", "Переключить и перезапустить"), Tone::Orange, true).clicked();
                            cancel = kit::btn(ui, self.t("Cancel", "Отмена"), Tone::Plain, true).clicked();
                        });
                    }
                    kit::hline(ui);
                    Self::setting(ui, texts.0, &texts.1, |ui| done |= kit::seg(ui, &mut self.cfg.incoming, &opts));
                    if self.cfg.incoming {
                        kit::hline(ui);
                        Self::setting(ui, addr_label, &addr_hint, |ui| done |= kit::field(ui, &mut self.cfg.listen, 200.0, &listen_hint).lost_focus());
                    }
                    kit::hline(ui);
                    let count = self.cfg.connect.len().to_string();
                    Self::setting(ui, texts.2, texts.3, |ui| {
                        ui.label(mono_strong(count, 13.0).color(p.text));
                    });
                })
            },
        );
        if done {
            self.cfg.save(&self.dir);
        }
        if pick != self.net {
            self.switch_to = Some(pick);
        }
        if cancel {
            self.switch_to = None;
        }
        if confirm {
            self.switch_go = self.switch_to.take();
        }
    }

    fn data_panel(&self, ui: &mut egui::Ui, core: &Core) {
        let p = pal(ui);
        let dir = core.dir.clone();
        let rows = [
            (self.t("Network", "Сеть"), core.net.name.to_string(), p.orange),
            (self.t("Version", "Версия"), env!("CARGO_PKG_VERSION").to_string(), p.text),
            (self.t("Running for", "Работает"), duration(engine::now().saturating_sub(core.started), self.ru()), p.text),
        ];
        let open = self.t("Open folder", "Открыть папку");
        let note = self.t(
            "The folder holds the chain, the settings and the recovery phrase file. Keep a paper copy of the phrase; never send the file to anyone.",
            "В папке лежат цепочка, настройки и файл с фразой восстановления. Храните фразу на бумаге; никому не отправляйте этот файл.",
        );
        kit::panel(
            ui,
            Some(self.t("Data", "Данные")),
            |_| {},
            |ui| {
                kit::pad(ui, |ui| {
                    ui.label(caps(ui, self.t("Folder", "Папка")));
                    ui.add(egui::Label::new(mono(dir.display().to_string(), 12.5)).wrap());
                    if kit::btn(ui, open, Tone::Plain, true).clicked() {
                        open_folder(&dir);
                    }
                    ui.add_space(4.0);
                    ui.spacing_mut().item_spacing.y = 4.0;
                    for (k, v, c) in rows {
                        ui.horizontal(|ui| {
                            ui.label(mono(k, 12.5).color(p.muted));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(mono(v, 12.5).color(c));
                            });
                        });
                    }
                    ui.label(RichText::new(note).color(p.muted).size(12.5));
                })
            },
        );
    }

    // ── Log ──

    fn log_tab(&mut self, ui: &mut egui::Ui, s: &engine::Snapshot, height: f32) {
        let p = pal(ui);
        let ru = self.ru();
        let wide = ui.available_width() >= WIDE;
        let blocks = |ui: &mut egui::Ui| {
            kit::panel(
                ui,
                Some(self.t("Latest blocks", "Последние блоки")),
                |_| {},
                |ui| {
                    let rows = s
                        .blocks
                        .iter()
                        .take(if wide { ((height - 90.0) / 30.0).max(6.0) as usize } else { 12 })
                        .map(|b| {
                            vec![
                                mono_strong(b.height.to_string(), 12.5),
                                mono(time_text(b.time), 12.5).color(p.muted),
                                mono(b.txs.to_string(), 12.5),
                                if b.mine { kit::sans_strong(self.t("Yours", "Ваш"), 12.5).color(p.green) } else { mono(&b.hash[..8], 12.5).color(p.muted) },
                            ]
                        })
                        .collect();
                    kit::table(ui, &[col(self.t("Height", "Высота"), 1.0, false), col(self.t("Time UTC", "Время UTC"), 2.2, false), col(self.t("Txs", "Транз."), 0.7, true), col("", 1.2, true)], rows);
                },
            );
        };
        if wide {
            ui.columns(2, |c| {
                kit::panel(&mut c[0], Some(self.t("Node log · UTC", "Журнал узла · UTC")), |_| {}, |ui| log_lines(ui, s, height - 76.0, usize::MAX, ru));
                blocks(&mut c[1]);
            });
        } else {
            ui.spacing_mut().item_spacing.y = 12.0;
            kit::panel(ui, Some(self.t("Node log · UTC", "Журнал узла · UTC")), |_| {}, |ui| log_lines(ui, s, (height * 0.6).max(200.0), usize::MAX, ru));
            blocks(ui);
        }
    }
}

/// The journal, newest at the bottom, scrolled to the end, `height` tall.
fn log_lines(ui: &mut egui::Ui, s: &engine::Snapshot, height: f32, limit: usize, ru: bool) {
    let p: Pal = pal(ui);
    egui::Frame::new().inner_margin(egui::Margin::symmetric(10, 8)).show(ui, |ui| {
        egui::ScrollArea::vertical().id_salt(("log", limit == usize::MAX)).max_height(height).min_scrolled_height(height).stick_to_bottom(true).auto_shrink([false, false]).show(ui, |ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            if s.log.is_empty() {
                ui.label(mono("…", 12.5).color(p.muted));
            }
            let skip = s.log.len().saturating_sub(limit);
            for line in s.log.iter().skip(skip) {
                let (word_color, text_color) = match line.kind {
                    LogKind::Found => (p.green, p.text),
                    LogKind::Block => (p.muted, p.text),
                    LogKind::Peer => (p.orange, p.text),
                    LogKind::Warn => (p.pink, p.pink),
                    LogKind::Info => (p.muted, p.muted),
                };
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.label(mono(clock(line.time), 12.5).color(p.muted));
                    let text = if ru { &line.ru } else { &line.text };
                    let (first, rest) = text.split_once(' ').unwrap_or((text, ""));
                    ui.label(mono_strong(first, 12.5).color(word_color));
                    ui.label(mono(rest, 12.5).color(text_color));
                });
            }
        });
    });
}

fn format_difficulty(d: f64) -> String {
    if d == 0.0 {
        "—".into()
    } else if d >= 0.01 {
        format!("{d:.2}")
    } else {
        format!("{d:.2e}")
    }
}

/// What an address on `net` starts with, as a placeholder in address fields.
pub(crate) fn address_hint(net: Network) -> &'static str {
    match net {
        Network::Mainnet => "Noth…",
        Network::Testnet => "Ntst…",
        Network::Regtest => "Nreg…",
    }
}
