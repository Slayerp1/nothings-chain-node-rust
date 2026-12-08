//! Nothings Core: a desktop wallet and full node in one window, with mining on the CPU, the GPU
//! or both. It runs the same node and miner as the `nothings` command line.
//!
//! ```text
//! nothings-core                 mainnet, data in the folder chosen at the first start
//! nothings-core --testnet       the public test network (coins have no value)
//! nothings-core --regtest       a private test network on this computer
//! nothings-core --dir PATH      use another data folder
//! ```

#![forbid(unsafe_code)]
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod contracts;
mod engine;
mod files;
mod icons;
mod kit;
mod update;

use nothings_chain::network::Network;
use std::path::PathBuf;

fn main() -> eframe::Result {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut take = |flag: &str| args.iter().position(|a| a == flag).map(|i| args.remove(i)).is_some();
    let kind = match (take("--regtest"), take("--testnet")) {
        (true, true) => {
            eprintln!("--regtest and --testnet exclude each other");
            std::process::exit(2);
        }
        (true, false) => Network::Regtest,
        (false, true) => Network::Testnet,
        (false, false) => Network::Mainnet,
    };
    // A folder given on the command line is used as it is; otherwise the one chosen at the
    // first start, or the default.
    let (dir, fixed) = match args.iter().position(|a| a == "--dir") {
        Some(i) if i + 1 < args.len() => {
            let d = args.remove(i + 1);
            args.remove(i);
            (PathBuf::from(d), true)
        }
        _ => (engine::chosen_dir().unwrap_or_else(engine::default_dir), false),
    };
    if !args.is_empty() {
        eprintln!("usage: nothings-core [--testnet | --regtest] [--dir PATH]");
        std::process::exit(2);
    }
    let mut viewport =
        eframe::egui::ViewportBuilder::default().with_title("Nothings Core").with_inner_size([1200.0, 780.0]).with_min_inner_size([380.0, 480.0]).with_drag_and_drop(true).with_decorations(false);
    // The window draws its own title bar (app/window.rs).
    // The Nothings mark in the task bar (the .exe file gets it from build.rs).
    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../../../assets/nothings-core-icon.png")) {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions { viewport, ..Default::default() };
    eframe::run_native("Nothings Core", options, Box::new(move |cc| Ok(Box::new(app::App::new(cc, dir, fixed, kind)))))
}
