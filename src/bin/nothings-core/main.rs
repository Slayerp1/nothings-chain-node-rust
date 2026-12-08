//! Nothings Core: a desktop wallet and full node in one window, with mining on the CPU, the GPU
//! or both. It runs the same node and miner as the `nothings` command line.
//!
//! ```text
//! nothings-core                 mainnet, data in the folder chosen at the first start
//! nothings-core --regtest       the test network (coins have no value)
//! nothings-core --dir PATH      use another data folder
//! ```

#![forbid(unsafe_code)]
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod contracts;
mod engine;
mod kit;

use std::path::PathBuf;

fn main() -> eframe::Result {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let regtest = match args.iter().position(|a| a == "--regtest") {
        Some(i) => {
            args.remove(i);
            true
        }
        None => false,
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
        eprintln!("usage: nothings-core [--regtest] [--dir PATH]");
        std::process::exit(2);
    }
    let mut viewport = eframe::egui::ViewportBuilder::default().with_title("Nothings Core").with_inner_size([1040.0, 680.0]).with_min_inner_size([380.0, 480.0]);
    // The Nothings mark in the title bar and the task bar (the .exe file gets it from build.rs).
    if let Ok(icon) = eframe::icon_data::from_png_bytes(include_bytes!("../../../assets/nothings-core-icon.png")) {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions { viewport, ..Default::default() };
    eframe::run_native("Nothings Core", options, Box::new(move |cc| Ok(Box::new(app::App::new(cc, dir, fixed, regtest)))))
}
