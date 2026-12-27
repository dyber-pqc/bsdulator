//! Lochs Desktop: a window and a tray icon for the Lochs engine.
//!
//! The window first shows a local splash screen while the app starts the
//! engine (the "lochs" WSL2 distro and its dashboard), then loads Lochs
//! Desktop from the dashboard on localhost:8420, signed in with its token.
//! Neither page gets native APIs; navigation stays on the dashboard and any
//! other link opens in the default browser. Closing the window keeps Lochs
//! in the tray, like Docker Desktop.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod engine;

use std::sync::Mutex;
use std::time::Duration;

use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, Url, WebviewUrl, WebviewWindowBuilder, WindowEvent, Wry};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt};
use tauri_plugin_opener::OpenerExt;

struct Tray {
    status: MenuItem<Wry>,
    booting: Mutex<bool>,
}

/// A JavaScript string literal for text we put into the splash page
fn js_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            '<' => out.push_str("\\u003c"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn splash(app: &AppHandle, call: &str) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.eval(call);
    }
}

fn set_status(app: &AppHandle, text: &str) {
    if let Some(t) = app.try_state::<Tray>() {
        let _ = t.status.set_text(text);
    }
}

fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

/// Only the splash screen and the dashboard load in the window
fn allowed(url: &Url) -> bool {
    match (url.scheme(), url.host_str(), url.port_or_known_default()) {
        ("tauri", _, _) => true,
        ("http", Some("tauri.localhost"), _) | ("https", Some("tauri.localhost"), _) => true,
        ("http", Some("localhost"), Some(p)) | ("http", Some("127.0.0.1"), Some(p)) => p == engine::PORT,
        ("about", _, _) => url.as_str() == "about:blank",
        _ => false,
    }
}

fn open_outside(app: &AppHandle, url: &Url) {
    if matches!(url.scheme(), "http" | "https") {
        let _ = app.opener().open_url(url.as_str(), None::<&str>);
    }
}

/// Start the engine and load the dashboard; on failure, say why on the splash
fn boot(app: AppHandle) {
    {
        let t = app.state::<Tray>();
        let mut b = t.booting.lock().unwrap();
        if *b {
            return;
        }
        *b = true;
    }
    let result = (|| -> Result<(), String> {
        set_status(&app, "Engine starting…");
        splash(&app, "setStatus(\"Looking for the Lochs engine…\")");
        match engine::distro_installed()? {
            true => {}
            false => {
                return Err(format!(
                    "The Lochs WSL distro (\"{}\") is not installed.\nInstall Lochs for WSL, then open Lochs Desktop again.",
                    engine::DISTRO
                ))
            }
        }
        splash(&app, "setStatus(\"Starting the engine…\")");
        engine::start_dashboard()?;
        splash(&app, "setStatus(\"Waiting for the dashboard…\")");
        if !engine::wait_ready(Duration::from_secs(40)) {
            return Err("The engine started, but its dashboard did not answer on localhost:8420.".into());
        }
        let token = engine::token()?;
        let url = Url::parse(&format!("{}/#token={}", engine::DASHBOARD, token)).map_err(|e| e.to_string())?;
        let w = app.get_webview_window("main").ok_or("The window is gone.")?;
        w.navigate(url).map_err(|e| e.to_string())?;
        set_status(&app, "Engine running");
        Ok(())
    })();
    if let Err(e) = result {
        set_status(&app, "Engine not running");
        // Back to the splash, to show what went wrong
        if let Some(w) = app.get_webview_window("main") {
            let on_splash = w.url().map(|u| !(u.host_str() == Some("localhost"))).unwrap_or(true);
            if !on_splash {
                if let Ok(u) = Url::parse("tauri://localhost/index.html").or_else(|_| Url::parse("http://tauri.localhost/index.html")) {
                    let _ = w.navigate(u);
                    std::thread::sleep(Duration::from_millis(600));
                }
            }
        }
        splash(&app, &format!("showError({})", js_str(&e)));
    }
    *app.state::<Tray>().booting.lock().unwrap() = false;
}

fn build_window(app: &AppHandle, visible: bool) -> tauri::Result<()> {
    let nav = app.clone();
    let popup = app.clone();
    WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
        .title("Lochs")
        .inner_size(1360.0, 860.0)
        .min_inner_size(960.0, 640.0)
        .background_color(tauri::window::Color(13, 16, 20, 255))
        .visible(visible)
        .on_navigation(move |url| {
            if allowed(url) {
                return true;
            }
            open_outside(&nav, url);
            false
        })
        .on_new_window(move |url, _features| {
            open_outside(&popup, &url);
            tauri::webview::NewWindowResponse::Deny
        })
        .build()?;
    Ok(())
}

fn build_tray(app: &AppHandle) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Open Lochs", true, None::<&str>)?;
    let status = MenuItem::with_id(app, "status", "Engine starting…", false, None::<&str>)?;
    let autostart = CheckMenuItem::with_id(
        app,
        "autostart",
        "Start Lochs when you sign in",
        true,
        app.autolaunch().is_enabled().unwrap_or(false),
        None::<&str>,
    )?;
    let restart = MenuItem::with_id(app, "restart", "Restart engine", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit Lochs", true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(app, &[&open, &status, &sep1, &autostart, &restart, &sep2, &quit])?;
    app.manage(Tray { status, booting: Mutex::new(false) });

    let toggle = autostart.clone();
    TrayIconBuilder::with_id("lochs")
        .icon(app.default_window_icon().cloned().expect("an app icon"))
        .tooltip("Lochs")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(move |app, event| match event.id.as_ref() {
            "open" => show(app),
            "autostart" => {
                let al = app.autolaunch();
                let on = al.is_enabled().unwrap_or(false);
                let _ = if on { al.disable() } else { al.enable() };
                let _ = toggle.set_checked(al.is_enabled().unwrap_or(false));
            }
            "restart" => {
                let app = app.clone();
                std::thread::spawn(move || {
                    set_status(&app, "Engine restarting…");
                    let _ = engine::terminate();
                    if let Some(w) = app.get_webview_window("main") {
                        if let Ok(u) = Url::parse("tauri://localhost/index.html").or_else(|_| Url::parse("http://tauri.localhost/index.html")) {
                            let _ = w.navigate(u);
                        }
                    }
                    std::thread::sleep(Duration::from_millis(800));
                    boot(app);
                });
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                show(tray.app_handle());
            }
        })
        .build(app)?;
    Ok(())
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| show(app)))
        .plugin(tauri_plugin_autostart::init(MacosLauncher::LaunchAgent, Some(vec!["--minimized"])))
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let minimized = std::env::args().any(|a| a == "--minimized");
            let handle = app.handle().clone();
            build_tray(&handle)?;
            build_window(&handle, !minimized)?;
            std::thread::spawn(move || {
                // Let the splash load before it gets status updates
                std::thread::sleep(Duration::from_millis(400));
                boot(handle);
            });
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                // Lochs keeps running in the tray, as Docker Desktop does
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .run(tauri::generate_context!())
        .expect("Lochs Desktop failed to start");
}
