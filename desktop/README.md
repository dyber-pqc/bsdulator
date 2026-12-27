# Lochs Desktop

A native Windows app for Lochs, built with [Tauri 2](https://tauri.app). It
starts the Lochs engine and shows Lochs Desktop, the dashboard that
`lochs dashboard` serves, in its own window, with a tray icon.

## What it does

- **Starts the engine.** It finds the `lochs` WSL2 distro, starts
  `lochs dashboard` in it, waits for it on `localhost:8420`, reads its
  sign-in token and opens the dashboard signed in. A splash screen shows
  each step, and what went wrong if one fails.
- **Tray.** Closing the window keeps Lochs in the tray. The tray menu has
  Open Lochs, the engine's state, "Start Lochs when you sign in" (starts
  minimized to the tray), Restart engine (stops the distro and every
  container in it, then starts it again) and Quit Lochs.
- **One copy.** Opening Lochs again brings the running window forward.

## Security

- Neither page in the window (the splash screen, the dashboard) gets
  native APIs: there are no Tauri commands and the capability file grants
  nothing. The app drives both from Rust.
- The window only ever shows the splash screen and the dashboard on
  `localhost:8420`. Any other link (a container's published port, say)
  opens in the default browser, and new windows are refused.
- The token is read from the distro's root-only file and passed in the URL
  fragment, which never reaches a server. The dashboard itself refuses
  other origins and non-loopback Host names (see the main README).

## Build

Needs Rust (MSVC toolchain), the Visual Studio C++ build tools, WebView2
(part of Windows 11) and `tauri-cli` (`cargo install tauri-cli`).

```powershell
cd desktop\src-tauri
cargo build --release          # target\release\lochs-desktop.exe
cargo tauri build              # installers: target\release\bundle\nsis and \msi
```

The icons come from `app-icon.svg`: `cargo tauri icon app-icon.svg -o src-tauri/icons`.

## Not yet

- Installing the `lochs` WSL distro from the app (today: install Lochs for
  WSL first).
- macOS and Linux hosts (the engine there is a FreeBSD VM, Phase 2 of the
  Build Plan).
- Signed installers.
