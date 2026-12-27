//! The Lochs engine: the "lochs" WSL2 distro, with bsdulator and lochs in
//! it, and the dashboard that serves Lochs Desktop on localhost:8420.

use std::net::{TcpStream, ToSocketAddrs};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

pub const DISTRO: &str = "lochs";
pub const PORT: u16 = 8420;
pub const DASHBOARD: &str = "http://localhost:8420";

/// No console window flashes up for each wsl.exe call
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn wsl(args: &[&str]) -> Result<Output, String> {
    let mut cmd = Command::new("wsl.exe");
    cmd.args(args);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.output().map_err(|e| format!("could not run wsl.exe: {e}"))
}

/// wsl.exe writes its own messages as UTF-16; programs in the distro write UTF-8
fn text(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[1] == 0 {
        let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

/// A command as root in the distro
fn in_distro(args: &[&str]) -> Result<Output, String> {
    let mut all = vec!["-d", DISTRO, "-u", "root", "--"];
    all.extend_from_slice(args);
    wsl(&all)
}

pub fn distro_installed() -> Result<bool, String> {
    let out = wsl(&["--list", "--quiet"])?;
    if !out.status.success() {
        return Err(format!("WSL is not available: {}", text(&out.stderr).trim()));
    }
    Ok(text(&out.stdout).lines().any(|l| l.trim().trim_matches('\0') == DISTRO))
}

/// Start the dashboard (it daemonizes; a running one is left as it is).
/// Its output goes to a file, so wsl.exe returns instead of waiting on it.
pub fn start_dashboard() -> Result<(), String> {
    let out = in_distro(&[
        "sh",
        "-c",
        "command -v lochs >/dev/null || exit 3; lochs dashboard >/var/lib/lochs/dashboard.out 2>&1 </dev/null; exit 0",
    ])?;
    match out.status.code() {
        Some(0) => Ok(()),
        Some(3) => Err("The Lochs engine (lochs) is not installed in the WSL distro.".into()),
        _ => Err(format!("The engine did not start: {}", text(&out.stderr).trim())),
    }
}

pub fn wait_ready(limit: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < limit {
        if let Ok(addrs) = ("localhost", PORT).to_socket_addrs() {
            for a in addrs {
                if TcpStream::connect_timeout(&a, Duration::from_millis(400)).is_ok() {
                    return true;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    false
}

/// The dashboard's sign-in token (root-only file in the distro)
pub fn token() -> Result<String, String> {
    let out = in_distro(&["cat", "/var/lib/lochs/dashboard.token"])?;
    let t = text(&out.stdout).trim().to_string();
    if out.status.success() && t.len() >= 16 && t.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(t)
    } else {
        Err("Could not read the dashboard's sign-in token.".into())
    }
}

/// Stop the distro: every container stops with it, as when Docker's engine restarts
pub fn terminate() -> Result<(), String> {
    let out = wsl(&["--terminate", DISTRO])?;
    if out.status.success() {
        Ok(())
    } else {
        Err(text(&out.stderr).trim().to_string())
    }
}
