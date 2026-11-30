//! `99p-bridge`: Chrome starts this as the native messaging host
//! `app.99passwords.bridge`. It connects to the app's socket (a named pipe on
//! Windows), launching the app if needed, and relays frames both ways. See
//! SPEC §12.

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};
use p99_bridge::{Endian, bridge_hello, caller_origin, error_msg, peer, relay, write_frame};

#[cfg(unix)]
type Conn = std::os::unix::net::UnixStream;
#[cfg(windows)]
type Conn = p99_bridge::pipe::Pipe;

#[cfg(target_os = "macos")]
const BUNDLE_ID: &str = "app.99passwords";

fn socket_path() -> PathBuf {
    // Debug builds can point at a test socket; release builds cannot.
    #[cfg(debug_assertions)]
    if let Some(p) = std::env::var_os("P99_BRIDGE_SOCK") {
        return p.into();
    }
    #[cfg(unix)]
    {
        let home = std::env::var_os("HOME").unwrap_or_default();
        PathBuf::from(home).join("Library/Application Support/99Passwords/bridge.sock")
    }
    // Pipe names are machine-wide; the user name keeps users apart and the
    // peer check makes sure the server really is ours.
    #[cfg(windows)]
    {
        let user = std::env::var("USERNAME").unwrap_or_default();
        PathBuf::from(format!(r"\\.\pipe\99passwords-bridge-{user}"))
    }
}

fn launch_app() {
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("/usr/bin/open")
        .args(["-g", "-b", BUNDLE_ID, "--args", "--background"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    // The app is installed next to the bridge. Chrome runs native hosts in a
    // job that is closed with the port, so break away from it if allowed.
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
        let Some(app) = std::env::current_exe().ok().and_then(|p| Some(p.parent()?.join("99passwords.exe"))) else {
            return;
        };
        let spawn = |flags| {
            std::process::Command::new(&app)
                .arg("--background")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .creation_flags(flags)
                .spawn()
        };
        if spawn(CREATE_BREAKAWAY_FROM_JOB).is_err() {
            let _ = spawn(0);
        }
    }
}

/// Connects, launching the app once and retrying for 5 s if it is not running.
fn connect() -> io::Result<Conn> {
    let path = socket_path();
    if let Ok(s) = Conn::connect(&path) {
        return Ok(s);
    }
    launch_app();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match Conn::connect(&path) {
            Ok(s) => return Ok(s),
            Err(e) if Instant::now() >= deadline => return Err(e),
            Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    }
}

fn fail(code: &str, why: impl std::fmt::Display) -> ExitCode {
    eprintln!("99p-bridge: {code}: {why}");
    let _ = write_frame(&mut io::stdout().lock(), Endian::Native, error_msg(code).as_bytes());
    ExitCode::FAILURE
}

fn main() -> ExitCode {
    let arg = std::env::args().nth(1).unwrap_or_default();
    let caller = caller_origin(&arg);

    let sock = match connect() {
        Ok(s) => s,
        Err(e) => return fail("app_unavailable", e),
    };
    if let Err(e) = peer::verify(&sock) {
        return fail("app_untrusted", e);
    }
    let mut to_app = match sock.try_clone() {
        Ok(s) => s,
        Err(e) => return fail("app_unavailable", e),
    };
    if let Err(e) = write_frame(&mut to_app, Endian::Little, bridge_hello(caller).as_bytes()) {
        return fail("app_unavailable", e);
    }

    // App -> Chrome. When the app hangs up, we are done.
    let mut from_app = sock;
    std::thread::spawn(move || {
        let mut out = io::stdout().lock();
        let r = relay(&mut from_app, Endian::Little, &mut out, Endian::Native);
        if let Err(e) = r {
            eprintln!("99p-bridge: app->chrome: {e}");
        }
        let _ = out.flush();
        std::process::exit(0);
    });

    // Chrome -> app. Chrome closes stdin when the port disconnects.
    let r = relay(&mut io::stdin().lock(), Endian::Native, &mut to_app, Endian::Little);
    let _ = to_app.shutdown(std::net::Shutdown::Both);
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("99p-bridge: chrome->app: {e}");
            ExitCode::FAILURE
        }
    }
}
