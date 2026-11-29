//! End-to-end: run the real bridge binary against a fake app socket (a named
//! pipe on Windows).

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use p99_bridge::{Endian, read_frame, write_frame};

const EXT: &str = "chrome-extension://abcdefghijklmnopabcdefghijklmnop/";

/// A listening fake app: returns its address and a function that accepts the
/// one connection.
#[cfg(unix)]
fn listen() -> (std::path::PathBuf, impl FnOnce() -> Box<dyn ReadWrite> + Send) {
    use std::os::unix::net::UnixListener;
    let dir = std::env::temp_dir().join(format!("p99b-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("bridge.sock");
    let _ = std::fs::remove_file(&sock);
    let listener = UnixListener::bind(&sock).unwrap();
    (sock, move || Box::new(listener.accept().unwrap().0) as Box<dyn ReadWrite>)
}

#[cfg(windows)]
fn listen() -> (std::path::PathBuf, impl FnOnce() -> Box<dyn ReadWrite> + Send) {
    use std::ffi::c_void;
    use std::os::windows::io::FromRawHandle;
    unsafe extern "system" {
        fn CreateNamedPipeW(name: *const u16, open: u32, mode: u32, max: u32, out: u32, inp: u32, timeout: u32, sa: *const c_void) -> *mut c_void;
        fn ConnectNamedPipe(h: *mut c_void, ov: *mut c_void) -> i32;
        fn GetLastError() -> u32;
    }
    let name = format!(r"\\.\pipe\p99b-test-{}", std::process::id());
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    // PIPE_ACCESS_DUPLEX, byte mode, one instance.
    // SAFETY: valid NUL-terminated name; default security.
    let h = unsafe { CreateNamedPipeW(wide.as_ptr(), 3, 0, 1, 65536, 65536, 0, std::ptr::null()) };
    assert!(!h.is_null() && h as isize != -1, "CreateNamedPipeW");
    let h = h as usize;
    (name.into(), move || {
        let h = h as *mut c_void;
        // SAFETY: we own the pipe handle; ERROR_PIPE_CONNECTED means the client was first.
        let ok = unsafe { ConnectNamedPipe(h, std::ptr::null_mut()) } != 0 || unsafe { GetLastError() } == 535;
        assert!(ok, "ConnectNamedPipe");
        // SAFETY: the handle is ours and now owned by the File.
        Box::new(unsafe { std::fs::File::from_raw_handle(h) }) as Box<dyn ReadWrite>
    })
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

#[test]
fn relays_both_ways_and_says_hello() {
    let (sock, accept) = listen();

    let app = std::thread::spawn(move || {
        let mut s = accept();
        let hello = read_frame(&mut s, Endian::Little).unwrap().unwrap();
        let req = read_frame(&mut s, Endian::Little).unwrap().unwrap();
        write_frame(&mut s, Endian::Little, br#"{"v":1,"type":"cancel","req_id":"r1"}"#).unwrap();
        (String::from_utf8(hello).unwrap(), String::from_utf8(req).unwrap())
    });

    let mut child = Command::new(env!("CARGO_BIN_EXE_99p-bridge"))
        .arg(EXT)
        .env("P99_BRIDGE_SOCK", &sock)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let req = br#"{"v":1,"type":"fill_request","req_id":"r1","mode":"login","host":"github.com","origin":"https://github.com"}"#;
    let mut stdin = child.stdin.take().unwrap();
    write_frame(&mut stdin, Endian::Native, req).unwrap();
    stdin.flush().unwrap();

    let mut stdout = child.stdout.take().unwrap();
    let reply = read_frame(&mut stdout, Endian::Native).unwrap().unwrap();
    assert_eq!(reply, br#"{"v":1,"type":"cancel","req_id":"r1"}"#);

    let (hello, got) = app.join().unwrap();
    assert!(hello.contains(r#""type":"bridge_hello""#) && hello.contains(EXT), "{hello}");
    assert_eq!(got.as_bytes(), req);
    drop(stdin);
    assert!(child.wait().unwrap().success());
    #[cfg(unix)]
    let _ = std::fs::remove_dir_all(sock.parent().unwrap());
}

#[test]
fn reports_app_unavailable() {
    #[cfg(unix)]
    let missing = "/nonexistent/99p/bridge.sock";
    #[cfg(windows)]
    let missing = r"\\.\pipe\p99b-test-nonexistent";
    let out = Command::new(env!("CARGO_BIN_EXE_99p-bridge"))
        .env("P99_BRIDGE_SOCK", missing)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!out.status.success());
    let msg = read_frame(&mut &out.stdout[..], Endian::Native).unwrap().unwrap();
    assert_eq!(msg, br#"{"v":1,"type":"error","code":"app_unavailable"}"#);
}
