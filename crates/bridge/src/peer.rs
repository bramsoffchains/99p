//! Peer check on the app connection: the process on the other end must run
//! as our own user (SPEC §12.1). On macOS and Linux that is the socket peer's
//! uid; on Windows, the user SID of the named pipe's server process. The
//! code-signature check is added once the app has a real signing identity
//! (it is ad-hoc signed for now).

#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
pub use windows::*;

#[cfg(unix)]
mod unix {
    use std::io;
    use std::os::fd::AsRawFd;
    use std::os::raw::{c_int, c_void};
    use std::os::unix::net::UnixStream;

    unsafe extern "C" {
        fn getsockopt(fd: c_int, level: c_int, name: c_int, val: *mut c_void, len: *mut u32) -> c_int;
        fn getuid() -> u32;
    }

    /// The uid of the process at the other end of `s`.
    #[cfg(target_os = "macos")]
    pub fn peer_uid(s: &UnixStream) -> io::Result<u32> {
        const SOL_LOCAL: c_int = 0;
        const LOCAL_PEERCRED: c_int = 1;
        #[repr(C)]
        struct XuCred {
            cr_version: u32,
            cr_uid: u32,
            cr_ngroups: i16,
            cr_groups: [u32; 16],
        }
        let mut c = XuCred { cr_version: 0, cr_uid: u32::MAX, cr_ngroups: 0, cr_groups: [0; 16] };
        let mut len = std::mem::size_of::<XuCred>() as u32;
        // SAFETY: `c` is a valid out-buffer of `len` bytes.
        let rc = unsafe {
            getsockopt(s.as_raw_fd(), SOL_LOCAL, LOCAL_PEERCRED, (&raw mut c).cast(), &mut len)
        };
        if rc != 0 || c.cr_version != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(c.cr_uid)
    }

    /// The uid of the process at the other end of `s`.
    #[cfg(target_os = "linux")]
    pub fn peer_uid(s: &UnixStream) -> io::Result<u32> {
        const SOL_SOCKET: c_int = 1;
        const SO_PEERCRED: c_int = 17;
        #[repr(C)]
        struct UCred {
            pid: i32,
            uid: u32,
            gid: u32,
        }
        let mut c = UCred { pid: 0, uid: u32::MAX, gid: 0 };
        let mut len = std::mem::size_of::<UCred>() as u32;
        // SAFETY: `c` is a valid out-buffer of `len` bytes.
        let rc = unsafe {
            getsockopt(s.as_raw_fd(), SOL_SOCKET, SO_PEERCRED, (&raw mut c).cast(), &mut len)
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(c.uid)
    }

    /// Fails unless the peer runs as the same user as this process.
    pub fn verify(s: &UnixStream) -> io::Result<()> {
        // SAFETY: getuid has no preconditions.
        let me = unsafe { getuid() };
        if peer_uid(s)? == me {
            Ok(())
        } else {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "socket peer is another user"))
        }
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn socketpair_peer_is_us() {
            let (a, _b) = std::os::unix::net::UnixStream::pair().unwrap();
            super::verify(&a).unwrap();
        }
    }
}

#[cfg(windows)]
mod windows {
    use std::ffi::c_void;
    use std::io;

    use crate::pipe::{Handle, Pipe};

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetNamedPipeServerProcessId(pipe: Handle, pid: *mut u32) -> i32;
        fn GetCurrentProcess() -> Handle;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn CloseHandle(h: Handle) -> i32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
        fn GetTokenInformation(token: Handle, class: u32, info: *mut c_void, len: u32, ret: *mut u32) -> i32;
        fn EqualSid(a: *mut c_void, b: *mut c_void) -> i32;
    }

    /// A `TOKEN_USER` (a SID pointer, then the SID it points to).
    struct TokenUser([usize; 64]);

    impl TokenUser {
        fn sid(&mut self) -> *mut c_void {
            self.0[0] as *mut c_void
        }
    }

    /// The user of `process` (a handle we own or the current process pseudo-handle).
    fn token_user(process: Handle) -> io::Result<TokenUser> {
        let mut token: Handle = std::ptr::null_mut();
        // SAFETY: valid process handle and out-pointer.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut out = TokenUser([0; 64]);
        let mut len = 0u32;
        let size = std::mem::size_of::<TokenUser>() as u32;
        // SAFETY: `out` is an aligned buffer of `size` bytes; we own `token`.
        let ok = unsafe { GetTokenInformation(token, TOKEN_USER_CLASS, out.0.as_mut_ptr().cast(), size, &mut len) };
        let err = io::Error::last_os_error();
        // SAFETY: we own the token handle.
        unsafe { CloseHandle(token) };
        if ok == 0 {
            return Err(err);
        }
        Ok(out)
    }

    /// The process id of the pipe's server.
    pub fn server_pid(p: &Pipe) -> io::Result<u32> {
        let mut pid = 0u32;
        // SAFETY: valid pipe handle and out-pointer.
        if unsafe { GetNamedPipeServerProcessId(p.raw(), &mut pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(pid)
    }

    /// Fails unless the pipe's server runs as the same user as this process.
    pub fn verify(p: &Pipe) -> io::Result<()> {
        let pid = server_pid(p)?;
        // SAFETY: plain call; the handle is closed below.
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if process.is_null() {
            return Err(io::Error::last_os_error());
        }
        let theirs = token_user(process);
        // SAFETY: we own the process handle.
        unsafe { CloseHandle(process) };
        let mut theirs = theirs?;
        // SAFETY: the pseudo-handle needs no closing.
        let mut mine = token_user(unsafe { GetCurrentProcess() })?;
        // SAFETY: both SIDs point into live TokenUser buffers.
        if unsafe { EqualSid(mine.sid(), theirs.sid()) } != 0 {
            Ok(())
        } else {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "pipe server is another user"))
        }
    }
}
