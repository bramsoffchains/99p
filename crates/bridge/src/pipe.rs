//! Windows: the client end of the app's named pipe (SPEC §12.1).
//!
//! The pipe is opened for overlapped I/O so one thread can block in a read
//! while another writes: on a handle opened for synchronous I/O, Windows
//! serialises the two and the relay would deadlock.

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::sync::Arc;

pub(crate) type Handle = *mut c_void;

const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;
/// `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`: the server may learn who
/// we are but cannot impersonate us.
const SQOS_IDENTIFICATION: u32 = 0x0010_0000 | 0x0001_0000;
const ERROR_BROKEN_PIPE: i32 = 109;
const ERROR_PIPE_BUSY: i32 = 231;
const ERROR_IO_PENDING: i32 = 997;

#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u32,
    offset_high: u32,
    event: Handle,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn ReadFile(h: Handle, buf: *mut u8, n: u32, read: *mut u32, ov: *mut Overlapped) -> i32;
    fn WriteFile(h: Handle, buf: *const u8, n: u32, written: *mut u32, ov: *mut Overlapped) -> i32;
    fn GetOverlappedResult(h: Handle, ov: *mut Overlapped, n: *mut u32, wait: i32) -> i32;
    fn CreateEventW(sa: *const c_void, manual_reset: i32, initial: i32, name: *const u16) -> Handle;
    fn CloseHandle(h: Handle) -> i32;
}

/// One connection to the app. Clones share the handle; reads and writes may
/// run on different threads at the same time.
#[derive(Clone)]
pub struct Pipe(Arc<File>);

impl Pipe {
    /// Connects to the pipe `path` (`\\.\pipe\...`). `ErrorKind::NotFound`
    /// means no server is listening; a busy pipe is reported the same way so
    /// the caller simply retries.
    pub fn connect(path: &Path) -> io::Result<Pipe> {
        let r = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .security_qos_flags(SQOS_IDENTIFICATION)
            .open(path);
        match r {
            Ok(f) => Ok(Pipe(Arc::new(f))),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                Err(io::Error::new(io::ErrorKind::NotFound, "pipe busy"))
            }
            Err(e) => Err(e),
        }
    }

    pub fn try_clone(&self) -> io::Result<Pipe> {
        Ok(self.clone())
    }

    /// Nothing to do: the handle closes when the last clone is dropped.
    pub fn shutdown(&self, _how: std::net::Shutdown) -> io::Result<()> {
        Ok(())
    }

    pub(crate) fn raw(&self) -> Handle {
        self.0.as_raw_handle()
    }

    /// Runs one overlapped `ReadFile` / `WriteFile` to completion.
    fn io(&self, op: impl FnOnce(Handle, *mut Overlapped) -> i32) -> io::Result<usize> {
        // SAFETY: plain manual-reset event, closed below.
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut ov = Overlapped { internal: 0, internal_high: 0, offset: 0, offset_high: 0, event };
        let h = self.raw();
        let mut n = 0u32;
        let started = op(h, &mut ov);
        let r = if started != 0 || io::Error::last_os_error().raw_os_error() == Some(ERROR_IO_PENDING) {
            // SAFETY: `ov` stays alive until the operation has completed.
            if unsafe { GetOverlappedResult(h, &mut ov, &mut n, 1) } != 0 {
                Ok(n as usize)
            } else {
                Err(io::Error::last_os_error())
            }
        } else {
            Err(io::Error::last_os_error())
        };
        // SAFETY: we own the event.
        unsafe { CloseHandle(event) };
        match r {
            Err(e) if e.raw_os_error() == Some(ERROR_BROKEN_PIPE) => Ok(0),
            r => r,
        }
    }
}

impl Read for Pipe {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = buf.len().min(u32::MAX as usize) as u32;
        let p = buf.as_mut_ptr();
        // SAFETY: `buf` outlives the call, which waits for completion.
        self.io(|h, ov| unsafe { ReadFile(h, p, len, std::ptr::null_mut(), ov) })
    }
}

impl Write for Pipe {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = buf.len().min(u32::MAX as usize) as u32;
        let p = buf.as_ptr();
        // SAFETY: `buf` outlives the call, which waits for completion.
        let n = self.io(|h, ov| unsafe { WriteFile(h, p, len, std::ptr::null_mut(), ov) })?;
        if n == 0 && !buf.is_empty() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
