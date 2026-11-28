//! the workspace's one diagnostic line writer, [`safe_eprintln!`](crate::safe_eprintln) (and
//! [`safe_eprint!`](crate::safe_eprint), [`safe_println!`](crate::safe_println), [`safe_print!`](crate::safe_print)).
//!
//! **Why.** `std`'s `eprintln!` / `println!` panic when the write fails (`failed printing to stderr: Broken pipe`):
//! the parent that owns the pipe (Electron, or `| head`) closes its read end, the next diagnostic line on the control
//! thread panics, and the panic is caught at `wire.wake` (a crash-log record, a lost wake) or, on the main thread,
//! ends the process. A diagnostic line is never worth a panic: these macros write it and drop any error.
//!
//! **What a call does.** The arguments are formatted into a 1 KiB buffer on the stack (the writer adds no allocation:
//! `fmt`'s machinery allocates nothing and the buffer is a fixed array; an argument's own `Display` impl may still
//! allocate, as it would under `eprintln!`), under the stream's own `std` lock (so lines from different threads
//! do not interleave, as with `eprintln!`), then written with `write_all`; a line longer than the buffer goes out in
//! buffer-sized pieces under the same lock. Every write error (EPIPE, EIO, ...) is ignored; `std` already treats a
//! closed descriptor 2 (EBADF) as success. A `Display` that returns an error stops the formatting and what was
//! formatted is still written (where `eprintln!` would panic).
//!
//! **Never on the audio callback.** The lock is an OS lock and the write is a syscall (N1): the realtime code says
//! things through a log's realtime rings, never through these macros. The `clippy.toml` of every crate with
//! realtime-thread code lists [`err`] and [`out`] (what the
//! macros expand to) next to `std::io::stderr`, so only a reasoned control-side allow can call them (each crate's
//! `lint_probe_stderr`, under `--cfg lint_probe`, shows the ban firing through the expansion); every crate root denies `clippy::print_stderr` (and a host process's roots `clippy::print_stdout`), so
//! `eprintln!` / `println!` cannot come back outside test code (a structural test of the host application).
//!
//! **Why here.** This is the lowest crate every crate that writes diagnostics already depends on, and every other write to
//! descriptor 2 lives here already ([`crate::os::write_stderr_raw`], the panic hook's realtime path). The module itself is safe code.

use std::fmt;
use std::io::{self, Write};

/// The stack buffer of one call; a longer line is written in pieces of this size, still under one lock.
pub const LINE_BUFFER: usize = 1024;

struct Line<W: Write> {
    out: W,
    buf: [u8; LINE_BUFFER],
    len: usize,
}

impl<W: Write> Line<W> {
    fn drain(&mut self) {
        if self.len > 0 {
            let _ = self.out.write_all(&self.buf[..self.len]);
            self.len = 0;
        }
    }

    fn put(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.len == LINE_BUFFER {
                self.drain();
            }
            let n = (LINE_BUFFER - self.len).min(bytes.len());
            self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
            self.len += n;
            bytes = &bytes[n..];
        }
    }
}

impl<W: Write> fmt::Write for Line<W> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.put(s.as_bytes());
        Ok(())
    }
}

/// Format `args` (and a newline when `newline`) into `out` through the stack buffer; every error is dropped. What the
/// macros do, over any sink (the tests write into a fixed slice and into a writer that always fails).
pub fn write_to<W: Write>(out: W, args: fmt::Arguments<'_>, newline: bool) {
    let mut line = Line {
        out,
        buf: [0; LINE_BUFFER],
        len: 0,
    };
    let _ = fmt::write(&mut line, args);
    if newline {
        line.put(b"\n");
    }
    line.drain();
    let _ = line.out.flush();
}

/// [`safe_eprintln!`](crate::safe_eprintln) / [`safe_eprint!`](crate::safe_eprint): to the locked stderr. Not on the
/// audio callback.
#[doc(hidden)]
#[allow(clippy::disallowed_methods)] // the one place std::io::stderr is taken (the realtime crates' clippy.toml)
pub fn err(args: fmt::Arguments<'_>, newline: bool) {
    write_to(io::stderr().lock(), args, newline);
}

/// [`safe_println!`](crate::safe_println) / [`safe_print!`](crate::safe_print): to the locked stdout. Not on the audio
/// callback.
#[doc(hidden)]
#[allow(clippy::disallowed_methods)] // the one place std::io::stdout is taken (the realtime crates' clippy.toml)
pub fn out(args: fmt::Arguments<'_>, newline: bool) {
    write_to(io::stdout().lock(), args, newline);
}

/// `eprintln!` that never panics: one line to stderr, every write error ignored (see [`crate::stderr`]).
#[macro_export]
macro_rules! safe_eprintln {
    () => {
        $crate::stderr::err(::std::format_args!(""), true)
    };
    ($($arg:tt)*) => {
        $crate::stderr::err(::std::format_args!($($arg)*), true)
    };
}

/// `eprint!` that never panics (see [`crate::stderr`]).
#[macro_export]
macro_rules! safe_eprint {
    ($($arg:tt)*) => {
        $crate::stderr::err(::std::format_args!($($arg)*), false)
    };
}

/// `println!` that never panics: one line to stdout, every write error ignored (see [`crate::stderr`]).
#[macro_export]
macro_rules! safe_println {
    () => {
        $crate::stderr::out(::std::format_args!(""), true)
    };
    ($($arg:tt)*) => {
        $crate::stderr::out(::std::format_args!($($arg)*), true)
    };
}

/// `print!` that never panics (see [`crate::stderr`]).
#[macro_export]
macro_rules! safe_print {
    ($($arg:tt)*) => {
        $crate::stderr::out(::std::format_args!($($arg)*), false)
    };
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // the macros' own tests reach the real streams
mod tests {
    use super::*;

    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }
    }

    struct Failing;
    impl fmt::Display for Failing {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("half")?;
            Err(fmt::Error)
        }
    }

    #[test]
    fn a_line_is_written_whole_with_its_newline() {
        let mut v = Vec::new();
        write_to(&mut v, format_args!("engine: {} {:?}", 7, "x"), true);
        assert_eq!(v, b"engine: 7 \"x\"\n");
        let mut v = Vec::new();
        write_to(&mut v, format_args!("no newline"), false);
        assert_eq!(v, b"no newline");
    }

    #[test]
    fn a_line_longer_than_the_buffer_is_written_in_pieces_in_order() {
        for n in [
            LINE_BUFFER - 1,
            LINE_BUFFER,
            LINE_BUFFER + 1,
            3 * LINE_BUFFER + 7,
        ] {
            let long: String = (0..n).map(|i| (b'a' + (i % 26) as u8) as char).collect();
            let mut v = Vec::new();
            write_to(&mut v, format_args!("{long}"), true);
            assert_eq!(v.len(), n + 1, "{n}");
            assert_eq!(&v[..n], long.as_bytes(), "{n}");
            assert_eq!(v[n], b'\n');
        }
    }

    #[test]
    fn a_failing_sink_is_ignored_not_a_panic() {
        write_to(Broken, format_args!("engine: {}", "gone"), true);
        let long = "y".repeat(5 * LINE_BUFFER);
        write_to(Broken, format_args!("{long}"), true);
    }

    #[test]
    fn a_failing_display_writes_what_it_formatted() {
        let mut v = Vec::new();
        write_to(&mut v, format_args!("a {} b", Failing), true);
        assert_eq!(v, b"a half\n");
    }

    #[test]
    fn the_macros_reach_the_real_streams_without_a_panic() {
        crate::safe_eprintln!();
        crate::safe_eprintln!("stderr unit: {}", 1);
        crate::safe_eprint!("stderr unit: no newline\n");
        crate::safe_println!();
        crate::safe_println!("stdout unit: {}", 2);
        crate::safe_print!("stdout unit: no newline\n");
    }
}
