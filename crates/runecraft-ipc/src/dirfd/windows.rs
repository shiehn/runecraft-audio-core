//! Operations relative to a folder held open by handle (the Windows twin of the unix `dirfd`): after a log's install
//! no path is walked. Every name is a single component (a separator, `:`, `.`, `..`, a NUL or an empty name is refused
//! before any call), every open is `NtCreateFile` **relative to the held folder** (`OBJECT_ATTRIBUTES.RootDirectory`,
//! the `openat` twin), and nothing follows a link: each open carries `FILE_OPEN_REPARSE_POINT` and a reparse point is
//! refused.
//!
//! - A live file is opened **without `FILE_SHARE_DELETE`**, so a sweeper's delete or rename of it fails while it is
//!   held; its `flock` twin is `LockFileEx` on its first byte ([`crate::process::windows::flock_exclusive_nonblocking`]).
//! - Links between log files (`current`, `previous`) are **pointer files** on Windows ([`write_pointer`],
//!   [`read_pointer`]): one single-component UTF-8 name of at most [`MAX_POINTER`] bytes, written whole by
//!   `create_excl` plus `rename`, and refused when malformed.
//!
//! # SAFETY contract of this module
//! Each call passes a borrowed, open folder handle, a UTF-16 name buffer and live out-parameters that outlive the call;
//! a handle the kernel returns is wrapped in an owner at once.

use std::io::{Error, ErrorKind, Result};
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle, RawHandle};

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_IF,
    FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NTCREATEFILE_CREATE_DISPOSITION,
    NTCREATEFILE_CREATE_OPTIONS, NtCreateFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_NAME, ERROR_STOPPED_ON_SYMLINK, HANDLE, OBJ_CASE_INSENSITIVE,
    RtlNtStatusToDosError, UNICODE_STRING,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_APPEND_DATA, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_BASIC_INFO, FILE_DELETE_CHILD, FILE_DISPOSITION_FLAG_DELETE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO_EX, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, FILE_ID_BOTH_DIR_INFO, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, FILE_TRAVERSE,
    FileBasicInfo, FileDispositionInfoEx, FileIdBothDirectoryInfo, FileIdBothDirectoryRestartInfo,
    FileStandardInfo, GetDiskFreeSpaceExW, GetFileInformationByHandleEx, GetFinalPathNameByHandleW,
    SYNCHRONIZE, SetFileInformationByHandle,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

/// The unix names over Windows handles, so a caller written against `dirfd` compiles unchanged: `OwnedFd` is an
/// owned handle, `BorrowedFd` a borrowed one, and `as_fd()` borrows any handle owner.
pub mod os {
    pub use std::os::windows::io::{BorrowedHandle as BorrowedFd, OwnedHandle as OwnedFd};

    /// `as_fd()` on Windows: the borrowed handle of a handle owner (a folder, a file).
    pub trait AsFd {
        /// The borrowed handle.
        fn as_fd(&self) -> BorrowedFd<'_>;
    }

    impl<T: std::os::windows::io::AsHandle> AsFd for T {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.as_handle()
        }
    }
}

/// The longest pointer file's content (one file name).
pub const MAX_POINTER: usize = 256;

/// Whether `name` is one plain component: not empty, no separator, no stream (`:`), no NUL, not `.` or `..`.
fn one_component(name: &str) -> bool {
    !(name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', ':', '\0']))
}

fn name_w(name: &str) -> Result<Vec<u16>> {
    if !one_component(name) {
        return Err(Error::from_raw_os_error(ERROR_INVALID_NAME as i32));
    }
    Ok(name.encode_utf16().collect())
}

/// `NtCreateFile` of `name` relative to `dir`, never following a reparse point: the open itself stops on one
/// (`FILE_OPEN_REPARSE_POINT`), and a reparse point opened that way is refused here.
fn nt_open(
    dir: BorrowedHandle<'_>,
    name: &str,
    access: u32,
    share: u32,
    disposition: NTCREATEFILE_CREATE_DISPOSITION,
    options: NTCREATEFILE_CREATE_OPTIONS,
) -> Result<OwnedHandle> {
    nt_open_as(dir, name, access, share, disposition, options, false)
}

/// [`nt_open`], or with `as_itself` a reparse point opened as itself and kept (only `unlink`: deleting a planted link
/// removes the link, never what it names).
fn nt_open_as(
    dir: BorrowedHandle<'_>,
    name: &str,
    access: u32,
    share: u32,
    disposition: NTCREATEFILE_CREATE_DISPOSITION,
    options: NTCREATEFILE_CREATE_OPTIONS,
    as_itself: bool,
) -> Result<OwnedHandle> {
    let mut w = name_w(name)?;
    let us = UNICODE_STRING {
        Length: (w.len() * 2) as u16,
        MaximumLength: (w.len() * 2) as u16,
        Buffer: w.as_mut_ptr(),
    };
    let oa = OBJECT_ATTRIBUTES {
        Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: dir.as_raw_handle() as HANDLE,
        ObjectName: &us,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    // SAFETY: an all-zero IO_STATUS_BLOCK is a valid out-parameter.
    let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    let mut h: HANDLE = std::ptr::null_mut();
    // The mutation check (never in a normal build): the reparse point is followed. `a_planted_link_is_refused` must
    // fail.
    let reparse = if cfg!(mutant_dirfd_follows_links) {
        0
    } else {
        FILE_OPEN_REPARSE_POINT
    };
    // SAFETY: the module's contract: the folder handle, the name and every out-parameter live for the call.
    let st = unsafe {
        NtCreateFile(
            &mut h,
            access | SYNCHRONIZE | FILE_READ_ATTRIBUTES,
            &oa,
            &mut iosb,
            std::ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            share,
            disposition,
            options | FILE_SYNCHRONOUS_IO_NONALERT | reparse,
            std::ptr::null(),
            0,
        )
    };
    if st < 0 {
        // SAFETY: no preconditions.
        return Err(Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(st) } as i32,
        ));
    }
    // SAFETY: a fresh handle this call owns.
    let h = unsafe { OwnedHandle::from_raw_handle(h as RawHandle) };
    if !as_itself
        && !cfg!(mutant_dirfd_follows_links)
        && basic(h.as_raw_handle() as HANDLE)?.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(Error::from_raw_os_error(ERROR_STOPPED_ON_SYMLINK as i32));
    }
    Ok(h)
}

fn basic(h: HANDLE) -> Result<FILE_BASIC_INFO> {
    // SAFETY: an all-zero FILE_BASIC_INFO is a valid out-parameter.
    let mut b: FILE_BASIC_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: a live handle and the structure's own size.
    if unsafe {
        GetFileInformationByHandleEx(
            h,
            FileBasicInfo,
            (&mut b as *mut FILE_BASIC_INFO).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    } == 0
    {
        return Err(Error::last_os_error());
    }
    Ok(b)
}

fn standard(h: HANDLE) -> Result<FILE_STANDARD_INFO> {
    // SAFETY: an all-zero FILE_STANDARD_INFO is a valid out-parameter.
    let mut s: FILE_STANDARD_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: a live handle and the structure's own size.
    if unsafe {
        GetFileInformationByHandleEx(
            h,
            FileStandardInfo,
            (&mut s as *mut FILE_STANDARD_INFO).cast(),
            size_of::<FILE_STANDARD_INFO>() as u32,
        )
    } == 0
    {
        return Err(Error::last_os_error());
    }
    Ok(s)
}

fn raw(h: &OwnedHandle) -> HANDLE {
    h.as_raw_handle() as HANDLE
}

/// The names in `dir` (without `.` and `..`), read from the held handle (`FileIdBothDirectoryInfo`, restarted).
pub fn list(dir: BorrowedHandle<'_>) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut buf = vec![0u64; 8192]; // 64 KiB, 8-aligned for the records
    let mut class = FileIdBothDirectoryRestartInfo;
    loop {
        // SAFETY: the held folder handle and a live, aligned buffer of its byte length.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                dir.as_raw_handle() as HANDLE,
                class,
                buf.as_mut_ptr().cast(),
                (buf.len() * 8) as u32,
            )
        };
        if ok == 0 {
            let e = Error::last_os_error();
            if e.raw_os_error() == Some(18) {
                break; // ERROR_NO_MORE_FILES
            }
            return Err(e);
        }
        class = FileIdBothDirectoryInfo;
        let base = buf.as_ptr() as *const u8;
        let mut off = 0usize;
        loop {
            // SAFETY: `off` is a record's start inside the buffer (the call wrote records chained by
            // NextEntryOffset); the name's bytes lie inside the record.
            let (next, name) = unsafe {
                let r = base.add(off) as *const FILE_ID_BOTH_DIR_INFO;
                let n = (*r).FileNameLength as usize / 2;
                let p = std::ptr::addr_of!((*r).FileName) as *const u16;
                (
                    (*r).NextEntryOffset as usize,
                    String::from_utf16_lossy(std::slice::from_raw_parts(p, n)),
                )
            };
            if name != "." && name != ".." {
                out.push(name);
            }
            if next == 0 {
                break;
            }
            off += next;
        }
    }
    Ok(out)
}

/// What `name` is in `dir`, not following a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Entry {
    /// A regular file.
    pub is_file: bool,
    /// A link (a reparse point; not followed).
    pub is_link: bool,
    /// The size in bytes.
    pub len: u64,
    /// The modification time, in seconds since the epoch.
    pub mtime_secs: i64,
    /// The hard-link count.
    pub links: u64,
}

impl Entry {
    /// A value of these fields.
    #[inline]
    pub fn new(is_file: bool, is_link: bool, len: u64, mtime_secs: i64, links: u64) -> Entry {
        Entry {
            is_file,
            is_link,
            len,
            mtime_secs,
            links,
        }
    }
}

/// A FILETIME (100 ns since 1601) as seconds since the epoch.
fn epoch_secs(t: i64) -> i64 {
    t / 10_000_000 - 11_644_473_600
}

/// What `name` is in `dir`, not following a link; `None` when nothing is there.
pub fn stat(dir: BorrowedHandle<'_>, name: &str) -> Result<Option<Entry>> {
    let mut w = name_w(name)?;
    let us = UNICODE_STRING {
        Length: (w.len() * 2) as u16,
        MaximumLength: (w.len() * 2) as u16,
        Buffer: w.as_mut_ptr(),
    };
    let oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: dir.as_raw_handle() as HANDLE,
        ObjectName: &us,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: std::ptr::null(),
        SecurityQualityOfService: std::ptr::null(),
    };
    // SAFETY: an all-zero IO_STATUS_BLOCK is a valid out-parameter.
    let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    let mut h: HANDLE = std::ptr::null_mut();
    // SAFETY: the module's contract (an attributes-only open that stops on a reparse point).
    let st = unsafe {
        NtCreateFile(
            &mut h,
            FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &oa,
            &mut iosb,
            std::ptr::null(),
            FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
            std::ptr::null(),
            0,
        )
    };
    if st < 0 {
        // SAFETY: no preconditions.
        let e = Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(st) } as i32);
        return if e.kind() == ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(e)
        };
    }
    // SAFETY: a fresh handle this call owns.
    let h = unsafe { OwnedHandle::from_raw_handle(h as RawHandle) };
    let (b, s) = (basic(raw(&h))?, standard(raw(&h))?);
    let link = b.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    Ok(Some(Entry {
        is_file: !s.Directory && !link,
        is_link: link,
        len: s.EndOfFile as u64,
        mtime_secs: epoch_secs(b.LastWriteTime),
        links: u64::from(s.NumberOfLinks),
    }))
}

/// Delete `name` (a file or a link, never a folder), with POSIX semantics (the name goes at once). A file another
/// handle holds without `FILE_SHARE_DELETE` (a live log file) is refused.
pub fn unlink(dir: BorrowedHandle<'_>, name: &str) -> Result<()> {
    let h = nt_open_as(
        dir,
        name,
        DELETE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
        FILE_NON_DIRECTORY_FILE,
        true,
    )?;
    let info = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    // SAFETY: our handle and a live structure of its size.
    if unsafe {
        SetFileInformationByHandle(
            raw(&h),
            FileDispositionInfoEx,
            (&info as *const FILE_DISPOSITION_INFO_EX).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    } == 0
    {
        return Err(Error::last_os_error());
    }
    Ok(())
}

/// Rename `from` to `to` in the same folder, replacing `to` when `replace`: `NtSetInformationFile`
/// (`FileRenameInformationEx`, POSIX semantics) with `RootDirectory` = the held folder and the bare name, so the
/// target is resolved relative to the held folder (never the current directory, never a walked path).
fn rename_in(dir: BorrowedHandle<'_>, from: &str, to: &str, replace: bool) -> Result<()> {
    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_RENAME_INFORMATION, FILE_RENAME_POSIX_SEMANTICS, FILE_RENAME_REPLACE_IF_EXISTS,
        FileRenameInformationEx, NtSetInformationFile,
    };
    let t = name_w(to)?;
    let h = nt_open(
        dir,
        from,
        DELETE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
        FILE_NON_DIRECTORY_FILE,
    )?;
    // FILE_RENAME_INFORMATION with the name inline: the header, then the name's UTF-16 (in u64 words, aligned).
    // At least the structure's own size (the kernel refuses a shorter length, as for a one-character name).
    let bytes = (std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName) + t.len() * 2)
        .max(size_of::<FILE_RENAME_INFORMATION>());
    let mut buf = vec![
        0u64;
        bytes
            .div_ceil(8)
            .max(size_of::<FILE_RENAME_INFORMATION>().div_ceil(8))
    ];
    let p = buf.as_mut_ptr() as *mut FILE_RENAME_INFORMATION;
    // SAFETY: `p` points at a zeroed, aligned buffer large enough for the header and the name.
    unsafe {
        (*p).Anonymous.Flags = FILE_RENAME_POSIX_SEMANTICS
            | if replace {
                FILE_RENAME_REPLACE_IF_EXISTS
            } else {
                0
            };
        (*p).RootDirectory = dir.as_raw_handle() as HANDLE;
        (*p).FileNameLength = (t.len() * 2) as u32;
        std::ptr::copy_nonoverlapping(
            t.as_ptr(),
            std::ptr::addr_of_mut!((*p).FileName) as *mut u16,
            t.len(),
        );
    }
    // SAFETY: an all-zero IO_STATUS_BLOCK is a valid out-parameter.
    let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
    // SAFETY: our handle, a live out-parameter, and the live buffer of `bytes`.
    let st = unsafe {
        NtSetInformationFile(
            raw(&h),
            &mut iosb,
            buf.as_ptr().cast(),
            bytes as u32,
            FileRenameInformationEx,
        )
    };
    if st < 0 {
        // SAFETY: no preconditions.
        return Err(Error::from_raw_os_error(
            unsafe { RtlNtStatusToDosError(st) } as i32,
        ));
    }
    Ok(())
}

/// Rename `from` to `to`, replacing `to` (the pointer files' atomic swap).
pub fn rename(dir: BorrowedHandle<'_>, from: &str, to: &str) -> Result<()> {
    rename_in(dir, from, to, true)
}

/// Rename that never replaces: an existing `to` is refused. The mutation check (never in a normal build) replaces it;
/// `rename_excl_refuses_an_existing_name` must fail.
pub fn rename_excl(dir: BorrowedHandle<'_>, from: &str, to: &str) -> Result<()> {
    rename_in(dir, from, to, cfg!(mutant_rename_excl_replaces))
}

/// Open `name` for reading (an existing regular file, not a link).
pub fn open_read(dir: BorrowedHandle<'_>, name: &str) -> Result<std::fs::File> {
    let h = nt_open(
        dir,
        name,
        FILE_GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
        FILE_NON_DIRECTORY_FILE,
    )?;
    Ok(std::fs::File::from(h))
}

/// A new file `name`, never an existing one (`mode` is the unix permission: unused on Windows, where the folder's
/// inherited ACL applies).
pub fn create_excl(dir: BorrowedHandle<'_>, name: &str, mode: u32) -> Result<std::fs::File> {
    let _ = mode;
    let h = nt_open(
        dir,
        name,
        FILE_GENERIC_WRITE,
        FILE_SHARE_READ,
        FILE_CREATE,
        FILE_NON_DIRECTORY_FILE,
    )?;
    Ok(std::fs::File::from(h))
}

/// Open (or create) `name` for appending, **without `FILE_SHARE_DELETE`** (no sweeper deletes or renames it while it
/// is held), refused unless it is a regular file with one name.
pub fn open_append(dir: BorrowedHandle<'_>, name: &str, mode: u32) -> Result<std::fs::File> {
    let _ = mode;
    let h = nt_open(
        dir,
        name,
        FILE_APPEND_DATA
            | FILE_READ_ATTRIBUTES
            | windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        FILE_OPEN_IF,
        FILE_NON_DIRECTORY_FILE,
    )?;
    let s = standard(raw(&h))?;
    if s.Directory || s.NumberOfLinks != 1 {
        return Err(Error::from(ErrorKind::PermissionDenied));
    }
    Ok(std::fs::File::from(h))
}

/// The access a held folder is opened with: list, traverse, create, delete children, read attributes.
pub(crate) const DIR_ACCESS: u32 = FILE_LIST_DIRECTORY
    | FILE_TRAVERSE
    | FILE_ADD_FILE
    | FILE_ADD_SUBDIRECTORY
    | FILE_DELETE_CHILD
    | FILE_READ_ATTRIBUTES;

/// Create the folder `name` in `parent`.
pub fn mkdir(parent: BorrowedHandle<'_>, name: &str, mode: u32) -> Result<()> {
    let _ = mode;
    nt_open(
        parent,
        name,
        DIR_ACCESS,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_CREATE,
        FILE_DIRECTORY_FILE,
    )
    .map(drop)
}

/// Open the folder `name` in `parent` (not following a link), as a held folder.
pub fn open_dir(parent: BorrowedHandle<'_>, name: &str) -> Result<OwnedHandle> {
    nt_open(
        parent,
        name,
        DIR_ACCESS,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
        FILE_DIRECTORY_FILE,
    )
}

/// The bytes the caller may still use on the volume of the held folder.
pub fn free_bytes(dir: BorrowedHandle<'_>) -> Option<u64> {
    let mut path = vec![0u16; 1024];
    // SAFETY: the held handle and a live buffer of its length (in characters).
    let n = unsafe {
        GetFinalPathNameByHandleW(
            dir.as_raw_handle() as HANDLE,
            path.as_mut_ptr(),
            path.len() as u32,
            0,
        )
    };
    if n == 0 || n as usize >= path.len() {
        return None;
    }
    path.truncate(n as usize);
    path.push(0);
    let mut free = 0u64;
    // SAFETY: a NUL-terminated path and a live out-parameter.
    if unsafe {
        GetDiskFreeSpaceExW(
            path.as_ptr(),
            &mut free,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    } == 0
    {
        return None;
    }
    Some(free)
}

/// A pointer file's content, if it is well formed: one single-component UTF-8 name of at most [`MAX_POINTER`] bytes
/// (no separator, no `:`, no NUL, not `.` or `..`). The mutation check (never in a normal build) takes any content;
/// `a_malformed_pointer_is_refused` must fail.
pub fn parse_pointer(bytes: &[u8]) -> Option<String> {
    if cfg!(mutant_pointer_unvalidated) {
        return Some(String::from_utf8_lossy(bytes).into_owned());
    }
    if bytes.len() > MAX_POINTER {
        return None;
    }
    let s = std::str::from_utf8(bytes).ok()?;
    one_component(s).then(|| s.to_string())
}

/// The name the pointer file `name` holds (Windows' `readlink`), if it exists, is not a link, and is well formed.
pub fn read_pointer(dir: BorrowedHandle<'_>, name: &str) -> Option<String> {
    use std::io::Read;
    let mut f = open_read(dir, name).ok()?;
    let mut b = Vec::with_capacity(MAX_POINTER + 1);
    f.by_ref()
        .take(MAX_POINTER as u64 + 1)
        .read_to_end(&mut b)
        .ok()?;
    parse_pointer(&b)
}

/// Point `name` at `target` (Windows' `symlink` plus rename): the whole name written to a fresh `<name>.tmp`, then
/// renamed over `name`, so a reader sees the old pointer or the new one, never a part.
pub fn write_pointer(dir: BorrowedHandle<'_>, name: &str, target: &str) -> Result<()> {
    use std::io::Write;
    if !one_component(target) || target.len() > MAX_POINTER {
        return Err(Error::from_raw_os_error(ERROR_INVALID_NAME as i32));
    }
    let tmp = format!("{name}.tmp");
    let _ = unlink(dir, &tmp);
    let mut f = create_excl(dir, &tmp, 0o600)?;
    let r = f.write_all(target.as_bytes()).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = r.and_then(|()| rename(dir, &tmp, name)) {
        let _ = unlink(dir, &tmp);
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::io::AsHandle;

    fn held(name: &str) -> (std::path::PathBuf, OwnedHandle) {
        // A canonical folder (TEMP may be an 8.3 short path, which the explicit-folder rule refuses, rightly).
        let tmp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let tmp = std::path::PathBuf::from(
            tmp.to_string_lossy()
                .trim_start_matches(r"\\?\")
                .to_string(),
        );
        let d = tmp.join(format!("rc-dirfd-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let (h, _) = crate::process::windows::resolve_explicit_dir(&d).unwrap();
        (d, h)
    }

    #[test]
    fn files_are_made_listed_stated_renamed_and_removed_relative_to_the_folder() {
        use std::io::Write;
        let (d, h) = held("ops");
        let dir = h.as_handle();
        create_excl(dir, "a.log", 0o600)
            .unwrap()
            .write_all(b"abc")
            .unwrap();
        assert!(
            create_excl(dir, "a.log", 0o600).is_err(),
            "never an existing one"
        );
        let e = stat(dir, "a.log").unwrap().unwrap();
        assert!(e.is_file && !e.is_link && e.len == 3 && e.links == 1);
        assert_eq!(stat(dir, "nothing").unwrap(), None);
        mkdir(dir, "sub", 0o700).unwrap();
        let mut names = list(dir).unwrap();
        names.sort();
        assert_eq!(names, ["a.log", "sub"]);
        rename(dir, "a.log", "b.log").unwrap();
        assert!(d.join("b.log").exists() && !d.join("a.log").exists());
        unlink(dir, "b.log").unwrap();
        assert!(!d.join("b.log").exists());
        for bad in ["", ".", "..", "a/b", r"a\b", "a:stream", "a\0b"] {
            assert!(stat(dir, bad).is_err(), "{bad:?}");
        }
        assert!(free_bytes(dir).is_some_and(|n| n > 0));
    }

    /// The `flock` twin: a file this handle locks reads busy to another handle, and free once unlocked.
    /// `--cfg mutant_flock_always_free` must fail this.
    #[test]
    fn a_held_file_reads_busy_to_another_handle() {
        use crate::process::windows::{flock_exclusive_nonblocking, flock_unlock};
        let (_d, h) = held("lock");
        let dir = h.as_handle();
        let live = open_append(dir, "live.log", 0o600).unwrap();
        assert!(
            flock_exclusive_nonblocking(live.as_handle()),
            "the writer takes it"
        );
        let other = open_read(dir, "live.log").unwrap();
        assert!(
            !flock_exclusive_nonblocking(other.as_handle()),
            "busy to another handle"
        );
        // the lock blocks no read of the data (a viewer tails the live log)
        use std::io::{Read, Write};
        (&live).write_all(b"line\n").unwrap();
        let mut got = String::new();
        open_read(dir, "live.log")
            .unwrap()
            .read_to_string(&mut got)
            .unwrap();
        assert_eq!(got, "line\n");
        flock_unlock(live.as_handle());
        assert!(
            flock_exclusive_nonblocking(other.as_handle()),
            "free once unlocked"
        );
        flock_unlock(other.as_handle());
    }

    /// `rename_excl` never replaces. `--cfg mutant_rename_excl_replaces` must fail this.
    #[test]
    fn rename_excl_refuses_an_existing_name() {
        let (_d, h) = held("excl");
        let dir = h.as_handle();
        drop(create_excl(dir, "x", 0o600).unwrap());
        drop(create_excl(dir, "y", 0o600).unwrap());
        assert!(rename_excl(dir, "x", "y").is_err());
        rename_excl(dir, "x", "z").unwrap();
    }

    /// A live file (held by `open_append`) can't be deleted or renamed by a sweeper.
    #[test]
    fn a_live_file_cannot_be_swept() {
        let (d, h) = held("live");
        let dir = h.as_handle();
        let f = open_append(dir, "live.log", 0o600).unwrap();
        assert!(
            unlink(dir, "live.log").is_err(),
            "the live file is not deletable"
        );
        assert!(rename(dir, "live.log", "moved.log").is_err());
        drop(f);
        unlink(dir, "live.log").unwrap();
        assert!(!d.join("live.log").exists());
    }

    /// A planted link (a symbolic link, if this machine allows one, or a junction) is refused by every open, as itself.
    /// `--cfg mutant_dirfd_follows_links` must fail this.
    #[test]
    fn a_planted_link_is_refused() {
        let (d, h) = held("link");
        let dir = h.as_handle();
        let outside = held("link-target").0;
        std::fs::write(outside.join("secret.log"), b"x").unwrap();
        // a junction needs no privilege
        let st = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(d.join("planted"))
            .arg(&outside)
            .output()
            .unwrap();
        assert!(st.status.success(), "{st:?}");
        assert!(
            open_dir(dir, "planted").is_err(),
            "a junction is not followed"
        );
        assert!(stat(dir, "planted").unwrap().unwrap().is_link);
        assert!(open_read(dir, "planted").is_err());
    }

    /// A pointer holds one well-formed name; anything else reads as no pointer. `--cfg mutant_pointer_unvalidated`
    /// must fail this.
    #[test]
    fn a_malformed_pointer_is_refused() {
        assert_eq!(parse_pointer(b"core-1.log").as_deref(), Some("core-1.log"));
        for bad in [
            &b""[..],
            b"..",
            b".",
            b"a/b",
            b"a\\b",
            b"C:x",
            b"a\0b",
            &[0xff, 0xfe],
            &[b'a'; MAX_POINTER + 1],
        ] {
            assert_eq!(parse_pointer(bad), None, "{bad:?}");
        }
        let (_d, h) = held("ptr");
        let dir = h.as_handle();
        write_pointer(dir, "current.txt", "core-1.log").unwrap();
        assert_eq!(
            read_pointer(dir, "current.txt").as_deref(),
            Some("core-1.log")
        );
        write_pointer(dir, "current.txt", "core-2.log").unwrap();
        assert_eq!(
            read_pointer(dir, "current.txt").as_deref(),
            Some("core-2.log"),
            "swapped whole"
        );
        assert!(write_pointer(dir, "current.txt", "../x").is_err());
        use std::io::Write;
        drop(
            create_excl(dir, "bad.txt", 0o600)
                .unwrap()
                .write_all(b"../../etc"),
        );
        assert_eq!(read_pointer(dir, "bad.txt"), None);
    }
}
