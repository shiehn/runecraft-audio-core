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

/// The access [`open_dir_path_nofollow_any`] opens a folder it only passes through with (the volume root and every
/// intermediate component): list, traverse, read attributes, synchronize. No write right: a standard user holds none
/// of `DIR_ACCESS`'s write rights on `C:\` or `C:\Users`, and a folder walked through needs none.
const WALK_ACCESS: u32 = FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;

/// The walk's access for the root and the intermediate components. The mutation check (never in a normal build)
/// asks `DIR_ACCESS` of them; `the_walk_asks_write_rights_of_the_final_folder_only` must fail.
fn walk_access() -> u32 {
    if cfg!(mutant_dirfd_walk_full_access) {
        DIR_ACCESS
    } else {
        WALK_ACCESS
    }
}

#[cfg(test)]
thread_local! {
    /// The test seam: while it holds a list, the access mask each open of this thread's walks asks for, in order.
    static WALK_RECORD: std::cell::RefCell<Option<Vec<u32>>> = const { std::cell::RefCell::new(None) };
}

/// Report one walk open's access mask to the test seam.
#[cfg(test)]
fn note_walk_access(access: u32) {
    WALK_RECORD.with(|r| {
        if let Some(v) = r.borrow_mut().as_mut() {
            v.push(access);
        }
    });
}

/// Outside tests nothing is recorded.
#[cfg(not(test))]
#[inline]
fn note_walk_access(_access: u32) {}

/// One component of the walk: the folder `name` in `parent`, opened with `access` as [`open_dir`] opens it (the same
/// share modes, not following a link, a reparse point refused).
fn open_walk_component(parent: BorrowedHandle<'_>, name: &str, access: u32) -> Result<OwnedHandle> {
    note_walk_access(access);
    nt_open(
        parent,
        name,
        access,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
        FILE_DIRECTORY_FILE,
    )
}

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

/// `open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW_ANY)` on Windows: an absolute drive-letter path (`C:\...`, or
/// `\\?\C:\...`) opened as a held folder one component at a time from the volume's root, each component relative to
/// the one before (as [`open_dir`] opens it), so a reparse point in ANY component is refused. A relative path, a UNC
/// or device path, or a `..` component is refused before any open.
///
/// Only the final folder is opened with the held-folder access (`DIR_ACCESS`: the returned handle creates and
/// deletes in it). The volume root and every intermediate component are opened with list, traverse, read attributes
/// and synchronize only: a standard user holds no write right on `C:\` or `C:\Users`, and a folder the walk only
/// passes through needs none. A path that names the volume root itself opens the root with `DIR_ACCESS`.
pub fn open_dir_path_nofollow_any(path: &std::path::Path) -> Result<OwnedHandle> {
    use std::os::windows::io::AsHandle;
    use std::path::{Component, Prefix};
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, OPEN_EXISTING,
    };
    let invalid = || Error::from_raw_os_error(ERROR_INVALID_NAME as i32);
    let mut parts = path.components();
    let drive = match (parts.next(), parts.next()) {
        (Some(Component::Prefix(p)), Some(Component::RootDir)) => match p.kind() {
            Prefix::Disk(d) | Prefix::VerbatimDisk(d) => d,
            _ => return Err(invalid()),
        },
        _ => return Err(invalid()),
    };
    let rest: Vec<&str> = parts
        .filter(|c| *c != Component::CurDir)
        .filter(|c| !(cfg!(mutant_dirfd_path_dotdot) && *c == Component::ParentDir))
        .map(|c| match c {
            Component::Normal(n) => n.to_str().ok_or_else(invalid),
            _ => Err(invalid()),
        })
        .collect::<Result<_>>()?;
    let root: Vec<u16> = format!(r"\\?\{}:\", char::from(drive))
        .encode_utf16()
        .chain(Some(0))
        .collect();
    // The root is the final component only when the path names it; otherwise the walk passes through it (as through
    // every intermediate component) with walk access only, and only the final folder gets `DIR_ACCESS`.
    let root_access = if rest.is_empty() {
        DIR_ACCESS
    } else {
        walk_access()
    };
    note_walk_access(root_access);
    // SAFETY: a NUL-terminated path that outlives the call; no security attributes, no template.
    let h = unsafe {
        CreateFileW(
            root.as_ptr(),
            root_access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(Error::last_os_error());
    }
    // SAFETY: a fresh handle this call owns.
    let mut cur = unsafe { OwnedHandle::from_raw_handle(h as RawHandle) };
    let last = rest.len();
    for (i, name) in rest.into_iter().enumerate() {
        // Only the final component is the folder the caller holds; the others are walked through.
        let access = if i + 1 == last {
            DIR_ACCESS
        } else {
            walk_access()
        };
        cur = open_walk_component(cur.as_handle(), name, access)?;
    }
    Ok(cur)
}

/// `unlinkat(dir, name, AT_REMOVEDIR)` on Windows: the empty folder `name` (a reparse point is refused, as unix
/// refuses a link; a folder with anything in it is `DirectoryNotEmpty`), deleted with POSIX semantics.
pub fn rmdir(dir: BorrowedHandle<'_>, name: &str) -> Result<()> {
    let h = nt_open(
        dir,
        name,
        DELETE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
        FILE_DIRECTORY_FILE,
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

/// A 128-bit file id as a 64-bit inode: refused when it does not fit (ReFS), never folded, so two files never share
/// an identity.
fn narrow(id: [u8; 16]) -> Result<u64> {
    let id = u128::from_le_bytes(id);
    if id >> 64 != 0 && !cfg!(mutant_dirfd_id_folded) {
        return Err(Error::new(
            ErrorKind::Unsupported,
            "a file id wider than 64 bits is not an identity this floor holds",
        ));
    }
    Ok(id as u64)
}

fn id_of(h: HANDLE) -> Result<(u64, u64)> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ID_INFO, FileIdInfo};
    // SAFETY: an all-zero FILE_ID_INFO is a valid out-parameter.
    let mut info: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: an open handle and a live structure of its size.
    if unsafe {
        GetFileInformationByHandleEx(
            h,
            FileIdInfo,
            (&mut info as *mut FILE_ID_INFO).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    } == 0
    {
        return Err(Error::last_os_error());
    }
    Ok((info.VolumeSerialNumber, narrow(info.FileId.Identifier)?))
}

/// `fstat(fd)`'s `(st_dev, st_ino)` on Windows: the volume serial and the file id (`FileIdInfo`) of an open file or
/// folder, its identity.
pub fn id(fd: BorrowedHandle<'_>) -> Result<(u64, u64)> {
    id_of(fd.as_raw_handle() as HANDLE)
}

/// What `name` is in `dir`, by identity, not following a reparse point: `(dev, ino, is_dir, is_link)` as [`id`] gives
/// them; `None` when absent. A reparse point (a junction, a symbolic link) is a link and never a folder, as unix's
/// `S_IFLNK`.
pub fn stat_id(dir: BorrowedHandle<'_>, name: &str) -> Result<Option<(u64, u64, bool, bool)>> {
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY;
    let h = match nt_open_as(
        dir,
        name,
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        FILE_OPEN,
        0,
        true,
    ) {
        Ok(h) => h,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let (dev, ino) = id_of(raw(&h))?;
    let attrs = basic(raw(&h))?.FileAttributes;
    let link = attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    Ok(Some((
        dev,
        ino,
        attrs & FILE_ATTRIBUTE_DIRECTORY != 0 && !link,
        link,
    )))
}

/// `rename` from one held folder to another that never replaces (the unix `RENAME_EXCL` / `RENAME_NOREPLACE`):
/// `FileRenameInformationEx` (POSIX semantics) with `RootDirectory` = `to_dir`; `from` is opened without following a
/// link.
pub fn rename_excl_between(
    from_dir: BorrowedHandle<'_>,
    from: &str,
    to_dir: BorrowedHandle<'_>,
    to: &str,
) -> Result<()> {
    windows::rename_between_io(from_dir, from, to_dir, to, false)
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

/// Windows extension; may change in 0.x. Windows-only calls with no unix twin yet: the facts of an open handle a path
/// policy judges, and the handle-relative hard link and cross-folder rename. Each refusal or failure is the crate's
/// [`Error`](crate::Error): [`Refused`](crate::Error::Refused) with the reason, or [`Os`](crate::Error::Os) with the
/// OS error code.
pub mod windows {
    use super::{name_w, nt_open, raw};
    use std::ffi::OsString;
    use std::io::{Error, Result};
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
    use std::path::{Path, PathBuf};

    use windows_sys::Wdk::Storage::FileSystem::{
        FILE_ACCESS_INFORMATION, FILE_LINK_ENTRY_INFORMATION, FILE_LINK_INFORMATION,
        FILE_LINK_POSIX_SEMANTICS, FILE_LINK_REPLACE_IF_EXISTS, FILE_LINKS_INFORMATION,
        FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_RENAME_INFORMATION, FILE_RENAME_POSIX_SEMANTICS,
        FILE_RENAME_REPLACE_IF_EXISTS, FileAccessInformation, FileHardLinkInformation,
        FileLinkInformationEx, FileRenameInformationEx, NtQueryInformationFile,
        NtSetInformationFile,
    };
    use windows_sys::Win32::Foundation::{
        GetLastError, HANDLE, INVALID_HANDLE_VALUE, RtlNtStatusToDosError, STATUS_BUFFER_OVERFLOW,
        STATUS_BUFFER_TOO_SMALL,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0, FILE_ID_INFO,
        FILE_NAME_NORMALIZED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_TYPE_DISK, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA,
        FileIdInfo, FileIdType, GetFileInformationByHandleEx, GetFileType,
        GetFinalPathNameByHandleW, OpenFileById, VOLUME_NAME_DOS, VOLUME_NAME_GUID, WRITE_DAC,
        WRITE_OWNER,
    };
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    /// The access rights that make an open a write: any of these in a handle's granted mask, whatever its caller
    /// asked for.
    pub const WRITE_RIGHTS: u32 = FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_ATTRIBUTES
        | FILE_WRITE_EA
        | DELETE
        | WRITE_DAC
        | WRITE_OWNER;

    /// What an open handle is, read from the handle itself (never by path): the facts a path policy judges after the
    /// open. Every field is read or the call fails: never a default.
    #[derive(Clone, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct Facts {
        /// A disk file or folder (`GetFileType` is `FILE_TYPE_DISK`): not a device, a pipe or a console.
        disk: bool,
        /// A folder.
        directory: bool,
        /// The handle is a reparse point itself (it was opened without following one).
        reparse_point: bool,
        /// Its final path in the drive-letter form (`\\?\C:\...`), normalized. None for a file on a volume with no
        /// drive letter.
        final_dos: Option<PathBuf>,
        /// Its final path in the volume-GUID form (`\\?\Volume{...}\...`).
        final_guid: PathBuf,
        /// Its volume's serial number (with [`Facts::file_id`], the file's identity: two handles are one file
        /// exactly when both are equal).
        volume_serial: u64,
        /// Its 128-bit file id on that volume.
        file_id: [u8; 16],
        /// Every name of the file (its hard links), each a full path in the drive-letter form when it has one,
        /// otherwise the volume-GUID form, read from the handle.
        names: Vec<PathBuf>,
        /// The access the handle was granted (`FileAccessInformation`).
        granted: u32,
    }

    impl Facts {
        /// A disk file or folder (`GetFileType` is `FILE_TYPE_DISK`): not a device, a pipe or a console.
        pub fn disk(&self) -> bool {
            self.disk
        }

        /// A folder.
        pub fn directory(&self) -> bool {
            self.directory
        }

        /// The handle is a reparse point itself (it was opened without following one).
        pub fn reparse_point(&self) -> bool {
            self.reparse_point
        }

        /// Its final path in the drive-letter form (`\\?\C:\...`), normalized; None for a file on a volume with no
        /// drive letter (and for a handle that is not a disk file).
        pub fn final_dos(&self) -> Option<&Path> {
            self.final_dos.as_deref()
        }

        /// Its final path in the volume-GUID form (`\\?\Volume{...}\...`); empty for a handle that is not a disk
        /// file.
        pub fn final_guid(&self) -> &Path {
            &self.final_guid
        }

        /// Its volume's serial number (with [`Facts::file_id`], the file's identity: two handles are one file
        /// exactly when both are equal).
        pub fn volume_serial(&self) -> u64 {
            self.volume_serial
        }

        /// Its 128-bit file id on that volume.
        pub fn file_id(&self) -> [u8; 16] {
            self.file_id
        }

        /// Every name of the file (its hard links), each a full path in the drive-letter form when it has one,
        /// otherwise the volume-GUID form.
        pub fn names(&self) -> &[PathBuf] {
            &self.names
        }

        /// The access the handle was granted (`FileAccessInformation`).
        pub fn granted(&self) -> u32 {
            self.granted
        }

        /// The handle was granted any of [`WRITE_RIGHTS`].
        pub fn grants_write(&self) -> bool {
            self.granted & WRITE_RIGHTS != 0
        }
    }

    /// The crate's error for an `io::Error` of this module: the OS code when there is one, else a refusal with the
    /// text.
    fn typed(e: Error) -> crate::Error {
        match e.raw_os_error() {
            Some(code) => crate::Error::Os(code),
            None => crate::Error::Refused(e.to_string()),
        }
    }

    /// A name that is not one plain component, refused before any call.
    fn component(name: &str) -> std::result::Result<(), crate::Error> {
        if super::one_component(name) {
            Ok(())
        } else {
            Err(crate::Error::Refused(format!(
                "{name:?} is not one plain name (no separator, stream, NUL, \".\" or \"..\")"
            )))
        }
    }

    /// The [`Facts`] of an open handle. A disk handle's every fact is read, or the call fails; a handle that is not a
    /// disk file (a device, a pipe) reports `disk: false` and no path, name or identity.
    pub fn facts(h: BorrowedHandle<'_>) -> std::result::Result<Facts, crate::Error> {
        facts_io(h).map_err(typed)
    }

    fn facts_io(h: BorrowedHandle<'_>) -> Result<Facts> {
        let hh = h.as_raw_handle() as HANDLE;
        // SAFETY: a borrowed, open handle.
        let disk = unsafe { GetFileType(hh) } == FILE_TYPE_DISK;
        let granted = granted_access(hh)?;
        if !disk {
            return Ok(Facts {
                disk,
                directory: false,
                reparse_point: false,
                final_dos: None,
                final_guid: PathBuf::new(),
                volume_serial: 0,
                file_id: [0; 16],
                names: Vec::new(),
                granted,
            });
        }
        let basic = super::basic(hh)?;
        let final_guid = final_path(hh, VOLUME_NAME_GUID)?;
        let final_dos = final_path(hh, VOLUME_NAME_DOS).ok();
        let (volume_serial, file_id) = identity(hh)?;
        let directory = basic.FileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0;
        let names = if directory {
            vec![final_dos.clone().unwrap_or_else(|| final_guid.clone())]
        } else {
            link_names(h)?
        };
        Ok(Facts {
            disk,
            directory,
            reparse_point: basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
            final_dos,
            final_guid,
            volume_serial,
            file_id,
            names,
            granted,
        })
    }

    fn granted_access(h: HANDLE) -> Result<u32> {
        let mut info = FILE_ACCESS_INFORMATION { AccessFlags: 0 };
        // SAFETY: an all-zero IO_STATUS_BLOCK is a valid out-parameter.
        let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
        // SAFETY: a borrowed handle; `info` is live and its size passed.
        let st = unsafe {
            NtQueryInformationFile(
                h,
                &mut iosb,
                (&mut info as *mut FILE_ACCESS_INFORMATION).cast(),
                std::mem::size_of::<FILE_ACCESS_INFORMATION>() as u32,
                FileAccessInformation,
            )
        };
        if st < 0 {
            return Err(nt_err(st));
        }
        Ok(info.AccessFlags)
    }

    fn nt_err(st: i32) -> Error {
        // SAFETY: no preconditions.
        Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(st) } as i32)
    }

    fn final_path(h: HANDLE, volume: u32) -> Result<PathBuf> {
        let mut buf = vec![0u16; 512];
        loop {
            // SAFETY: `buf` holds `buf.len()` units, as passed; the handle is borrowed for the call.
            let n = unsafe {
                GetFinalPathNameByHandleW(
                    h,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    FILE_NAME_NORMALIZED | volume,
                )
            } as usize;
            if n == 0 {
                return Err(Error::last_os_error());
            }
            // The mutation check (never in a normal build): a path past the buffer is cut to it.
            // `a_long_handle_path_is_reported_whole` must fail.
            if n < buf.len() || cfg!(mutant_facts_path_truncated) {
                return Ok(PathBuf::from(OsString::from_wide(&buf[..n.min(buf.len())])));
            }
            if n > 64 * 1024 {
                return Err(Error::other("a final path past 64 K units"));
            }
            buf.resize(n, 0);
        }
    }

    fn identity(h: HANDLE) -> Result<(u64, [u8; 16])> {
        // SAFETY: an all-zero FILE_ID_INFO is a valid out-parameter.
        let mut info: FILE_ID_INFO = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is live, its size passed.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                h,
                FileIdInfo,
                (&mut info as *mut FILE_ID_INFO).cast(),
                std::mem::size_of::<FILE_ID_INFO>() as u32,
            )
        };
        if ok == 0 {
            return Err(Error::last_os_error());
        }
        Ok((info.VolumeSerialNumber, info.FileId.Identifier))
    }

    /// Every hard-link name of a file, each as a full path: each link's parent opened by id on the handle's volume
    /// (for no access) and its final path joined with the link's name. Every name or an error.
    fn link_names(h: BorrowedHandle<'_>) -> Result<Vec<PathBuf>> {
        let mut buf = vec![0u64; 512];
        loop {
            // SAFETY: an all-zero IO_STATUS_BLOCK is a valid out-parameter.
            let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
            let len = (buf.len() * 8) as u32;
            // SAFETY: `buf` holds `len` bytes, as passed.
            let st = unsafe {
                NtQueryInformationFile(
                    h.as_raw_handle() as HANDLE,
                    &mut iosb,
                    buf.as_mut_ptr().cast(),
                    len,
                    FileHardLinkInformation,
                )
            };
            if st == STATUS_BUFFER_OVERFLOW || st == STATUS_BUFFER_TOO_SMALL {
                // SAFETY: the header was written (BytesNeeded is its first field).
                let need = unsafe { (*(buf.as_ptr() as *const FILE_LINKS_INFORMATION)).BytesNeeded }
                    as usize;
                let need = need.max(len as usize * 2);
                if need > 1024 * 1024 {
                    return Err(Error::other("a file's link list past 1 MiB"));
                }
                buf.resize(need.div_ceil(8), 0);
                continue;
            }
            if st < 0 {
                return Err(nt_err(st));
            }
            break;
        }
        // SAFETY: `buf` is initialised; read as bytes.
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), buf.len() * 8) };
        let rd = |o: usize, n: usize| -> Result<&[u8]> {
            bytes
                .get(o..o + n)
                .ok_or_else(|| Error::other("a link entry past the buffer"))
        };
        let u32_at =
            |o: usize| -> Result<u32> { Ok(u32::from_le_bytes(rd(o, 4)?.try_into().expect("4"))) };
        let count = u32_at(std::mem::offset_of!(
            FILE_LINKS_INFORMATION,
            EntriesReturned
        ))? as usize;
        let mut at = std::mem::offset_of!(FILE_LINKS_INFORMATION, Entry);
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let parent = i64::from_le_bytes(
                rd(
                    at + std::mem::offset_of!(FILE_LINK_ENTRY_INFORMATION, ParentFileId),
                    8,
                )?
                .try_into()
                .expect("8"),
            );
            let units =
                u32_at(at + std::mem::offset_of!(FILE_LINK_ENTRY_INFORMATION, FileNameLength))?
                    as usize;
            let raw_name = rd(
                at + std::mem::offset_of!(FILE_LINK_ENTRY_INFORMATION, FileName),
                units * 2,
            )?;
            let name: Vec<u16> = raw_name
                .as_chunks::<2>()
                .0
                .iter()
                .map(|b| u16::from_le_bytes(*b))
                .collect();
            let folder = open_by_id(h, parent)?;
            let fh = folder.as_raw_handle() as HANDLE;
            let base =
                final_path(fh, VOLUME_NAME_DOS).or_else(|_| final_path(fh, VOLUME_NAME_GUID))?;
            out.push(base.join(OsString::from_wide(&name)));
            // The mutation check (never in a normal build): only the first name is read.
            // `every_name_of_a_hard_linked_file_is_reported` must fail.
            if cfg!(mutant_facts_first_name_only) {
                break;
            }
            let next =
                u32_at(at + std::mem::offset_of!(FILE_LINK_ENTRY_INFORMATION, NextEntryOffset))?
                    as usize;
            if next == 0 {
                if i + 1 != count {
                    return Err(Error::other("a link list shorter than its count"));
                }
                break;
            }
            at += next;
        }
        Ok(out)
    }

    fn open_by_id(volume_hint: BorrowedHandle<'_>, id: i64) -> Result<OwnedHandle> {
        let d = FILE_ID_DESCRIPTOR {
            dwSize: std::mem::size_of::<FILE_ID_DESCRIPTOR>() as u32,
            Type: FileIdType,
            Anonymous: FILE_ID_DESCRIPTOR_0 { FileId: id },
        };
        // SAFETY: a live descriptor; read-attributes only, every share mode; owned at once.
        let h = unsafe {
            OpenFileById(
                volume_hint.as_raw_handle() as HANDLE,
                &d,
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                FILE_FLAG_BACKUP_SEMANTICS,
            )
        };
        if h == INVALID_HANDLE_VALUE {
            // SAFETY: reads this thread's last error.
            return Err(Error::from_raw_os_error(unsafe { GetLastError() } as i32));
        }
        // SAFETY: a valid handle just returned, owned here.
        Ok(unsafe { OwnedHandle::from_raw_handle(h as _) })
    }

    /// The header-plus-name buffer of a rename or link request: the structure, then the name's UTF-16, in aligned
    /// words, at least the structure's own size (the kernel refuses a shorter length).
    fn named_request<T>(name_at: usize, name: &[u16]) -> (Vec<u64>, usize) {
        let bytes = (name_at + name.len() * 2).max(std::mem::size_of::<T>());
        (vec![0u64; bytes.div_ceil(8)], bytes)
    }

    /// A hard link to `from` (in `dir`) named `to` in `to_dir`, both held folders, never replacing an existing name:
    /// `NtSetInformationFile` (`FileLinkInformationEx`, POSIX semantics) with `RootDirectory` = `to_dir`. `from` is
    /// opened without following a link (a reparse point is refused).
    pub fn link(
        dir: BorrowedHandle<'_>,
        from: &str,
        to_dir: BorrowedHandle<'_>,
        to: &str,
    ) -> std::result::Result<(), crate::Error> {
        component(from)?;
        component(to)?;
        link_io(dir, from, to_dir, to).map_err(typed)
    }

    fn link_io(
        dir: BorrowedHandle<'_>,
        from: &str,
        to_dir: BorrowedHandle<'_>,
        to: &str,
    ) -> Result<()> {
        let t = name_w(to)?;
        let h = nt_open(
            dir,
            from,
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE,
        )?;
        let (mut buf, bytes) = named_request::<FILE_LINK_INFORMATION>(
            std::mem::offset_of!(FILE_LINK_INFORMATION, FileName),
            &t,
        );
        let p = buf.as_mut_ptr() as *mut FILE_LINK_INFORMATION;
        // SAFETY: `p` points at a zeroed, aligned buffer large enough for the header and the name.
        unsafe {
            // The mutation check (never in a normal build): an existing name is replaced.
            // `a_link_never_replaces_an_existing_name` must fail.
            (*p).Anonymous.Flags = FILE_LINK_POSIX_SEMANTICS
                | if cfg!(mutant_link_replaces) {
                    FILE_LINK_REPLACE_IF_EXISTS
                } else {
                    0
                };
            (*p).RootDirectory = to_dir.as_raw_handle() as HANDLE;
            (*p).FileNameLength = (t.len() * 2) as u32;
            std::ptr::copy_nonoverlapping(
                t.as_ptr(),
                std::ptr::addr_of_mut!((*p).FileName) as *mut u16,
                t.len(),
            );
        }
        set_info(raw(&h), &buf, bytes, FileLinkInformationEx)
    }

    /// Rename `from` (in `dir`) to `to` in `to_dir`, both held folders, replacing an existing `to` only when
    /// `replace`: `FileRenameInformationEx` (POSIX semantics) with `RootDirectory` = `to_dir`. `from` is opened
    /// without following a link.
    pub fn rename_between(
        dir: BorrowedHandle<'_>,
        from: &str,
        to_dir: BorrowedHandle<'_>,
        to: &str,
        replace: bool,
    ) -> std::result::Result<(), crate::Error> {
        component(from)?;
        component(to)?;
        rename_between_io(dir, from, to_dir, to, replace).map_err(typed)
    }

    pub(super) fn rename_between_io(
        dir: BorrowedHandle<'_>,
        from: &str,
        to_dir: BorrowedHandle<'_>,
        to: &str,
        replace: bool,
    ) -> Result<()> {
        let t = name_w(to)?;
        let h = nt_open(
            dir,
            from,
            DELETE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE,
        )?;
        let (mut buf, bytes) = named_request::<FILE_RENAME_INFORMATION>(
            std::mem::offset_of!(FILE_RENAME_INFORMATION, FileName),
            &t,
        );
        let p = buf.as_mut_ptr() as *mut FILE_RENAME_INFORMATION;
        // SAFETY: `p` points at a zeroed, aligned buffer large enough for the header and the name.
        unsafe {
            (*p).Anonymous.Flags = FILE_RENAME_POSIX_SEMANTICS
                | if replace {
                    FILE_RENAME_REPLACE_IF_EXISTS
                } else {
                    0
                };
            (*p).RootDirectory = to_dir.as_raw_handle() as HANDLE;
            (*p).FileNameLength = (t.len() * 2) as u32;
            std::ptr::copy_nonoverlapping(
                t.as_ptr(),
                std::ptr::addr_of_mut!((*p).FileName) as *mut u16,
                t.len(),
            );
        }
        set_info(raw(&h), &buf, bytes, FileRenameInformationEx)
    }

    fn set_info(h: HANDLE, buf: &[u64], bytes: usize, class: i32) -> Result<()> {
        // SAFETY: an all-zero IO_STATUS_BLOCK is a valid out-parameter.
        let mut iosb: IO_STATUS_BLOCK = unsafe { std::mem::zeroed() };
        // SAFETY: our handle, a live out-parameter, and the live buffer of `bytes`.
        let st =
            unsafe { NtSetInformationFile(h, &mut iosb, buf.as_ptr().cast(), bytes as u32, class) };
        if st < 0 {
            return Err(nt_err(st));
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        #![allow(clippy::disallowed_methods, clippy::disallowed_types)]
        use super::super::create_excl;
        use super::*;
        use std::os::windows::io::AsHandle;

        fn scratch(name: &str) -> PathBuf {
            let base = std::env::var_os("CARGO_TARGET_TMPDIR")
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            let d = base.join(format!("dirfd-win-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::canonicalize(&d).unwrap()
        }

        fn plain(p: &std::path::Path) -> String {
            p.to_string_lossy()
                .trim_start_matches(r"\\?\")
                .to_lowercase()
        }

        /// A file's facts: a disk file, its final paths, its identity, its one name, and a write handle's granted
        /// mask (a read handle's has no write right).
        #[test]
        fn a_files_facts_are_read_from_its_handle() {
            let d = scratch("facts");
            std::fs::write(d.join("f.txt"), b"x").unwrap();
            let r = std::fs::File::open(d.join("f.txt")).unwrap();
            let f = facts(r.as_handle()).unwrap();
            assert!(f.disk() && !f.directory() && !f.reparse_point());
            assert_eq!(plain(f.final_dos().unwrap()), plain(&d.join("f.txt")));
            assert!(f.final_guid().to_string_lossy().contains("Volume{"));
            assert_eq!(f.names().len(), 1);
            assert!(!f.grants_write(), "{:#x}", f.granted());
            let w = std::fs::OpenOptions::new()
                .append(true)
                .open(d.join("f.txt"))
                .unwrap();
            assert!(facts(w.as_handle()).unwrap().grants_write());
            let other = std::fs::File::open(d.join("f.txt")).unwrap();
            let g = facts(other.as_handle()).unwrap();
            assert_eq!(
                (f.volume_serial(), f.file_id()),
                (g.volume_serial(), g.file_id())
            );
            // a device is not a disk file
            let nul = std::fs::File::open("NUL").unwrap();
            assert!(!facts(nul.as_handle()).unwrap().disk());
        }

        /// Every name of a hard-linked file is reported, each as a full path. `--cfg mutant_facts_first_name_only`
        /// must fail this.
        #[test]
        fn every_name_of_a_hard_linked_file_is_reported() {
            let d = scratch("names");
            std::fs::create_dir_all(d.join("a")).unwrap();
            std::fs::create_dir_all(d.join("b")).unwrap();
            std::fs::write(d.join("a").join("one"), b"x").unwrap();
            std::fs::hard_link(d.join("a").join("one"), d.join("b").join("two")).unwrap();
            let f = facts(
                std::fs::File::open(d.join("a").join("one"))
                    .unwrap()
                    .as_handle(),
            )
            .unwrap();
            let mut got: Vec<String> = f.names().iter().map(|p| plain(p)).collect();
            got.sort();
            assert_eq!(
                got,
                vec![
                    plain(&d.join("a").join("one")),
                    plain(&d.join("b").join("two"))
                ]
            );
        }

        /// A final path longer than the first buffer is reported whole. `--cfg mutant_facts_path_truncated` must
        /// fail this.
        #[test]
        fn a_long_handle_path_is_reported_whole() {
            let mut deep = scratch("long");
            while deep.as_os_str().len() < 700 {
                deep.push("a-folder-name-of-forty-characters-long-xx");
            }
            std::fs::create_dir_all(&deep).unwrap();
            std::fs::write(deep.join("f"), b"x").unwrap();
            let f = facts(std::fs::File::open(deep.join("f")).unwrap().as_handle()).unwrap();
            assert_eq!(plain(f.final_dos().unwrap()), plain(&deep.join("f")));
        }

        /// A link between held folders never replaces an existing name; a new name is linked, and a rename between
        /// held folders moves a file. `--cfg mutant_link_replaces` must fail this.
        #[test]
        fn a_link_never_replaces_an_existing_name() {
            let d = scratch("link");
            std::fs::create_dir_all(d.join("a")).unwrap();
            std::fs::create_dir_all(d.join("b")).unwrap();
            let held =
                |p: &std::path::Path| crate::process::windows::resolve_explicit_dir(p).unwrap().0;
            let (a, b) = (held(&d.join("a")), held(&d.join("b")));
            {
                use std::io::Write;
                create_excl(a.as_handle(), "src", 0o600)
                    .unwrap()
                    .write_all(b"new")
                    .unwrap();
                create_excl(b.as_handle(), "taken", 0o600)
                    .unwrap()
                    .write_all(b"old")
                    .unwrap();
            }
            link(a.as_handle(), "src", b.as_handle(), "fresh").unwrap();
            assert_eq!(std::fs::read(d.join("b").join("fresh")).unwrap(), b"new");
            assert!(link(a.as_handle(), "src", b.as_handle(), "taken").is_err());
            assert_eq!(
                std::fs::read(d.join("b").join("taken")).unwrap(),
                b"old",
                "never replaced"
            );
            assert!(
                matches!(
                    link(a.as_handle(), "src", b.as_handle(), "x\\y"),
                    Err(crate::Error::Refused(_))
                ),
                "one component only: a typed refusal"
            );
            assert!(
                matches!(
                    rename_between(a.as_handle(), "..", b.as_handle(), "moved", false),
                    Err(crate::Error::Refused(_))
                ),
                "one component only: a typed refusal"
            );
            assert!(matches!(
                link(a.as_handle(), "src", b.as_handle(), "taken"),
                Err(crate::Error::Os(_))
            ));
            rename_between(a.as_handle(), "src", b.as_handle(), "moved", false).unwrap();
            assert!(!d.join("a").join("src").exists());
            assert_eq!(std::fs::read(d.join("b").join("moved")).unwrap(), b"new");
            assert!(rename_between(b.as_handle(), "moved", b.as_handle(), "taken", false).is_err());
        }
    }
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
    fn identity_is_read_by_handle_and_by_name_alike_and_a_reparse_point_is_a_link() {
        let (d, h) = held("ident");
        let dir = h.as_handle();
        drop(create_excl(dir, "f.wav", 0o600).unwrap());
        mkdir(dir, "sub", 0o700).unwrap();
        let f = open_read(dir, "f.wav").unwrap();
        let (dev, ino) = id(f.as_handle()).unwrap();
        assert_eq!(
            stat_id(dir, "f.wav").unwrap(),
            Some((dev, ino, false, false))
        );
        let sub = open_dir(dir, "sub").unwrap();
        let (sdev, sino) = id(sub.as_handle()).unwrap();
        assert_eq!(
            stat_id(dir, "sub").unwrap(),
            Some((sdev, sino, true, false))
        );
        assert_ne!(ino, sino);
        assert_eq!(stat_id(dir, "absent").unwrap(), None);
        let outside = held("ident-target").0;
        let st = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(d.join("planted"))
            .arg(&outside)
            .output()
            .unwrap();
        assert!(st.status.success(), "{st:?}");
        let (_, _, is_dir, is_link) = stat_id(dir, "planted").unwrap().unwrap();
        assert!(is_link && !is_dir, "a junction is a link, never a folder");
    }

    /// A 64-bit id is an inode; a wider one is refused, never folded. `--cfg mutant_dirfd_id_folded` must fail this.
    #[test]
    fn a_file_id_wider_than_64_bits_is_refused() {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&0x1234_5678_9abc_def0u64.to_le_bytes());
        assert_eq!(narrow(id).unwrap(), 0x1234_5678_9abc_def0);
        id[8] = 1;
        assert_eq!(narrow(id).unwrap_err().kind(), ErrorKind::Unsupported);
    }

    #[test]
    fn rmdir_removes_an_empty_folder_only() {
        let (d, h) = held("rmdir");
        let dir = h.as_handle();
        mkdir(dir, "empty", 0o700).unwrap();
        rmdir(dir, "empty").unwrap();
        assert_eq!(stat_id(dir, "empty").unwrap(), None);
        mkdir(dir, "full", 0o700).unwrap();
        drop(create_excl(open_dir(dir, "full").unwrap().as_handle(), "x", 0o600).unwrap());
        assert_eq!(
            rmdir(dir, "full").unwrap_err().kind(),
            ErrorKind::DirectoryNotEmpty
        );
        drop(create_excl(dir, "file", 0o600).unwrap());
        assert!(rmdir(dir, "file").is_err(), "a file is not a folder");
        let outside = held("rmdir-target").0;
        std::fs::write(outside.join("keep"), b"x").unwrap();
        let st = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(d.join("planted"))
            .arg(&outside)
            .output()
            .unwrap();
        assert!(st.status.success(), "{st:?}");
        assert!(rmdir(dir, "planted").is_err(), "a junction is refused");
        assert!(outside.join("keep").exists());
    }

    #[test]
    fn rename_excl_between_moves_across_held_folders_and_never_replaces() {
        let (_d, h) = held("rxb");
        let dir = h.as_handle();
        mkdir(dir, "a", 0o700).unwrap();
        mkdir(dir, "b", 0o700).unwrap();
        let (a, b) = (open_dir(dir, "a").unwrap(), open_dir(dir, "b").unwrap());
        drop(create_excl(a.as_handle(), "take.wav", 0o600).unwrap());
        drop(create_excl(a.as_handle(), "second.wav", 0o600).unwrap());
        rename_excl_between(a.as_handle(), "take.wav", b.as_handle(), "take.wav").unwrap();
        assert_eq!(stat_id(a.as_handle(), "take.wav").unwrap(), None);
        assert!(stat_id(b.as_handle(), "take.wav").unwrap().is_some());
        assert!(
            rename_excl_between(a.as_handle(), "second.wav", b.as_handle(), "take.wav").is_err()
        );
        assert!(
            stat_id(a.as_handle(), "second.wav").unwrap().is_some(),
            "the source stays"
        );
    }

    /// The whole path is walked handle by handle from the root: a junction in any component, a `..`, a relative or
    /// UNC path are refused. `--cfg mutant_dirfd_path_dotdot` must fail this.
    #[test]
    fn a_path_opens_only_with_no_link_in_any_component() {
        let (d, h) = held("path");
        let held_id = id(h.as_handle()).unwrap();
        assert_eq!(
            id(open_dir_path_nofollow_any(&d).unwrap().as_handle()).unwrap(),
            held_id
        );
        let verbatim = std::path::PathBuf::from(format!(r"\\?\{}", d.display()));
        assert_eq!(
            id(open_dir_path_nofollow_any(&verbatim).unwrap().as_handle()).unwrap(),
            held_id
        );
        let outside = held("path-target").0;
        std::fs::create_dir_all(outside.join("inner")).unwrap();
        let st = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(d.join("planted"))
            .arg(&outside)
            .output()
            .unwrap();
        assert!(st.status.success(), "{st:?}");
        assert!(open_dir_path_nofollow_any(&d.join("planted").join("inner")).is_err());
        std::fs::create_dir_all(d.join("sub")).unwrap();
        assert!(open_dir_path_nofollow_any(&d.join("sub")).is_ok());
        assert!(
            open_dir_path_nofollow_any(&d.join("sub").join("..")).is_err(),
            "a `..` is refused"
        );
        assert!(open_dir_path_nofollow_any(std::path::Path::new(r"relative\dir")).is_err());
        assert!(open_dir_path_nofollow_any(std::path::Path::new(r"\\server\share\dir")).is_err());
    }

    /// Runs `f` with the walk's test seam on: what it returns, and the access mask each walk open asked for.
    fn recorded<T>(f: impl FnOnce() -> T) -> (T, Vec<u32>) {
        WALK_RECORD.with(|r| *r.borrow_mut() = Some(Vec::new()));
        let out = f();
        let got = WALK_RECORD
            .with(|r| r.borrow_mut().take())
            .unwrap_or_default();
        (out, got)
    }

    /// The access each walk open asks for, read through the test seam, so it holds whether or not this process is
    /// elevated (an elevated one is never denied): the volume root and every intermediate component get exactly the
    /// walk mask, the final folder `DIR_ACCESS` (its handle still creates in it); a path naming the volume root opens
    /// the root with `DIR_ACCESS`. `--cfg mutant_dirfd_walk_full_access` must fail this.
    #[test]
    fn the_walk_asks_write_rights_of_the_final_folder_only() {
        assert_eq!(
            WALK_ACCESS,
            FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE
        );
        assert_eq!(
            WALK_ACCESS & (FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_DELETE_CHILD),
            0
        );
        let (d, _h) = held("walk");
        let target = d.join("a").join("b");
        std::fs::create_dir_all(&target).unwrap();
        let below_root = target
            .components()
            .filter(|c| matches!(c, std::path::Component::Normal(_)))
            .count();
        let (opened, got) = recorded(|| open_dir_path_nofollow_any(&target));
        let opened = opened.unwrap();
        assert_eq!(
            got.len(),
            below_root + 1,
            "the root and each component: {got:#x?}"
        );
        let (last, walked) = got.split_last().unwrap();
        assert!(
            walked.iter().all(|&a| a == WALK_ACCESS),
            "the root and the intermediates: {got:#x?}"
        );
        assert_eq!(*last, DIR_ACCESS, "the final folder: {got:#x?}");
        drop(create_excl(opened.as_handle(), "made", 0o600).unwrap());
        assert!(target.join("made").exists());
        // A path that names the volume root: the root is the final component (opened or not, as this process may).
        let root: std::path::PathBuf = d.components().take(2).collect();
        let (_, got) = recorded(|| open_dir_path_nofollow_any(&root));
        assert_eq!(got, [DIR_ACCESS], "{got:#x?}");
    }

    /// A folder in the user's own tree (the test's temp folder, below `C:\Users\<user>` on a desktop) opens through
    /// the walk and its handle creates in it, elevated or not. The test above is the one that guards the fix.
    #[test]
    fn a_folder_in_the_users_own_tree_opens_through_the_walk() {
        let (d, _h) = held("own-tree");
        std::fs::create_dir_all(d.join("inner")).unwrap();
        let h = open_dir_path_nofollow_any(&d.join("inner")).unwrap();
        drop(create_excl(h.as_handle(), "made", 0o600).unwrap());
        assert!(d.join("inner").join("made").exists());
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
