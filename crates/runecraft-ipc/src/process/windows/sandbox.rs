//! The sandboxed child on Windows: an AppContainer with no capabilities, its profile owned by a guard, its grants
//! made and revoked through the ACL API (never a shelled-out tool), and the start-of-run sweep.
//!
//! - **A [`Sandbox`]** creates its AppContainer profile; a profile that already exists is refused
//!   ([`STALE_PROFILE`]), never adopted. Its grants are only to its own SID, and only on paths inside its root (a
//!   plugin or a folder outside is refused before any change). Its `Drop` (or [`Sandbox::close`]) revokes every grant,
//!   deletes the profile, and verifies the profile folder, its mapping key and every grant's ACE are gone.
//! - **[`sweep`]** finds the profiles whose moniker has a run's prefix (a crashed run's), and, when asked, revokes
//!   their grants on the given paths and deletes them; counting without deleting is the end-of-run gate.
//! - **[`spawn_sandboxed_child`]** is the spawn of `super`, plus `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` with
//!   **zero capabilities**, the child's folder as its current directory, and the channel and stderr pipes granted to
//!   the sandbox's SID; the channel's peer check then requires the child's token to be that AppContainer.
//!
//! # SAFETY contract of this module
//! Every SID this module holds is a copy in a Rust buffer (`Vec<u8>`) taken from the OS's allocation, which is freed
//! at once; a pointer into a buffer is passed only for the call that reads it. Security descriptors and ACLs the OS
//! allocates are freed with `LocalFree` on every path.

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    EXPLICIT_ACCESS_W, GRANT_ACCESS, GetNamedSecurityInfoW, NO_MULTIPLE_TRUSTEE, REVOKE_ACCESS,
    SE_FILE_OBJECT, SetEntriesInAclW, SetNamedSecurityInfoW, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN,
    TRUSTEE_W,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, GetAppContainerFolderPath,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION,
    EqualSid, FreeSid, GetAce, GetAclInformation, GetLengthSid, PSECURITY_DESCRIPTOR, PSID,
    SUB_CONTAINERS_AND_OBJECTS_INHERIT,
};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, RRF_RT_REG_SZ, RegCloseKey, RegEnumKeyExW, RegGetValueW,
    RegOpenKeyExW,
};

use crate::win::wide;

/// The error a profile that already exists is refused with (a run that did not clean up: sweep first).
pub const STALE_PROFILE: &str = "STALE_PROFILE";

/// The longest AppContainer moniker Windows takes.
pub const MAX_NAME: usize = 64;

const MAPPINGS: &str = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings";
const HR_ALREADY_EXISTS: i32 = 0x800700B7_u32 as i32;

/// What a grant gives the sandbox's SID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grant {
    /// Read and execute (a plugin, the child's program).
    ReadExecute,
    /// Read, write and delete (the child's own folder).
    ReadWrite,
}

impl Grant {
    fn mask(self) -> u32 {
        match self {
            Grant::ReadExecute => FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
            Grant::ReadWrite => {
                FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE
            }
        }
    }
}

/// What a sandbox's cleanup verified (every field true is a clean cleanup).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cleanup {
    /// `DeleteAppContainerProfile` succeeded.
    pub deleted: bool,
    /// The profile's folder (`%LOCALAPPDATA%\Packages\<name>`) is gone.
    pub folder_gone: bool,
    /// The profile's mapping key is gone.
    pub mapping_gone: bool,
    /// No granted path's ACL mentions the SID any more.
    pub aces_gone: bool,
}

impl Cleanup {
    /// Every check held.
    pub fn is_clean(&self) -> bool {
        self.deleted && self.folder_gone && self.mapping_gone && self.aces_gone
    }
}

/// An AppContainer profile owned for one child: its name, SID, folder, root and grants.
#[derive(Debug)]
pub struct Sandbox {
    name: String,
    sid: Vec<u8>,
    sid_text: String,
    folder: PathBuf,
    root: PathBuf,
    grants: Vec<PathBuf>,
    closed: bool,
}

/// A SID's bytes copied out of an OS allocation.
fn copy_sid(sid: PSID) -> Vec<u8> {
    // SAFETY: a valid SID the caller holds; its length, then its bytes.
    unsafe {
        let n = GetLengthSid(sid) as usize;
        std::slice::from_raw_parts(sid as *const u8, n).to_vec()
    }
}

/// A NUL-terminated wide string an OS call allocated, copied out (the caller frees the original).
fn pwstr(p: *const u16) -> String {
    // SAFETY: a NUL-terminated wide string the OS returned.
    unsafe {
        let n = (0..).take_while(|&i| *p.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }
}

/// A SID's text form (as `ConvertSidToStringSidW` writes it).
fn sid_text(sid: &[u8]) -> io::Result<String> {
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    let mut p: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: a valid SID in `sid`; the string is LocalFree'd below.
    if unsafe { ConvertSidToStringSidW(sid.as_ptr() as _, &mut p) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let s = pwstr(p);
    // SAFETY: the call's LocalAlloc'd string, freed once.
    unsafe { LocalFree(p as _) };
    Ok(s)
}

/// The canonical form of `p` (for the inside-the-root rule), refusing a path that does not resolve.
fn canonical(p: &Path) -> io::Result<PathBuf> {
    std::fs::canonicalize(p)
}

/// Whether `path`'s ACL has an ACE for `sid`.
pub fn acl_mentions(path: &Path, sid: &[u8]) -> io::Result<bool> {
    let w = wide(path.as_os_str());
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: a NUL-terminated path; the descriptor is LocalFree'd below (the DACL points into it).
    let r = unsafe {
        GetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if r != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(r as i32));
    }
    let found = (|| {
        if dacl.is_null() {
            return false;
        }
        // SAFETY: an all-zero ACL_SIZE_INFORMATION is a valid out-parameter; the DACL is live in `sd`.
        let mut info: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: as above, with the structure's size.
        if unsafe {
            GetAclInformation(
                dacl,
                (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        } == 0
        {
            return false;
        }
        for i in 0..info.AceCount {
            let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
            // SAFETY: an index below the count, into the live DACL.
            if unsafe { GetAce(dacl, i, &mut ace) } == 0 {
                continue;
            }
            // SAFETY: every allowed/denied ACE starts with a header and a mask before the SID (the SID's place is
            // `SidStart` in ACCESS_ALLOWED_ACE, the same offset for ACCESS_DENIED_ACE).
            let ace_sid =
                unsafe { &(*(ace as *const ACCESS_ALLOWED_ACE)).SidStart as *const u32 as PSID };
            // SAFETY: two valid SIDs.
            if unsafe { EqualSid(ace_sid, sid.as_ptr() as _) } != 0 {
                return true;
            }
        }
        false
    })();
    // SAFETY: the descriptor the call allocated, freed once.
    unsafe { LocalFree(sd as _) };
    Ok(found)
}

/// Grant (or revoke) `mask` to `sid` on `path` through the ACL API, inherited by everything below a folder.
fn set_access(path: &Path, sid: &[u8], mask: u32, grant: bool) -> io::Result<()> {
    let w = wide(path.as_os_str());
    let mut old: *mut ACL = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: a NUL-terminated path; the descriptor is LocalFree'd below.
    let r = unsafe {
        GetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut old,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if r != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(r as i32));
    }
    let ea = EXPLICIT_ACCESS_W {
        grfAccessPermissions: mask,
        grfAccessMode: if grant { GRANT_ACCESS } else { REVOKE_ACCESS },
        grfInheritance: SUB_CONTAINERS_AND_OBJECTS_INHERIT,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid.as_ptr() as _,
        },
    };
    let mut new: *mut ACL = std::ptr::null_mut();
    // SAFETY: one live EXPLICIT_ACCESS naming a valid SID, the old DACL (live in `sd`); the new ACL is LocalFree'd.
    let r = unsafe { SetEntriesInAclW(1, &ea, old, &mut new) };
    let out = if r != ERROR_SUCCESS {
        Err(io::Error::from_raw_os_error(r as i32))
    } else {
        // SAFETY: the path and the new DACL; only the DACL is set.
        let r = unsafe {
            SetNamedSecurityInfoW(
                w.as_ptr() as _,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                new,
                std::ptr::null(),
            )
        };
        // SAFETY: the ACL SetEntriesInAclW allocated, freed once.
        unsafe { LocalFree(new as _) };
        if r == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(r as i32))
        }
    };
    // SAFETY: the descriptor GetNamedSecurityInfoW allocated, freed once.
    unsafe { LocalFree(sd as _) };
    out
}

/// Whether the profile's mapping key (`HKCU\…\AppContainer\Mappings\<SID>`) exists.
fn mapping_present(sid_text: &str) -> bool {
    let mut k: HKEY = std::ptr::null_mut();
    let path = wide(OsStr::new(&format!(r"{MAPPINGS}\{sid_text}")));
    // SAFETY: a read-only open of a key path; closed at once.
    let r = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, KEY_READ, &mut k) };
    if r == ERROR_SUCCESS {
        // SAFETY: the key just opened.
        unsafe { RegCloseKey(k) };
    }
    r == ERROR_SUCCESS
}

impl Sandbox {
    /// Create the AppContainer profile `name` (at most [`MAX_NAME`] characters) for a child whose grants all lie
    /// inside `root`. A profile of that name that already exists is refused with [`STALE_PROFILE`] (never adopted).
    pub fn create(name: &str, root: &Path) -> io::Result<Sandbox> {
        if name.is_empty() || name.chars().count() > MAX_NAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an AppContainer name is 1-64 characters",
            ));
        }
        let root = canonical(root)?;
        let n = wide(OsStr::new(name));
        let desc = wide(OsStr::new("a sandboxed child"));
        let mut sid: PSID = std::ptr::null_mut();
        // SAFETY: NUL-terminated name and description, no capabilities; the SID is copied, then freed below.
        let hr = unsafe {
            CreateAppContainerProfile(
                n.as_ptr(),
                n.as_ptr(),
                desc.as_ptr(),
                std::ptr::null(),
                0,
                &mut sid,
            )
        };
        // The mutation check (never in a normal build): an existing profile is adopted as created.
        // `a_stale_profile_is_refused_not_adopted` must fail.
        if hr == HR_ALREADY_EXISTS && !cfg!(mutant_stale_profile_adopted) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "{STALE_PROFILE}: {name} already exists (a run that did not clean up; sweep first)"
                ),
            ));
        }
        let sid = if hr == HR_ALREADY_EXISTS {
            derive_sid(name)?
        } else if hr < 0 {
            return Err(io::Error::other(format!(
                "CreateAppContainerProfile: {:#010x}",
                hr as u32
            )));
        } else {
            let v = copy_sid(sid);
            // SAFETY: the SID the call allocated, freed once.
            unsafe { FreeSid(sid) };
            v
        };
        let sid_text = sid_text(&sid)?;
        let mut p: windows_sys::core::PWSTR = std::ptr::null_mut();
        let st = wide(OsStr::new(&sid_text));
        // SAFETY: the SID's text; the folder string is CoTaskMemFree'd below.
        let folder = if unsafe { GetAppContainerFolderPath(st.as_ptr(), &mut p) } >= 0 {
            let f = PathBuf::from(pwstr(p));
            // SAFETY: the string the call allocated, freed once.
            unsafe { windows_sys::Win32::System::Com::CoTaskMemFree(p as _) };
            f
        } else {
            PathBuf::new()
        };
        Ok(Sandbox {
            name: name.into(),
            sid,
            sid_text,
            folder,
            root,
            grants: Vec::new(),
            closed: false,
        })
    }

    /// The profile's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The AppContainer SID (the channel's DACL and peer check use it).
    pub fn sid(&self) -> &[u8] {
        &self.sid
    }

    /// Grant `what` to this sandbox's SID **only** on `path`, which must lie inside the root (a plugin or a folder
    /// outside it is refused before any change). Folders pass the grant to everything below them.
    pub fn grant(&mut self, path: &Path, what: Grant) -> io::Result<()> {
        let p = canonical(path)?;
        // The mutation check (never in a normal build): the root is not checked.
        // `a_grant_outside_the_root_is_refused` must fail.
        if !p.starts_with(&self.root) && !cfg!(mutant_sandbox_root_unchecked) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("{} is outside the sandbox's root", p.display()),
            ));
        }
        // The mutation check (never in a normal build): the grant goes to ALL APPLICATION PACKAGES instead of this
        // sandbox's SID. `a_grant_names_the_sandbox_alone` must fail.
        if cfg!(mutant_sandbox_grant_all_packages) {
            let all = all_application_packages();
            set_access(&p, &all, what.mask(), true)?;
            self.grants.push(p);
            return Ok(());
        }
        set_access(&p, &self.sid, what.mask(), true)?;
        self.grants.push(p);
        Ok(())
    }

    /// Revoke every grant, delete the profile, and verify the folder, the mapping key and every ACE are gone. Runs
    /// once (`Drop` runs it if the owner did not).
    pub fn close(mut self) -> Cleanup {
        self.cleanup()
    }

    fn cleanup(&mut self) -> Cleanup {
        self.closed = true;
        for g in &self.grants {
            let _ = set_access(g, &self.sid, 0, false);
        }
        let n = wide(OsStr::new(&self.name));
        // SAFETY: the NUL-terminated name of the profile this guard created.
        let deleted = unsafe { DeleteAppContainerProfile(n.as_ptr()) } >= 0;
        Cleanup {
            deleted,
            folder_gone: self.folder.as_os_str().is_empty() || !self.folder.exists(),
            mapping_gone: !mapping_present(&self.sid_text),
            aces_gone: self
                .grants
                .iter()
                .all(|g| !acl_mentions(g, &self.sid).unwrap_or(true)),
        }
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        if !self.closed {
            let _ = self.cleanup();
        }
    }
}

/// The SID Windows derives for an AppContainer name (the mutant's adopted profile).
fn derive_sid(name: &str) -> io::Result<Vec<u8>> {
    use windows_sys::Win32::Security::Isolation::DeriveAppContainerSidFromAppContainerName;
    let n = wide(OsStr::new(name));
    let mut sid: PSID = std::ptr::null_mut();
    // SAFETY: a NUL-terminated name; the SID is copied, then freed.
    if unsafe { DeriveAppContainerSidFromAppContainerName(n.as_ptr(), &mut sid) } < 0 {
        return Err(io::Error::other(
            "the AppContainer SID could not be derived",
        ));
    }
    let v = copy_sid(sid);
    // SAFETY: the SID the call allocated, freed once.
    unsafe { FreeSid(sid) };
    Ok(v)
}

/// The well-known SID ALL APPLICATION PACKAGES (authority 15, sub-authorities 2 and 1), as bytes.
pub fn all_application_packages() -> Vec<u8> {
    // revision 1, 2 sub-authorities, authority 15 (APP_PACKAGE), sub-authorities 2 and 1
    vec![1, 2, 0, 0, 0, 0, 0, 15, 2, 0, 0, 0, 1, 0, 0, 0]
}

/// The run's profiles still registered: every mapping whose moniker starts with `prefix`. With `delete`, each is
/// revoked on `grant_paths` and deleted (the start of a run); without, only counted (the end-of-run gate counts
/// before it cleans). Returns the monikers found.
pub fn sweep(prefix: &str, grant_paths: &[&Path], delete: bool) -> io::Result<Vec<String>> {
    if prefix.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a sweep needs a name prefix",
        ));
    }
    let mut root: HKEY = std::ptr::null_mut();
    let m = wide(OsStr::new(MAPPINGS));
    // SAFETY: a read-only open of the per-user mappings; closed below.
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, m.as_ptr(), 0, KEY_READ, &mut root) }
        != ERROR_SUCCESS
    {
        return Ok(Vec::new()); // no AppContainer was ever registered for this user
    }
    let mut found: Vec<(String, String)> = Vec::new();
    let mut i = 0u32;
    loop {
        let mut name = [0u16; 256];
        let mut len = name.len() as u32;
        // SAFETY: the open key, a live buffer and its length.
        let r = unsafe {
            RegEnumKeyExW(
                root,
                i,
                name.as_mut_ptr(),
                &mut len,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if r != ERROR_SUCCESS {
            break;
        }
        i += 1;
        let sid = String::from_utf16_lossy(&name[..len as usize]);
        let mut buf = [0u16; 256];
        let mut blen = (buf.len() * 2) as u32;
        let sub = wide(OsStr::new(&sid));
        let val = wide(OsStr::new("Moniker"));
        // SAFETY: the open key, the subkey and value names, and a live buffer of `blen` bytes.
        let r = unsafe {
            RegGetValueW(
                root,
                sub.as_ptr(),
                val.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut blen,
            )
        };
        if r == ERROR_SUCCESS {
            let moniker = pwstr(buf.as_ptr());
            if moniker.starts_with(prefix) {
                found.push((moniker, sid));
            }
        }
    }
    // SAFETY: the key opened above.
    unsafe { RegCloseKey(root) };
    if delete && !cfg!(mutant_sweep_skipped) {
        for (moniker, _) in &found {
            let sid = derive_sid(moniker)?;
            for p in grant_paths {
                let _ = set_access(p, &sid, 0, false);
            }
            let n = wide(OsStr::new(moniker));
            // SAFETY: the NUL-terminated name of a run's profile.
            unsafe { DeleteAppContainerProfile(n.as_ptr()) };
        }
    }
    Ok(found.into_iter().map(|(m, _)| m).collect())
}
