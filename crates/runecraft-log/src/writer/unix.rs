pub(super) use runecraft_ipc::process::unix as osp;
pub(super) use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

/// `link` -> `target` in the held folder: a temporary link, then an atomic `renameat` over the old one.
pub(super) fn set_link(dir: BorrowedFd<'_>, link: &str, target: &str) {
    let tmp = format!(".{link}.{}.tmp", std::process::id());
    let _ = runecraft_ipc::dirfd::unlink(dir, &tmp);
    if runecraft_ipc::dirfd::symlink(target, dir, &tmp).is_ok()
        && runecraft_ipc::dirfd::rename(dir, &tmp, link).is_err()
    {
        let _ = runecraft_ipc::dirfd::unlink(dir, &tmp);
    }
}

/// The symlink's target must be a leaf name in the held folder.
pub(super) fn read_link(dir: BorrowedFd<'_>, link: &str) -> Option<String> {
    runecraft_ipc::dirfd::readlink(dir, link).filter(|s| !s.contains('/'))
}
