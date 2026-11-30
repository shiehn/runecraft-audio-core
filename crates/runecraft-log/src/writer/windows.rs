pub(super) use runecraft_ipc::dirfd::os::{AsFd, BorrowedFd, OwnedFd};
pub(super) use runecraft_ipc::process::windows as osp;

/// Windows: `link` -> `target` as the pointer file `<link>.txt` (links need a privilege on Windows), written whole and
/// renamed into place.
pub(super) fn set_link(dir: BorrowedFd<'_>, link: &str, target: &str) {
    let _ = runecraft_ipc::dirfd::write_pointer(dir, &format!("{link}.txt"), target);
}

/// The IPC boundary validates the leaf read from the pointer file.
pub(super) fn read_link(dir: BorrowedFd<'_>, link: &str) -> Option<String> {
    runecraft_ipc::dirfd::read_pointer(dir, &format!("{link}.txt"))
}
