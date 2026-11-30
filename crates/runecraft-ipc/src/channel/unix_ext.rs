use super::Access;
use std::os::fd::OwnedFd;

/// A [`Transferable`](crate::channel::Transferable) as an owned descriptor.
pub trait TransferableExt: Sized {
    /// `object`, given with `access`.
    fn from_fd(object: OwnedFd, access: Access) -> Self;
    /// The owned descriptor.
    fn into_fd(self) -> OwnedFd;
}

/// A [`ChildEnd`](crate::channel::ChildEnd) as an owned descriptor.
pub trait ChildEndExt {
    /// The owned end (a test playing the child, or a child adopting its inherited end).
    fn into_fd(self) -> OwnedFd;
}
