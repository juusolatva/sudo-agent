//! What a signature request waits on: the `agent.sock` request count, and a
//! client that may hang up.

use std::future;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

/// Counts one `agent.sock` signature request while it lives.
pub(crate) struct Counted(Arc<AtomicUsize>);

impl Counted {
    /// Counts a request in `count`, unless `max` are counted already.
    pub(crate) fn enter(count: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        let before = count.fetch_add(1, Ordering::AcqRel);
        // Dropped (and so uncounted again) if there are too many.
        let counted = Self(Arc::clone(count));
        (before < max).then_some(counted)
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Resolves once the client has closed its end of the connection, or never if
/// that can't be watched. Anything it sends meanwhile (a pipelined request)
/// is left for the protocol loop to read.
pub(crate) async fn hung_up(client: Option<&OwnedFd>) {
    // Registered on our own duplicate of the socket, so the protocol loop's
    // registration of the original is left alone.
    // SAFETY: the `BorrowedFd` borrows `client` for as long as `socket` lives,
    // so the descriptor stays open and is the same one throughout.
    let Some(socket) = client.and_then(|fd| {
        unsafe { AsyncFd::register_with_interest(fd.as_fd(), Interest::READABLE) }.ok()
    }) else {
        return future::pending().await;
    };
    loop {
        let Ok(mut ready) = socket.readable().await else {
            return future::pending().await;
        };
        if ready.ready().is_read_closed() {
            return;
        }
        ready.clear_ready();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_requests_are_counted_up_to_a_limit() {
        let count = Arc::new(AtomicUsize::new(0));
        let first = Counted::enter(&count, 2).unwrap();
        let second = Counted::enter(&count, 2).unwrap();
        assert!(Counted::enter(&count, 2).is_none());
        assert_eq!(count.load(Ordering::SeqCst), 2);
        drop(first);
        let third = Counted::enter(&count, 2).unwrap();
        drop((second, third));
        assert_eq!(count.load(Ordering::SeqCst), 0);
    }
}
