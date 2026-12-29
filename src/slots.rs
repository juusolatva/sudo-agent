//! A socket's connection slots: how many connections are served at once, and
//! which one makes room when a new one finds them all taken.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;

/// The connection slots of one socket.
pub(crate) struct Slots {
    permits: Arc<Semaphore>,
    waiting: Arc<Waiting>,
    evict: bool,
    /// Whether the last connection found every slot taken (logged once).
    full: bool,
}

impl Slots {
    /// `connections` slots. With `evict`, a connection arriving when all are
    /// taken gets the slot of the one that has gone longest without a request
    /// being handled; otherwise it waits for one to end.
    pub(crate) fn new(connections: usize, evict: bool) -> Self {
        Self {
            permits: Arc::new(Semaphore::new(connections)),
            waiting: Arc::default(),
            evict,
            full: false,
        }
    }

    /// A slot for a connection just accepted.
    pub(crate) async fn take(&mut self) -> Slot {
        let permit = match Arc::clone(&self.permits).try_acquire_owned() {
            Ok(permit) => {
                self.full = false;
                permit
            }
            Err(_) => self.make_room().await,
        };
        let evicted = CancellationToken::new();
        let place = Some(self.waiting.enter(&evicted));
        Slot {
            waiting: Arc::clone(&self.waiting),
            place,
            evicted,
            _permit: permit,
        }
    }

    /// Waits for a slot, closing a waiting connection for it if allowed. When
    /// every connection has a request being handled, the first to be done
    /// with it is closed.
    async fn make_room(&mut self) -> OwnedSemaphorePermit {
        if !self.evict {
            return self.freed().await;
        }
        self.note_full();
        while !self.waiting.evict_oldest() {
            tokio::select! {
                permit = self.freed() => return permit,
                () = self.waiting.entered.notified() => {}
            }
        }
        self.freed().await
    }

    async fn freed(&self) -> OwnedSemaphorePermit {
        Arc::clone(&self.permits)
            .acquire_owned()
            .await
            .expect("the semaphore is never closed")
    }

    /// Logs running out of slots, once per run of it: a flood of connections
    /// must not become a flood of log lines.
    fn note_full(&mut self) {
        if !self.full {
            log!("All connection slots are taken; closing the longest idle for new ones");
            self.full = true;
        }
    }
}

/// One connection's slot, freed on drop. It starts out waiting for a request.
pub(crate) struct Slot {
    waiting: Arc<Waiting>,
    /// The connection's place among the waiting; `None` while a request is
    /// being handled.
    place: Option<u64>,
    evicted: CancellationToken,
    _permit: OwnedSemaphorePermit,
}

impl Slot {
    /// Fires when the connection must close to make room. Never does between
    /// a successful [`Slot::begin_request`] and [`Slot::end_request`].
    pub(crate) fn evicted(&self) -> CancellationToken {
        self.evicted.clone()
    }

    /// Protects the connection while a request is handled. `false` if it has
    /// been told to close already.
    pub(crate) fn begin_request(&mut self) -> bool {
        self.place
            .take()
            .is_some_and(|place| self.waiting.leave(place))
    }

    /// The request is handled: the connection counts as waiting from now on,
    /// while its reply is written too, so not reading that protects no one.
    pub(crate) fn end_request(&mut self) {
        self.place = Some(self.waiting.enter(&self.evicted));
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        if let Some(place) = self.place {
            self.waiting.leave(place);
        }
    }
}

/// The connections with no request being handled, longest waiting first.
#[derive(Default)]
struct Waiting {
    queue: Mutex<Queue>,
    /// Notified when a connection starts waiting.
    entered: Notify,
}

#[derive(Default)]
struct Queue {
    next: u64,
    connections: BTreeMap<u64, CancellationToken>,
}

impl Waiting {
    fn enter(&self, evicted: &CancellationToken) -> u64 {
        let mut queue = self.queue.lock().unwrap();
        let place = queue.next;
        queue.next += 1;
        queue.connections.insert(place, evicted.clone());
        drop(queue);
        self.entered.notify_one();
        place
    }

    /// `false` if the connection was evicted from `place`.
    fn leave(&self, place: u64) -> bool {
        self.queue
            .lock()
            .unwrap()
            .connections
            .remove(&place)
            .is_some()
    }

    /// Tells the longest-waiting connection to close; `false` if none waits.
    fn evict_oldest(&self) -> bool {
        let oldest = self.queue.lock().unwrap().connections.pop_first();
        oldest.inspect(|(_, evicted)| evicted.cancel()).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::timeout;

    const SOON: Duration = Duration::from_millis(50);

    #[tokio::test]
    async fn the_longest_waiting_connection_makes_room() {
        let mut slots = Slots::new(2, true);
        let mut first = slots.take().await;
        let second = slots.take().await;
        // Its request handled, the first has waited for less than the second.
        assert!(first.begin_request());
        first.end_request();
        let evicted = second.evicted();
        let closing = tokio::spawn(async move {
            second.evicted().cancelled().await;
            drop(second);
        });
        slots.take().await;
        closing.await.unwrap();
        assert!(evicted.is_cancelled());
        assert!(!first.evicted().is_cancelled());
    }

    #[tokio::test]
    async fn an_evicted_connection_handles_no_more_requests() {
        let mut slots = Slots::new(1, true);
        let mut only = slots.take().await;
        assert!(timeout(SOON, slots.take()).await.is_err());
        assert!(only.evicted().is_cancelled());
        assert!(!only.begin_request());
    }

    #[tokio::test]
    async fn a_request_being_handled_is_not_evicted_until_done() {
        let mut slots = Slots::new(1, true);
        let mut busy = slots.take().await;
        assert!(busy.begin_request());
        assert!(timeout(SOON, slots.take()).await.is_err());
        let evicted = busy.evicted();
        assert!(!evicted.is_cancelled());

        let done = tokio::spawn(async move {
            tokio::time::sleep(SOON).await;
            busy.end_request();
            busy.evicted().cancelled().await;
        });
        timeout(Duration::from_secs(5), slots.take()).await.unwrap();
        done.await.unwrap();
        assert!(evicted.is_cancelled());
    }

    #[tokio::test]
    async fn without_eviction_a_connection_waits_for_a_slot() {
        let mut slots = Slots::new(1, false);
        let only = slots.take().await;
        assert!(timeout(SOON, slots.take()).await.is_err());
        assert!(!only.evicted().is_cancelled());
        drop(only);
        timeout(Duration::from_secs(5), slots.take()).await.unwrap();
    }
}
