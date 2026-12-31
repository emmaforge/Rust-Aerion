//! Task-tree scope for outbound client listeners.
//!
//! A client listener (`run_*_client_listener`) accepts
//! connections and spawns a task per connection, plus session
//! background tasks (readers, heartbeats, pool sweepers) from
//! inside those connection tasks. Bare `tokio::spawn` detached
//! all of them from the listener: an embedder that owned the
//! listener in a task registry (NodeRS routing) could abort or
//! drain the listener, but established outbound connections —
//! running the *old* outbound configuration — lived on until
//! they happened to idle out.
//!
//! The embedder now wraps the listener future in
//! [`scoped`] with a [`ClientTaskSpawner`] backed by its
//! registry. Every spawn site on a client path calls
//! [`spawn_client_task`] instead of `tokio::spawn`: inside a
//! scope the task registers with the embedder (and re-enters
//! the scope, so its own children register too); outside a
//! scope — standalone clients, server paths, tests — it is
//! exactly `tokio::spawn`.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tokio::task::JoinHandle;

/// Embedder-provided registry hook. `spawn_boxed` must run the
/// future as a member of the embedder's task tree: aborting or
/// draining the tree aborts it, and refusing the spawn (tree
/// already draining/closed) drops the future without running
/// it. The returned handle completes when the future does.
pub trait ClientTaskSpawner: Send + Sync {
    fn spawn_boxed(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) -> JoinHandle<()>;
}

tokio::task_local! {
    static SPAWNER: Arc<dyn ClientTaskSpawner>;
}

/// Run `future` with `spawner` as the ambient client-task
/// registry. Client listeners and every task they spawn
/// through [`spawn_client_task`] inherit it.
pub async fn scoped<F>(spawner: Arc<dyn ClientTaskSpawner>, future: F) -> F::Output
where
    F: Future,
{
    SPAWNER.scope(spawner, future).await
}

/// Whether an embedder task-tree scope is ambient. Listener
/// cleanup uses this to tell router drain (handlers must live
/// out the grace) from a standalone listener abort (close
/// everything now, the historical behaviour).
pub(crate) fn in_scope() -> bool {
    current_spawner().is_some()
}

fn current_spawner() -> Option<Arc<dyn ClientTaskSpawner>> {
    SPAWNER.try_with(|spawner| spawner.clone()).ok()
}

/// `tokio::spawn` that registers with the ambient client-task
/// scope when one is installed.
///
/// The returned handle behaves like a plain join handle:
/// awaiting it yields the task output, aborting it aborts the
/// registered task (through an abort-on-drop guard), and
/// dropping it detaches — exactly like `tokio::spawn`
/// (audit13 L-04: the old comment claimed drop aborts; it
/// never did). If the embedder's tree aborts/refuses the task
/// first (drain deadline / shutdown), the handle resolves as
/// a *cancelled* join error, not a panic (audit13 M-D: drain
/// grace parents are alive and awaiting these handles). An
/// inner panic propagates with its original payload.
pub(crate) fn spawn_client_task<F, T>(future: F) -> JoinHandle<T>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let Some(spawner) = current_spawner() else {
        return tokio::spawn(future);
    };
    let (tx, rx) = tokio::sync::oneshot::channel::<T>();
    // Re-enter the scope inside the registered task so spawns
    // from within it (session readers, relay directions, pool
    // tasks) register in the same tree.
    let inner_spawner = spawner.clone();
    let registered = spawner.spawn_boxed(Box::pin(async move {
        let output = scoped(inner_spawner, future).await;
        let _ = tx.send(output);
    }));
    let abort = registered.abort_handle();
    // Self-abort cell: when the tree cancels/refuses the
    // registered task, the wrapper aborts itself so the
    // caller's handle resolves as cancelled instead of a
    // synthetic panic.
    let self_abort: Arc<std::sync::OnceLock<tokio::task::AbortHandle>> =
        Arc::new(std::sync::OnceLock::new());
    let cell = self_abort.clone();
    let handle = tokio::spawn(async move {
        struct AbortOnDrop(tokio::task::AbortHandle);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                self.0.abort();
            }
        }
        // Aborting this handle aborts the registered task;
        // normal completion aborts an already-finished task,
        // which is a no-op.
        let _guard = AbortOnDrop(abort);
        tokio::pin!(rx);
        tokio::pin!(registered);
        tokio::select! {
            output = &mut rx => match output {
                Ok(output) => output,
                Err(_) => {
                    // Sender dropped without output: the
                    // registered task ended abnormally; fall
                    // through to its join result below.
                    match registered.await {
                        Err(error) if error.is_panic() => {
                            std::panic::resume_unwind(error.into_panic())
                        }
                        _ => cancel_self(&cell).await,
                    }
                }
            },
            result = &mut registered => match result {
                Ok(()) => match rx.await {
                    Ok(output) => output,
                    Err(_) => cancel_self(&cell).await,
                },
                Err(error) if error.is_panic() => {
                    std::panic::resume_unwind(error.into_panic())
                }
                Err(_) => cancel_self(&cell).await,
            },
        }
    });
    let _ = self_abort.set(handle.abort_handle());
    handle
}

/// Like [`spawn_client_task`], plus a receiver that resolves
/// Ok once the task has actually started (first poll) and Err
/// if the tree refused it (future dropped unpolled, audit15
/// L-16). Callers building a session/channel around background
/// reader/writer tasks await this so a drain-grace refusal
/// fails fast instead of returning a zombie that only times
/// out later.
pub(crate) fn spawn_client_task_started<F, T>(
    future: F,
) -> (JoinHandle<T>, tokio::sync::oneshot::Receiver<()>)
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let handle = spawn_client_task(async move {
        // audit16 L02: signal only after the inner future has
        // been polled once, not before its first poll.
        let mut future = std::pin::pin!(future);
        let mut started_tx = Some(started_tx);
        std::future::poll_fn(|cx| {
            let poll = future.as_mut().poll(cx);
            if let Some(tx) = started_tx.take() {
                // audit17 L12: completing on first poll is not
                // "started"; dropping tx reports Err instead.
                if poll.is_pending() {
                    let _ = tx.send(());
                }
            }
            poll
        })
        .await
    });
    (handle, started_rx)
}

/// Abort the current (wrapper) task and park: the caller's
/// `JoinHandle` then resolves as cancelled.
async fn cancel_self<T>(cell: &Arc<std::sync::OnceLock<tokio::task::AbortHandle>>) -> T {
    // The spawner publishes the handle synchronously right
    // after `tokio::spawn`, but on a multi-thread runtime this
    // wrapper can run first; wait until it appears. No bounded
    // panic fallback (audit14 L-04): extreme scheduling delay
    // must not turn a tree refusal/abort into a panic. Yield
    // first, then sleep-poll so a wedged spawner cannot spin.
    let mut spins = 0u32;
    loop {
        if let Some(handle) = cell.get() {
            handle.abort();
            std::future::pending::<()>().await;
        }
        spins += 1;
        if spins <= 1_000 {
            tokio::task::yield_now().await;
        } else {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// Minimal registry: records abort handles so the test can
    /// abort the whole tree like NodeRS `abort_all` does.
    #[derive(Default)]
    struct FakeRegistry {
        handles: Mutex<Vec<tokio::task::AbortHandle>>,
        refuse: AtomicBool,
    }

    impl ClientTaskSpawner for FakeRegistry {
        fn spawn_boxed(&self, future: Pin<Box<dyn Future<Output = ()> + Send>>) -> JoinHandle<()> {
            if self.refuse.load(Ordering::SeqCst) {
                // Draining tree: drop the future, return an
                // already-finished handle.
                drop(future);
                return tokio::spawn(async {});
            }
            let handle = tokio::spawn(future);
            self.handles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(handle.abort_handle());
            handle
        }
    }

    impl FakeRegistry {
        fn abort_all(&self) {
            for handle in self
                .handles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
            {
                handle.abort();
            }
        }
        fn len(&self) -> usize {
            self.handles.lock().unwrap_or_else(|e| e.into_inner()).len()
        }
    }

    #[tokio::test]
    async fn scoped_spawns_register_and_abort_with_tree() {
        let registry = Arc::new(FakeRegistry::default());
        let child_cancelled = Arc::new(AtomicBool::new(false));
        let grandchild_cancelled = Arc::new(AtomicBool::new(false));
        let flag = child_cancelled.clone();
        let grandchild_flag = grandchild_cancelled.clone();
        scoped(registry.clone() as Arc<dyn ClientTaskSpawner>, async move {
            spawn_client_task(async move {
                struct Guard(Arc<AtomicBool>);
                impl Drop for Guard {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                let _guard = Guard(flag);
                // Grandchild spawned from inside a registered
                // task must register in the same tree.
                spawn_client_task(async move {
                    let _guard = Guard(grandchild_flag);
                    std::future::pending::<()>().await;
                });
                std::future::pending::<()>().await;
            });
        })
        .await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(registry.len(), 2, "child and grandchild registered");
        registry.abort_all();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(child_cancelled.load(Ordering::SeqCst));
        assert!(grandchild_cancelled.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn handle_output_and_abort_still_work() {
        let registry = Arc::new(FakeRegistry::default());
        scoped(registry.clone() as Arc<dyn ClientTaskSpawner>, async {
            let handle = spawn_client_task(async { 41 + 1 });
            assert_eq!(handle.await.unwrap(), 42);
            let cancelled = Arc::new(AtomicBool::new(false));
            let flag = cancelled.clone();
            let handle = spawn_client_task(async move {
                struct Guard(Arc<AtomicBool>);
                impl Drop for Guard {
                    fn drop(&mut self) {
                        self.0.store(true, Ordering::SeqCst);
                    }
                }
                let _guard = Guard(flag);
                std::future::pending::<()>().await;
            });
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            handle.abort();
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            assert!(cancelled.load(Ordering::SeqCst), "handle abort cascades");
        })
        .await;
    }

    #[tokio::test]
    async fn refused_spawn_is_cancelled_not_panic_and_never_runs() {
        // audit13 M-D: tree refusal must drop the future
        // unpolled and resolve the caller handle as cancelled.
        let registry = Arc::new(FakeRegistry::default());
        registry.refuse.store(true, Ordering::SeqCst);
        let ran = Arc::new(AtomicBool::new(false));
        let flag = ran.clone();
        scoped(registry.clone() as Arc<dyn ClientTaskSpawner>, async move {
            let handle = spawn_client_task(async move {
                flag.store(true, Ordering::SeqCst);
                1
            });
            let error = handle.await.expect_err("refused spawn must not complete");
            assert!(error.is_cancelled(), "refusal is cancelled, got {error}");
        })
        .await;
        assert!(!ran.load(Ordering::SeqCst), "refused future never ran");
    }

    #[tokio::test]
    async fn inner_panic_propagates_with_payload() {
        let registry = Arc::new(FakeRegistry::default());
        scoped(registry.clone() as Arc<dyn ClientTaskSpawner>, async {
            let handle = spawn_client_task(async { panic!("boom-marker") });
            let error = handle.await.expect_err("panic must surface");
            assert!(error.is_panic());
            let payload = error.into_panic();
            assert_eq!(payload.downcast_ref::<&str>().copied(), Some("boom-marker"));
        })
        .await;
    }

    #[tokio::test]
    async fn unscoped_spawn_is_plain_tokio_spawn() {
        let handle = spawn_client_task(async { 7 });
        assert_eq!(handle.await.unwrap(), 7);
    }
}
