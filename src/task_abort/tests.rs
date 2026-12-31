use super::*;
use anyhow::{Context, Result};
use tokio::time::{Duration, timeout};

#[tokio::test]
async fn task_abort_resolves_if_triggered_before_wait() -> Result<()> {
    let abort = TaskAbort::new();
    abort.trigger();
    timeout(Duration::from_millis(50), abort.cancelled())
        .await
        .context("TaskAbort must resolve after trigger")?;
    Ok(())
}

#[tokio::test]
async fn task_abort_resolves_when_trigger_races_wait() -> Result<()> {
    // Stress the check-then-wait window: trigger from another
    // task while cancelled() is being polled; it must always
    // resolve, never hang with done == true.
    for _ in 0..200 {
        let abort = std::sync::Arc::new(TaskAbort::new());
        let trigger = {
            let abort = abort.clone();
            tokio::spawn(async move {
                tokio::task::yield_now().await;
                abort.trigger();
            })
        };
        timeout(Duration::from_secs(5), abort.cancelled())
            .await
            .context("TaskAbort hung despite trigger")?;
        trigger.await?;
    }
    Ok(())
}
