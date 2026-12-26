use std::time::{Duration, Instant};

use picket_core::{ControlEvent, ControlEventBus, new_id_v7};
use picket_db::{PgControlEventBus, PgJobQueue, PgTicketStore, connect_pool, run_migrations};

fn load_dev_database_url() -> Option<String> {
    if let Ok(url) = std::env::var("DATABASE_URL")
        && !url.is_empty()
    {
        return Some(url);
    }
    let env_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.env");
    let content = std::fs::read_to_string(env_path).ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("DATABASE_URL=") {
            let trimmed = rest.trim().trim_matches('"');
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

#[tokio::test]
async fn pg_migrations_atomic_50_ticket_race_event_bus_and_job_queue() {
    let Some(db_url) = load_dev_database_url() else {
        eprintln!("Skipping PG integration test: DATABASE_URL not configured");
        return;
    };

    let pool = connect_pool(&db_url)
        .await
        .expect("should connect to dev PostgreSQL");
    run_migrations(&pool)
        .await
        .expect("migrations and monthly partitions should succeed");

    // 1. Verify 50 concurrent tasks racing on the exact same one-time ticket
    let tickets = PgTicketStore::new(pool.clone());
    let issued = tickets
        .issue_ticket(new_id_v7(), new_id_v7(), new_id_v7(), "127.0.0.1", 30)
        .await
        .expect("ticket should issue");

    let mut handles = Vec::with_capacity(50);
    for _ in 0..50 {
        let store = tickets.clone();
        let raw = issued.raw_ticket.clone();
        handles.push(tokio::spawn(
            async move { store.consume_ticket(&raw).await },
        ));
    }

    let mut winners = 0usize;
    let mut losers = 0usize;
    for handle in handles {
        match handle.await.expect("task join").expect("db query ok") {
            Some(_) => winners += 1,
            None => losers += 1,
        }
    }
    assert_eq!(winners, 1, "exactly one consumer may win a one-time ticket");
    assert_eq!(losers, 49, "all other 49 concurrent replays must fail");

    // 2. Verify PostgreSQL LISTEN / NOTIFY real-time delivery (< 200ms, typically < 5ms)
    let bus_pub = PgControlEventBus::start(pool.clone(), 64)
        .await
        .expect("publisher bus should start");
    let bus_sub = PgControlEventBus::start(pool.clone(), 64)
        .await
        .expect("subscriber bus should start");
    let mut rx = bus_sub.subscribe();

    let kill_id = new_id_v7();
    let expected = ControlEvent::KillSession {
        session_id: kill_id,
        reason: "integration-test-kill".to_string(),
    };
    let start = Instant::now();
    bus_pub.publish(&expected).await.expect("publish PG notify");

    let received = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let ev = rx.recv().await.expect("receive event");
            if ev == expected {
                return ev;
            }
        }
    })
    .await
    .expect("PgListener must deliver KillSession promptly");
    let elapsed_ms = start.elapsed().as_millis();
    assert_eq!(received, expected);
    assert!(
        elapsed_ms < 200,
        "PG LISTEN/NOTIFY delivery should be sub-200ms, got {elapsed_ms}ms"
    );

    // 3. Verify FOR UPDATE SKIP LOCKED job queue
    let queue = PgJobQueue::new(pool.clone(), "test-worker-1".to_string());
    let job_id = queue
        .enqueue("test_noop", serde_json::json!({"ok": true}), None)
        .await
        .expect("enqueue job");
    let claimed = queue
        .claim_next()
        .await
        .expect("claim job")
        .expect("at least one pending job");
    queue
        .mark_completed(claimed.id)
        .await
        .expect("mark job completed");
    assert!(
        queue
            .try_advisory_lock(424242)
            .await
            .expect("advisory lock")
    );
    let _ = job_id;
}
