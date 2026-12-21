//! SAMPLE — the cache of the challenges on Redis: a shared connection that reconnects
//! (`redis::aio::ConnectionManager`), the challenge written with its lifetime (`SET … PX`).

use std::time::Duration;

use axum_webauthn::ChallengeCache;
use redis::AsyncCommands;
use redis::aio::ConnectionManager;

#[derive(Clone)]
pub struct RedisChallengeCache {
    pub manager: ConnectionManager,
}

impl RedisChallengeCache {
    /// The cache on the Redis of this URL (`redis://127.0.0.1:6379`).
    pub async fn connect(url: &str) -> redis::RedisResult<RedisChallengeCache> {
        let client = redis::Client::open(url)?;
        let manager = ConnectionManager::new(client).await?;

        Ok(RedisChallengeCache { manager })
    }
}

impl ChallengeCache for RedisChallengeCache {
    async fn set(&self, key: &str, value: String, ttl: Duration) -> bool {
        let mut manager = self.manager.clone();
        let milliseconds = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);

        manager.pset_ex::<_, _, ()>(key, value, milliseconds).await.is_ok()
    }

    async fn get(&self, key: &str) -> Option<String> {
        let mut manager = self.manager.clone();

        manager.get::<_, Option<String>>(key).await.ok().flatten()
    }

    async fn delete(&self, key: &str) -> bool {
        let mut manager = self.manager.clone();

        manager.del::<_, ()>(key).await.is_ok()
    }
}
