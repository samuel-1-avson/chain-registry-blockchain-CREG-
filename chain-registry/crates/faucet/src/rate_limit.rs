// rate_limit (moved verbatim from main.rs, WP-5.2).

use super::*;

pub(crate) struct CooldownRejection {
    pub(crate) message: String,
    pub(crate) retry_after_seconds: u64,
    pub(crate) cooldown_seconds: u64,
}

/// Atomic, durable address and IP cooldown claims. PostgreSQL is required so a
/// restart or a second faucet instance cannot bypass a cooldown. Connections
/// come from a bounded `sqlx` pool (`ECA-32`); claims stay serialised per key
/// by transaction-scoped advisory locks.
#[derive(Clone)]
pub(crate) struct PersistentRateLimiter {
    pub(crate) pool: PgPool,
}

pub(crate) const FAUCET_SCHEMA_SQL: &str = "\
CREATE TABLE IF NOT EXISTS faucet_rate_limits (\
  key TEXT PRIMARY KEY, \
  last_request_unix BIGINT NOT NULL\
);\
CREATE TABLE IF NOT EXISTS faucet_claim_ledger (\
  id BIGSERIAL PRIMARY KEY, \
  recipient TEXT NOT NULL, \
  token_amount_wei NUMERIC(39, 0) NOT NULL, \
  native_amount_wei NUMERIC(39, 0) NOT NULL, \
  token_status TEXT NOT NULL CHECK (token_status IN ('not_requested', 'reserved', 'submitted', 'confirmed', 'failed')), \
  native_status TEXT NOT NULL CHECK (native_status IN ('not_requested', 'reserved', 'submitted', 'confirmed', 'failed')), \
  token_tx_hash TEXT UNIQUE, \
  native_tx_hash TEXT UNIQUE, \
  created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(), \
  token_confirmed_at TIMESTAMPTZ, \
  native_confirmed_at TIMESTAMPTZ\
);\
ALTER TABLE faucet_claim_ledger ADD COLUMN IF NOT EXISTS token_block_number BIGINT;\
ALTER TABLE faucet_claim_ledger ADD COLUMN IF NOT EXISTS token_log_index BIGINT;\
ALTER TABLE faucet_claim_ledger ADD COLUMN IF NOT EXISTS native_block_number BIGINT;\
ALTER TABLE faucet_claim_ledger ADD COLUMN IF NOT EXISTS native_log_index BIGINT;\
ALTER TABLE faucet_claim_ledger DROP CONSTRAINT IF EXISTS faucet_claim_ledger_token_status_check;\
ALTER TABLE faucet_claim_ledger DROP CONSTRAINT IF EXISTS faucet_claim_ledger_native_status_check;\
DO $$ BEGIN \
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'faucet_claim_ledger_token_status_check') THEN \
    ALTER TABLE faucet_claim_ledger ADD CONSTRAINT faucet_claim_ledger_token_status_check \
      CHECK (token_status IN ('not_requested', 'reserved', 'submitted', 'confirmed', 'failed'));\
  END IF;\
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'faucet_claim_ledger_native_status_check') THEN \
    ALTER TABLE faucet_claim_ledger ADD CONSTRAINT faucet_claim_ledger_native_status_check \
      CHECK (native_status IN ('not_requested', 'reserved', 'submitted', 'confirmed', 'failed'));\
  END IF;\
END $$;\
CREATE TABLE IF NOT EXISTS faucet_token_transfers (\
  chain_id BIGINT NOT NULL, token_address TEXT NOT NULL, tx_hash TEXT NOT NULL, log_index BIGINT NOT NULL,\
  block_number BIGINT NOT NULL, block_hash TEXT NOT NULL,\
  from_address TEXT NOT NULL, to_address TEXT NOT NULL,\
  amount_wei NUMERIC(39, 0) NOT NULL, block_time TIMESTAMPTZ NOT NULL,\
  PRIMARY KEY (chain_id, token_address, tx_hash, log_index)\
);\
CREATE TABLE IF NOT EXISTS faucet_funding_ledger (\
  chain_id BIGINT NOT NULL, token_address TEXT NOT NULL, tx_hash TEXT NOT NULL, log_index BIGINT NOT NULL,\
  block_number BIGINT NOT NULL, sender TEXT NOT NULL,\
  amount_wei NUMERIC(39, 0) NOT NULL, block_time TIMESTAMPTZ NOT NULL,\
  classification TEXT NOT NULL DEFAULT 'historical_unallocated',\
  PRIMARY KEY (chain_id, token_address, tx_hash, log_index)\
);\
ALTER TABLE faucet_token_transfers ADD COLUMN IF NOT EXISTS token_address TEXT NOT NULL DEFAULT '';\
ALTER TABLE faucet_funding_ledger ADD COLUMN IF NOT EXISTS token_address TEXT NOT NULL DEFAULT '';\
CREATE TABLE IF NOT EXISTS faucet_reconciliation_state (\
  chain_id BIGINT NOT NULL, token_address TEXT NOT NULL,\
  deployment_tx_hash TEXT NOT NULL, deployment_block BIGINT NOT NULL,\
  reconciled_through_block BIGINT NOT NULL, reconciled_through_hash TEXT NOT NULL,\
  faucet_balance_wei NUMERIC(39, 0) NOT NULL, total_supply_wei NUMERIC(39, 0) NOT NULL,\
  updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),\
  PRIMARY KEY (chain_id, token_address)\
);\
CREATE TABLE IF NOT EXISTS faucet_pow_redemptions (\
  challenge_id TEXT PRIMARY KEY CHECK (challenge_id ~ '^[0-9a-f]{64}$'), \
  redeemed_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()\
);";

/// Advisory lock serialising faucet schema bootstrap across processes.
pub(crate) const FAUCET_SCHEMA_LOCK_ID: i64 = 0x4661_7563_6574_5f73;

impl PersistentRateLimiter {
    pub(crate) async fn new(pool: PgPool) -> anyhow::Result<Self> {
        let mut tx = pool
            .begin()
            .await
            .context("begin faucet schema bootstrap")?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(FAUCET_SCHEMA_LOCK_ID)
            .execute(&mut *tx)
            .await
            .context("lock faucet schema bootstrap")?;
        sqlx::raw_sql(FAUCET_SCHEMA_SQL)
            .execute(&mut *tx)
            .await
            .context("migrate durable faucet schema")?;
        tx.commit()
            .await
            .context("commit faucet schema bootstrap")?;
        info!("Postgres durable faucet rate-limit and claim-ledger tables ready");
        Ok(Self { pool })
    }

    /// Record a proof-of-work challenge as spent. Returns `false` when it was
    /// already redeemed (a replay). Expired records are pruned on the way.
    pub(crate) async fn redeem_pow_challenge(
        &self,
        challenge_id: &str,
        ttl: Duration,
    ) -> anyhow::Result<bool> {
        let ttl_secs = i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX).max(60);
        sqlx::query(
            "DELETE FROM faucet_pow_redemptions \
             WHERE redeemed_at < clock_timestamp() - make_interval(secs => $1::double precision * 2)",
        )
        .bind(ttl_secs as f64)
        .execute(&self.pool)
        .await
        .context("prune spent proof-of-work challenges")?;
        let inserted = sqlx::query(
            "INSERT INTO faucet_pow_redemptions (challenge_id) VALUES ($1) \
             ON CONFLICT (challenge_id) DO NOTHING",
        )
        .bind(challenge_id)
        .execute(&self.pool)
        .await
        .context("record spent proof-of-work challenge")?;
        Ok(inserted.rows_affected() == 1)
    }

    /// Atomically claim both cooldown keys before sending funds. Advisory locks
    /// serialize claims across replicas, including when a key has no row yet.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn claim(
        &self,
        address: &str,
        ip: &str,
        address_cooldown: Duration,
        ip_cooldown: Duration,
        token_amount_wei: u128,
        native_amount_wei: u128,
        token_allocation_wei: Option<u128>,
        token_daily_cap_wei: Option<u128>,
        token_address_lifetime_cap_wei: Option<u128>,
    ) -> anyhow::Result<Result<i64, CooldownRejection>> {
        let recipient = address.to_lowercase();
        let addr_key = format!("addr:{}", recipient);
        let ip_key = format!("ip:{}", ip);
        let mut claims = vec![
            (addr_key, address_cooldown, "Please wait"),
            (ip_key, ip_cooldown, "IP rate limit: wait"),
        ];
        claims.sort_by(|left, right| left.0.cmp(&right.0));

        let mut tx = self
            .pool
            .begin()
            .await
            .context("begin durable faucet claim")?;
        let mut lock_keys = claims
            .iter()
            .map(|(key, _, _)| key.to_string())
            .collect::<Vec<_>>();
        if token_amount_wei > 0 {
            lock_keys.extend([
                "budget:token:allocation".to_string(),
                "budget:token:daily".to_string(),
                format!("budget:token:address:{}", recipient),
            ]);
        }
        lock_keys.sort();
        lock_keys.dedup();
        for key in &lock_keys {
            sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
                .bind(key)
                .execute(&mut *tx)
                .await
                .context("lock faucet cooldown or budget key")?;
        }

        let now_unix: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
                .fetch_one(&mut *tx)
                .await
                .context("read cooldown database clock")?;

        for (key, cooldown, message_prefix) in &claims {
            let last: Option<i64> = sqlx::query_scalar(
                "SELECT last_request_unix FROM faucet_rate_limits WHERE key = $1",
            )
            .bind(key)
            .fetch_optional(&mut *tx)
            .await
            .context("read faucet cooldown")?;
            if let Some(last_unix) = last {
                let elapsed = now_unix.saturating_sub(last_unix).max(0) as u64;
                let cooldown_secs = cooldown.as_secs();
                if elapsed < cooldown_secs {
                    let remaining = cooldown_secs - elapsed;
                    tx.rollback()
                        .await
                        .context("release rejected faucet cooldown claim")?;
                    return Ok(Err(CooldownRejection {
                        message: format!("{} {} seconds", message_prefix, remaining),
                        retry_after_seconds: remaining,
                        cooldown_seconds: cooldown_secs,
                    }));
                }
            }
        }

        if token_amount_wei > 0 {
            let unresolved: Option<i64> = sqlx::query_scalar(
                "SELECT id FROM faucet_claim_ledger \
                 WHERE recipient = $1 AND token_status IN ('reserved', 'submitted') \
                 ORDER BY id LIMIT 1",
            )
            .bind(&recipient)
            .fetch_optional(&mut *tx)
            .await
            .context("check for unresolved recipient token claim")?;
            if unresolved.is_some() {
                tx.rollback()
                    .await
                    .context("release claim blocked by unresolved prior token transfer")?;
                return Ok(Err(CooldownRejection {
                    message: "A previous token claim for this address is still being reconciled. No additional token transfer was sent.".to_string(),
                    retry_after_seconds: 3600,
                    cooldown_seconds: 3600,
                }));
            }

            let (Some(allocation_cap), Some(daily_cap), Some(address_cap)) = (
                token_allocation_wei,
                token_daily_cap_wei,
                token_address_lifetime_cap_wei,
            ) else {
                tx.rollback()
                    .await
                    .context("release claim with incomplete faucet token policy")?;
                return Ok(Err(CooldownRejection {
                    message: "Token faucet policy is not fully configured; no funds were sent."
                        .to_string(),
                    retry_after_seconds: 3600,
                    cooldown_seconds: 3600,
                }));
            };

            let allocation_text: String = sqlx::query_scalar(
                "SELECT COALESCE(SUM(token_amount_wei), 0)::text \
                 FROM faucet_claim_ledger \
                 WHERE token_status IN ('reserved', 'submitted', 'confirmed')",
            )
            .fetch_one(&mut *tx)
            .await
            .context("read durable faucet allocation usage")?;
            let allocation_used = parse_wei_text(&allocation_text, "faucet allocation usage")?;
            let daily_text: String = sqlx::query_scalar(
                "SELECT COALESCE(SUM(token_amount_wei), 0)::text \
                 FROM faucet_claim_ledger \
                 WHERE token_status IN ('reserved', 'submitted', 'confirmed') \
                   AND created_at >= (date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')",
            )
            .fetch_one(&mut *tx)
            .await
            .context("read durable daily faucet usage")?;
            let daily_used = parse_wei_text(&daily_text, "daily faucet usage")?;
            let address_text: String = sqlx::query_scalar(
                "SELECT COALESCE(SUM(token_amount_wei), 0)::text \
                 FROM faucet_claim_ledger \
                 WHERE recipient = $1 AND token_status IN ('reserved', 'submitted', 'confirmed')",
            )
            .bind(&recipient)
            .fetch_one(&mut *tx)
            .await
            .context("read durable recipient faucet usage")?;
            let address_used = parse_wei_text(&address_text, "recipient faucet usage")?;

            let within_allocation = allocation_used
                .checked_add(token_amount_wei)
                .is_some_and(|used| used <= allocation_cap);
            let within_daily_cap = daily_used
                .checked_add(token_amount_wei)
                .is_some_and(|used| used <= daily_cap);
            let within_address_cap = address_used
                .checked_add(token_amount_wei)
                .is_some_and(|used| used <= address_cap);
            if !within_allocation || !within_daily_cap || !within_address_cap {
                tx.rollback()
                    .await
                    .context("release claim that exceeds faucet token budget")?;
                let message = if !within_allocation {
                    "The approved faucet token allocation is exhausted."
                } else if !within_daily_cap {
                    "The faucet daily tCREG distribution cap has been reached."
                } else {
                    "This address has reached its lifetime tCREG faucet cap."
                };
                return Ok(Err(CooldownRejection {
                    message: message.to_string(),
                    retry_after_seconds: 86_400,
                    cooldown_seconds: 86_400,
                }));
            }
        }

        let token_status = if token_amount_wei > 0 {
            "reserved"
        } else {
            "not_requested"
        };
        let native_status = if native_amount_wei > 0 {
            "reserved"
        } else {
            "not_requested"
        };
        let claim_id: i64 = sqlx::query_scalar(
            "INSERT INTO faucet_claim_ledger \
               (recipient, token_amount_wei, native_amount_wei, token_status, native_status) \
             VALUES ($1, $2::text::numeric, $3::text::numeric, $4, $5) RETURNING id",
        )
        .bind(&recipient)
        .bind(token_amount_wei.to_string())
        .bind(native_amount_wei.to_string())
        .bind(token_status)
        .bind(native_status)
        .fetch_one(&mut *tx)
        .await
        .context("reserve durable faucet claim")?;

        for (key, _, _) in &claims {
            sqlx::query(
                "INSERT INTO faucet_rate_limits (key, last_request_unix) VALUES ($1, $2) \
                 ON CONFLICT (key) DO UPDATE SET last_request_unix = EXCLUDED.last_request_unix",
            )
            .bind(key)
            .bind(now_unix)
            .execute(&mut *tx)
            .await
            .context("persist faucet cooldown claim")?;
        }
        tx.commit().await.context("commit durable faucet claim")?;
        Ok(Ok(claim_id))
    }

    pub(crate) async fn mark_token_submitted(
        &self,
        claim_id: i64,
        tx_hash: &str,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "UPDATE faucet_claim_ledger \
             SET token_status = 'submitted', token_tx_hash = $2 \
             WHERE id = $1 AND token_status = 'reserved'",
        )
        .bind(claim_id)
        .bind(tx_hash)
        .execute(&self.pool)
        .await
        .context("journal submitted tCREG faucet transfer")?;
        Ok(())
    }

    pub(crate) async fn confirm_token_transfer(
        &self,
        claim_id: i64,
        tx_hash: &str,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "UPDATE faucet_claim_ledger \
             SET token_status = 'confirmed', token_tx_hash = $2, token_confirmed_at = clock_timestamp() \
             WHERE id = $1 AND token_status IN ('reserved', 'submitted') AND (token_tx_hash IS NULL OR token_tx_hash = $2)",
        )
        .bind(claim_id)
        .bind(tx_hash)
        .execute(&self.pool)
        .await
        .context("record confirmed tCREG faucet transfer")?;
        Ok(())
    }

    pub(crate) async fn mark_native_submitted(
        &self,
        claim_id: i64,
        tx_hash: &str,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "UPDATE faucet_claim_ledger \
             SET native_status = 'submitted', native_tx_hash = $2 \
             WHERE id = $1 AND native_status = 'reserved'",
        )
        .bind(claim_id)
        .bind(tx_hash)
        .execute(&self.pool)
        .await
        .context("journal submitted native faucet transfer")?;
        Ok(())
    }

    pub(crate) async fn confirm_native_transfer(
        &self,
        claim_id: i64,
        tx_hash: &str,
    ) -> anyhow::Result<()> {
        sqlx::query(
            "UPDATE faucet_claim_ledger \
             SET native_status = 'confirmed', native_tx_hash = $2, native_confirmed_at = clock_timestamp() \
             WHERE id = $1 AND native_status IN ('reserved', 'submitted') AND (native_tx_hash IS NULL OR native_tx_hash = $2)",
        )
        .bind(claim_id)
        .bind(tx_hash)
        .execute(&self.pool)
        .await
        .context("record confirmed native faucet transfer")?;
        Ok(())
    }

    /// A fee-bumped replacement can be mined under a different hash than the
    /// one first journaled. The l1-tx ledger is authoritative for which
    /// attempt was mined, so the claim follows it before receipt recovery and
    /// Transfer-log matching run (both match on the hash).
    pub(crate) async fn follow_replacement_hash(
        &self,
        claim_id: i64,
        is_token: bool,
        current_hash: &str,
    ) -> anyhow::Result<()> {
        let sql = if is_token {
            "UPDATE faucet_claim_ledger SET token_tx_hash = $2 \
             WHERE id = $1 AND token_status = 'submitted' AND token_tx_hash IS DISTINCT FROM $2"
        } else {
            "UPDATE faucet_claim_ledger SET native_tx_hash = $2 \
             WHERE id = $1 AND native_status = 'submitted' AND native_tx_hash IS DISTINCT FROM $2"
        };
        sqlx::query(sql)
            .bind(claim_id)
            .bind(current_hash)
            .execute(&self.pool)
            .await
            .context("follow a replaced faucet transfer hash")?;
        Ok(())
    }

    pub(crate) async fn mark_transfer_failed(
        &self,
        claim_id: i64,
        is_token: bool,
        tx_hash: &str,
    ) -> anyhow::Result<()> {
        let column = if is_token { "token" } else { "native" };
        let status_column = format!("{column}_status");
        let hash_column = format!("{column}_tx_hash");
        let sql = format!(
            "UPDATE faucet_claim_ledger SET {status_column} = 'failed' \
             WHERE id = $1 AND {status_column} IN ('reserved', 'submitted') \
               AND ({hash_column} IS NULL OR {hash_column} = $2)"
        );
        sqlx::query(&sql)
            .bind(claim_id)
            .bind(tx_hash)
            .execute(&self.pool)
            .await
            .context("record reverted faucet transfer")?;
        Ok(())
    }

    pub(crate) async fn token_claims_have_no_unresolved_rows(&self) -> anyhow::Result<bool> {
        sqlx::query_scalar(
            "SELECT NOT EXISTS (SELECT 1 FROM faucet_claim_ledger \
               WHERE token_status IN ('reserved', 'submitted') OR native_status IN ('reserved', 'submitted'))",
        )
        .fetch_one(&self.pool)
        .await
        .context("check unresolved token claim ledger rows")
    }

    pub(crate) async fn reconciliation_cursor(
        &self,
        chain_id: i64,
        token_address: &str,
        deployment_tx_hash: &str,
        deployment_block: i64,
    ) -> anyhow::Result<Option<(i64, String)>> {
        let row = sqlx::query(
            "SELECT reconciled_through_block, reconciled_through_hash \
             FROM faucet_reconciliation_state \
             WHERE chain_id = $1 AND token_address = $2 \
               AND deployment_tx_hash = $3 AND deployment_block = $4",
        )
        .bind(chain_id)
        .bind(token_address)
        .bind(deployment_tx_hash)
        .bind(deployment_block)
        .fetch_optional(&self.pool)
        .await
        .context("read faucet reconciliation cursor")?;
        row.map(|row| -> anyhow::Result<(i64, String)> { Ok((row.try_get(0)?, row.try_get(1)?)) })
            .transpose()
    }

    pub(crate) async fn reconciled_supply_snapshot(
        &self,
        chain_id: i64,
        token_address: &str,
    ) -> anyhow::Result<Option<(i64, String, u128, u128, String)>> {
        let row = sqlx::query(
            "SELECT reconciled_through_block, reconciled_through_hash, \
               faucet_balance_wei::text, total_supply_wei::text, updated_at::text \
             FROM faucet_reconciliation_state WHERE chain_id = $1 AND token_address = $2",
        )
        .bind(chain_id)
        .bind(token_address)
        .fetch_optional(&self.pool)
        .await
        .context("read verified faucet supply snapshot")?;
        row.map(|row| -> anyhow::Result<(i64, String, u128, u128, String)> {
            let balance: String = row.try_get(2)?;
            let supply: String = row.try_get(3)?;
            Ok((
                row.try_get(0)?,
                row.try_get(1)?,
                balance
                    .parse::<u128>()
                    .context("invalid stored faucet balance")?,
                supply
                    .parse::<u128>()
                    .context("invalid stored total supply")?,
                row.try_get(4)?,
            ))
        })
        .transpose()
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn apply_reconciled_transfers(
        &self,
        chain_id: i64,
        token_address: &str,
        deployment_tx_hash: &str,
        deployment_block: i64,
        through_block: i64,
        through_hash: &str,
        faucet_balance_wei: u128,
        total_supply_wei: u128,
        faucet_address: &str,
        transfers: &[ChainTransfer],
    ) -> anyhow::Result<bool> {
        let mut tx = self
            .pool
            .begin()
            .await
            .context("begin atomic on-chain faucet history import")?;
        for transfer in transfers {
            sqlx::query(
                "INSERT INTO faucet_token_transfers \
                   (chain_id, token_address, tx_hash, log_index, block_number, block_hash, from_address, to_address, amount_wei, block_time) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::text::numeric, $10) \
                 ON CONFLICT (chain_id, token_address, tx_hash, log_index) DO UPDATE SET \
                   block_number = EXCLUDED.block_number, block_hash = EXCLUDED.block_hash, \
                   from_address = EXCLUDED.from_address, to_address = EXCLUDED.to_address, \
                   amount_wei = EXCLUDED.amount_wei, block_time = EXCLUDED.block_time",
            )
            .bind(chain_id)
            .bind(token_address)
            .bind(&transfer.tx_hash)
            .bind(transfer.log_index)
            .bind(transfer.block_number)
            .bind(&transfer.block_hash)
            .bind(&transfer.from_address)
            .bind(&transfer.to_address)
            .bind(&transfer.amount_wei)
            .bind(transfer.block_time)
            .execute(&mut *tx)
            .await
            .context("persist canonical faucet token transfer event")?;

            if transfer.to_address == faucet_address {
                sqlx::query(
                    "INSERT INTO faucet_funding_ledger \
                       (chain_id, token_address, tx_hash, log_index, block_number, sender, amount_wei, block_time) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7::text::numeric, $8) \
                     ON CONFLICT (chain_id, token_address, tx_hash, log_index) DO UPDATE SET \
                       block_number = EXCLUDED.block_number, sender = EXCLUDED.sender, \
                       amount_wei = EXCLUDED.amount_wei, block_time = EXCLUDED.block_time",
                )
                .bind(chain_id)
                .bind(token_address)
                .bind(&transfer.tx_hash)
                .bind(transfer.log_index)
                .bind(transfer.block_number)
                .bind(&transfer.from_address)
                .bind(&transfer.amount_wei)
                .bind(transfer.block_time)
                .execute(&mut *tx)
                .await
                .context("record historical faucet funding as unallocated")?;
            }

            if transfer.from_address == faucet_address {
                let existing = sqlx::query(
                    "SELECT recipient, token_amount_wei::text FROM faucet_claim_ledger WHERE token_tx_hash = $1",
                )
                .bind(&transfer.tx_hash)
                .fetch_optional(&mut *tx)
                .await
                .context("check imported transfer against existing claim")?;
                if let Some(existing) = existing {
                    let recipient: String = existing.try_get(0)?;
                    let amount: String = existing.try_get(1)?;
                    if recipient != transfer.to_address || amount != transfer.amount_wei {
                        anyhow::bail!(
                            "claim ledger transaction {} conflicts with its canonical Transfer event",
                            transfer.tx_hash
                        );
                    }
                    sqlx::query(
                        "UPDATE faucet_claim_ledger SET token_status = 'confirmed', \
                           token_confirmed_at = $2, token_block_number = $3, token_log_index = $4 \
                         WHERE token_tx_hash = $1",
                    )
                    .bind(&transfer.tx_hash)
                    .bind(transfer.block_time)
                    .bind(transfer.block_number)
                    .bind(transfer.log_index)
                    .execute(&mut *tx)
                    .await
                    .context("refresh canonical token claim confirmation")?;
                } else {
                    let matched: Option<i64> = sqlx::query_scalar(
                        "WITH candidate AS (\
                           SELECT id FROM faucet_claim_ledger \
                           WHERE recipient = $1 AND token_amount_wei = $2::text::numeric \
                             AND token_status IN ('reserved', 'submitted') \
                             AND (token_tx_hash IS NULL OR token_tx_hash = $3) \
                             AND created_at <= $4::timestamptz + interval '5 minutes' \
                           ORDER BY created_at, id LIMIT 1 FOR UPDATE SKIP LOCKED\
                         ) \
                         UPDATE faucet_claim_ledger AS claim SET \
                           token_status = 'confirmed', token_tx_hash = $3, \
                           token_confirmed_at = $4, token_block_number = $5, token_log_index = $6 \
                         FROM candidate WHERE claim.id = candidate.id RETURNING claim.id",
                    )
                    .bind(&transfer.to_address)
                    .bind(&transfer.amount_wei)
                    .bind(&transfer.tx_hash)
                    .bind(transfer.block_time)
                    .bind(transfer.block_number)
                    .bind(transfer.log_index)
                    .fetch_optional(&mut *tx)
                    .await
                    .context("recover a claim whose broadcast hash was not journaled")?;
                    if matched.is_none() {
                        sqlx::query(
                            "INSERT INTO faucet_claim_ledger \
                               (recipient, token_amount_wei, native_amount_wei, token_status, native_status, \
                                token_tx_hash, created_at, token_confirmed_at, token_block_number, token_log_index) \
                             VALUES ($1, $2::text::numeric, 0, 'confirmed', 'not_requested', $3, $4, $4, $5, $6) \
                             ON CONFLICT (token_tx_hash) DO NOTHING",
                        )
                        .bind(&transfer.to_address)
                        .bind(&transfer.amount_wei)
                        .bind(&transfer.tx_hash)
                        .bind(transfer.block_time)
                        .bind(transfer.block_number)
                        .bind(transfer.log_index)
                        .execute(&mut *tx)
                        .await
                        .context("import historical faucet claim")?;
                    }
                }
            }
        }

        let net_text: String = sqlx::query_scalar(
            "SELECT (\
               COALESCE(SUM(amount_wei) FILTER (WHERE to_address = $1), 0) - \
               COALESCE(SUM(amount_wei) FILTER (WHERE from_address = $1), 0)\
             )::text FROM faucet_token_transfers WHERE chain_id = $2 AND token_address = $3",
        )
        .bind(faucet_address)
        .bind(chain_id)
        .bind(token_address)
        .fetch_one(&mut *tx)
        .await
        .context("sum imported faucet Transfer history")?;
        let net_balance = net_text
            .parse::<u128>()
            .context("parse imported faucet Transfer balance")?;
        if net_balance != faucet_balance_wei {
            anyhow::bail!(
                "on-chain reconciliation mismatch: Transfer history gives {} wei, balanceOf gives {} wei",
                net_balance,
                faucet_balance_wei
            );
        }

        sqlx::query(
            "INSERT INTO faucet_reconciliation_state \
               (chain_id, token_address, deployment_tx_hash, deployment_block, \
                reconciled_through_block, reconciled_through_hash, faucet_balance_wei, total_supply_wei, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7::text::numeric, $8::text::numeric, clock_timestamp()) \
             ON CONFLICT (chain_id, token_address) DO UPDATE SET \
               deployment_tx_hash = EXCLUDED.deployment_tx_hash, deployment_block = EXCLUDED.deployment_block, \
               reconciled_through_block = EXCLUDED.reconciled_through_block, \
               reconciled_through_hash = EXCLUDED.reconciled_through_hash, \
               faucet_balance_wei = EXCLUDED.faucet_balance_wei, \
               total_supply_wei = EXCLUDED.total_supply_wei, updated_at = clock_timestamp()",
        )
        .bind(chain_id)
        .bind(token_address)
        .bind(deployment_tx_hash)
        .bind(deployment_block)
        .bind(through_block)
        .bind(through_hash)
        .bind(faucet_balance_wei.to_string())
        .bind(total_supply_wei.to_string())
        .execute(&mut *tx)
        .await
        .context("persist verified faucet reconciliation watermark")?;
        tx.commit()
            .await
            .context("commit verified on-chain faucet history")?;

        self.token_claims_have_no_unresolved_rows().await
    }

    pub(crate) async fn submitted_token_claims(
        &self,
    ) -> anyhow::Result<Vec<(i64, String, String, String)>> {
        let rows = sqlx::query(
            "SELECT id, token_tx_hash, recipient, token_amount_wei::text \
             FROM faucet_claim_ledger WHERE token_status = 'submitted' AND token_tx_hash IS NOT NULL",
        )
        .fetch_all(&self.pool)
        .await
        .context("load submitted token transfers for receipt recovery")?;
        rows.iter()
            .map(|row| -> anyhow::Result<(i64, String, String, String)> {
                Ok((
                    row.try_get(0)?,
                    row.try_get(1)?,
                    row.try_get(2)?,
                    row.try_get(3)?,
                ))
            })
            .collect()
    }

    pub(crate) async fn submitted_native_claims(
        &self,
    ) -> anyhow::Result<Vec<(i64, String, String, String)>> {
        let rows = sqlx::query(
            "SELECT id, native_tx_hash, recipient, native_amount_wei::text \
             FROM faucet_claim_ledger WHERE native_status = 'submitted' AND native_tx_hash IS NOT NULL",
        )
        .fetch_all(&self.pool)
        .await
        .context("load submitted native transfers for receipt recovery")?;
        rows.iter()
            .map(|row| -> anyhow::Result<(i64, String, String, String)> {
                Ok((
                    row.try_get(0)?,
                    row.try_get(1)?,
                    row.try_get(2)?,
                    row.try_get(3)?,
                ))
            })
            .collect()
    }

    pub(crate) async fn unresolved_claim_details(&self) -> anyhow::Result<Vec<serde_json::Value>> {
        let rows = sqlx::query(
            "SELECT id, recipient, token_amount_wei::text, token_status, token_tx_hash, \
                    native_amount_wei::text, native_status, native_tx_hash, created_at \
             FROM faucet_claim_ledger \
             WHERE token_status IN ('reserved', 'submitted') \
                OR native_status IN ('reserved', 'submitted') \
             ORDER BY created_at, id LIMIT 500",
        )
        .fetch_all(&self.pool)
        .await
        .context("read unresolved faucet claim details")?;
        rows.iter()
            .map(|row| -> anyhow::Result<serde_json::Value> {
                Ok(serde_json::json!({
                    "claim_id": row.try_get::<i64, _>(0)?,
                    "recipient": row.try_get::<String, _>(1)?,
                    "token_amount_wei": row.try_get::<String, _>(2)?,
                    "token_status": row.try_get::<String, _>(3)?,
                    "token_tx_hash": row.try_get::<Option<String>, _>(4)?,
                    "native_amount_wei": row.try_get::<String, _>(5)?,
                    "native_status": row.try_get::<String, _>(6)?,
                    "native_tx_hash": row.try_get::<Option<String>, _>(7)?,
                    "created_at": row.try_get::<DateTime<Utc>, _>(8)?,
                }))
            })
            .collect()
    }

    pub(crate) async fn confirmed_stats(&self) -> anyhow::Result<FaucetStats> {
        let row = sqlx::query(
            "SELECT \
               COUNT(*) FILTER (WHERE token_status = 'confirmed' OR native_status = 'confirmed'), \
               COALESCE(SUM(token_amount_wei) FILTER (WHERE token_status = 'confirmed'), 0)::text, \
               COALESCE(SUM(native_amount_wei) FILTER (WHERE native_status = 'confirmed'), 0)::text, \
               COUNT(DISTINCT recipient) FILTER (WHERE token_status = 'confirmed' OR native_status = 'confirmed'), \
               MAX(GREATEST(token_confirmed_at, native_confirmed_at)) \
                 FILTER (WHERE token_status = 'confirmed' OR native_status = 'confirmed'), \
               COUNT(*) FILTER (WHERE token_status IN ('reserved', 'submitted') OR native_status IN ('reserved', 'submitted')) \
             FROM faucet_claim_ledger",
        )
        .fetch_one(&self.pool)
        .await
        .context("read durable confirmed faucet statistics")?;
        let token_distributed =
            parse_wei_text(&row.try_get::<String, _>(1)?, "confirmed tCREG total")?;
        let native_distributed =
            parse_wei_text(&row.try_get::<String, _>(2)?, "confirmed native total")?;
        let last_drip = row.try_get::<Option<DateTime<Utc>>, _>(4)?;
        Ok(FaucetStats {
            total_drips: row.try_get::<i64, _>(0)?.max(0) as u64,
            total_distributed: token_distributed,
            total_native_distributed: native_distributed,
            unique_addresses: row.try_get::<i64, _>(3)?.max(0) as usize,
            last_drip,
            unresolved_claims: row.try_get::<i64, _>(5)?.max(0) as u64,
        })
    }

    pub(crate) async fn address_count(&self) -> usize {
        match sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM faucet_rate_limits WHERE key LIKE 'addr:%'",
        )
        .fetch_one(&self.pool)
        .await
        {
            Ok(count) => count.max(0) as usize,
            Err(err) => {
                warn!("Could not read faucet address count: {}", err);
                0
            }
        }
    }

    /// `(claim id, is_token, status, journaled hash)` for every unresolved side.
    pub(crate) async fn unresolved_transfer_sides(
        &self,
    ) -> anyhow::Result<Vec<(i64, bool, String, Option<String>)>> {
        let rows = sqlx::query(
            "SELECT id, token_status, token_tx_hash, native_status, native_tx_hash \
             FROM faucet_claim_ledger \
             WHERE token_status IN ('reserved', 'submitted') \
                OR native_status IN ('reserved', 'submitted') \
             ORDER BY id LIMIT 1000",
        )
        .fetch_all(&self.pool)
        .await
        .context("load unresolved faucet transfers")?;
        let mut sides = Vec::new();
        for row in &rows {
            let id: i64 = row.try_get(0)?;
            for (is_token, status_index, hash_index) in [(true, 1, 2), (false, 3, 4)] {
                let status: String = row.try_get(status_index)?;
                if matches!(status.as_str(), "reserved" | "submitted") {
                    sides.push((id, is_token, status, row.try_get(hash_index)?));
                }
            }
        }
        Ok(sides)
    }

    pub(crate) async fn check_ready(&self) -> anyhow::Result<()> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .context("durable faucet cooldown database is unavailable")?;
        Ok(())
    }
}
