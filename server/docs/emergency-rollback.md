# Emergency Rollback — Kryptus (Phase 6 §8.2)

**Goal:** a documented, low-risk rollback if the multi-device rollout (USE_DEVICE_BUNDLES) causes production issues. The design guarantees **no data loss** on rollback because both read paths stay live.

## Quick steps

1. **Flip the feature flag off** (server env):
   ```
   USE_DEVICE_BUNDLES=false
   ```
   Restart the server. Legacy `/api/keys/*` and `/api/messages/*` resume serving legacy reads, and legacy writes continue.

2. **Verify:**
   - `GET /api/health` returns `{ db: "up" }`.
   - A legacy client can fetch history (`/api/messages/history/:peerId`) and sees its rows.
   - New-format rows written during the window remain readable (dual-read merge keeps both).

3. **Do NOT delete data.** The `DeviceBundle`, `LogicalMessage`, and `MessageEnvelope` collections stay in place; they are safe to keep and re-enable later.

## When to use
- The new-format write path shows errors under load.
- Old clients (protoVersion 0) are blocked and can't be upgraded in time.
- Replica-set transactions fail (check `MONGO_URI` is a replica set).

## After rollback
- Re-run `node scripts/migrate-device-bundles.js` once the root cause is fixed (idempotent).
- Flip `USE_DEVICE_BUNDLES=true` again after a stable window.

## Atomicity note
Friendship ops and message persistence use multi-document transactions. A rollback of the *flag* does not require DB transactions — reads/writes are dual-path by design.
