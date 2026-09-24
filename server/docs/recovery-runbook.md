# Kryptus — Recovery & Operations Runbook (Phase 6 §8.2)

## Backups / restore

- **MongoDB Atlas:** enable continuous backups or scheduled snapshots in Atlas. A restore drill = spin a temporary cluster from a snapshot, point the server at it (`MONGO_URI`), and verify history endpoints return data.
- **Device keys:** device private keys are MEMORY-ONLY on the client. The only persistent copy is the server-side **encrypted backup** (`DeviceBundle.encryptedPrivateKeyBackup`, Argon2id → AES-GCM). If a user loses every device AND the recovery passphrase, their keys are unrecoverable by design — document this to users at setup.
- **After a DB restore:** devices re-register (`POST /api/v1/devices`). Legacy bundles backfilled by Phase 3 remain decryptable (read-only) via the legacy backup path.

## Failover (replica set)

- Transactions require a replica set (Atlas default). Verify a primary change survives a mid-write:
  ```
  # on the primary
  db.adminCommand({ replSetStepDown: 5, force: true })
  ```
  Then confirm the app continues to serve `/api/health` and send/ack still work.
- `w=majority` is set via the Atlas connection string (`?retryWrites=true&w=majority`).

## Secrets rotation

### JWT secret
1. Set `JWT_SECRET_PREVIOUS=<current>` and `JWT_SECRET=<new 64-hex>` in env, deploy, then remove `JWT_SECRET_PREVIOUS` after access tokens expire.
2. Generate: `node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"`.

### Mongo credentials
- Rotate the Atlas database user password in Atlas; update `MONGO_URI` in Render/Vercel env; the server must restart.

### npm audit gate
- CI runs `npm audit --audit-level=high`; block merges on high-severity findings.

## Kill-switch

- `USE_DEVICE_BUNDLES=false` flips reads back to legacy-only without data loss (see `emergency-rollback.md`).

## Load testing

- See `scripts/load-test.js` (Artillery or a simple k6 script): N concurrent users × M devices, send/receive throughput, reconnect storm, fan-out to many devices, mixed legacy+new history.
