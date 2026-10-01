import { useState } from 'react';

/**
 * KeyRestoreModal — shown when the per-device key lifecycle needs user input.
 *
 * Modes (Phase 2):
 *   - 'new_device_join' → this browser is a fresh device: register it + create
 *     an encrypted backup (needs the recovery passphrase).
 *   - 'restore_backup'  → the device (or account) has an encrypted backup but
 *     keys aren't unlocked this session: enter the recovery passphrase to
 *     decrypt into memory.
 *   - 'device_revoked'  → this device was revoked remotely: inform + offer to
 *     re-register as a fresh device.
 *
 * Props:
 *   mode  — one of the states above
 *   onRegister(passphrase)   — new_device_join → register + create backup
 *   onRestore(passphrase)    — restore_backup → decrypt into memory
 *   onReRegister()           — device_revoked → start a fresh join
 *   isLoading                — true while an operation is in flight
 *   error                    — error string to display
 */
export default function KeyRestoreModal({
  mode,
  onRegister,
  onRestore,
  onReRegister,
  onMigrate,
  isLoading,
  error,
}) {
  const [passphrase, setPassphrase] = useState('');
  const [confirm, setConfirm] = useState('');

  // ── device_revoked: this device can no longer decrypt. ──
  if (mode === 'device_revoked') {
    return (
      <div className="modal-overlay">
        <div className="modal-content" style={{ maxWidth: 420 }}>
          <div style={{ fontSize: '2.5rem', marginBottom: '0.5rem' }}>⛔</div>
          <h3 style={{ marginBottom: '0.5rem' }}>This device was revoked</h3>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.92rem', marginBottom: '1.25rem' }}>
            This browser's device was revoked from another session. You can register it
            again as a fresh device — past history remains readable after you restore
            your keys from the encrypted backup on your other device.
          </p>
          <button
            type="button"
            className="btn btn-primary"
            style={{ width: '100%' }}
            onClick={onReRegister}
            disabled={isLoading}
          >
            Register this device again
          </button>
          {error && (
            <div style={{ color: 'var(--accent-red, #ff5555)', fontSize: '0.88rem', marginTop: '0.75rem' }}>
              {error}
            </div>
          )}
        </div>
      </div>
    );
  }

  // ── migrate_passphrase: legacy backup unlocked, choose a NEW passphrase. ──
  if (mode === 'migrate_passphrase') {
    const tooShort = passphrase.length > 0 && passphrase.length < 12;
    const mismatch = confirm.length > 0 && passphrase !== confirm;
    return (
      <div className="modal-overlay">
        <div className="modal-content" style={{ maxWidth: 440 }}>
          <div style={{ fontSize: '2.5rem', marginBottom: '0.5rem' }}>🔐</div>
          <h3 style={{ marginBottom: '0.5rem' }}>Create a separate recovery passphrase</h3>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.92rem', marginBottom: '1.25rem' }}>
            Your existing backup was encrypted with the old account password. Your keys were
            decrypted locally and are unchanged. Choose a <strong>new passphrase, different from
            your account password</strong>, to re-encrypt this same vault. The old backup is kept
            until the new one is stored and verified.
          </p>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (passphrase.length >= 12 && passphrase === confirm) onMigrate(passphrase);
            }}
            style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}
          >
            <div className="input-group" style={{ marginBottom: 0 }}>
              <label className="input-label" htmlFor="migrate-passphrase">New recovery passphrase</label>
              <input
                id="migrate-passphrase"
                type="password"
                className="input-field"
                placeholder="At least 12 characters"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                autoFocus
                disabled={isLoading}
              />
            </div>
            <div className="input-group" style={{ marginBottom: 0 }}>
              <label className="input-label" htmlFor="migrate-confirm">Confirm new passphrase</label>
              <input
                id="migrate-confirm"
                type="password"
                className="input-field"
                placeholder="Repeat new passphrase"
                value={confirm}
                onChange={(e) => setConfirm(e.target.value)}
                disabled={isLoading}
              />
            </div>
            {tooShort && <div style={{ color: 'var(--accent-orange)', fontSize: '0.85rem' }}>Use at least 12 characters.</div>}
            {mismatch && <div style={{ color: 'var(--accent-red)', fontSize: '0.85rem' }}>Passphrases do not match.</div>}
            {error && (
              <div style={{ color: 'var(--accent-red)', fontSize: '0.88rem' }}>{error}</div>
            )}
            <button
              type="submit"
              className="btn btn-primary"
              disabled={isLoading || passphrase.length < 12 || passphrase !== confirm}
            >
              {isLoading ? 'Migrating…' : 'Encrypt with new passphrase'}
            </button>
          </form>
        </div>
      </div>
    );
  }

  // ── restore_backup: backup exists, enter recovery passphrase to unlock. ──
  if (mode === 'restore_backup') {
    return (
      <div className="modal-overlay">
        <div className="modal-content" style={{ maxWidth: 420 }}>
          <div style={{ fontSize: '2.5rem', marginBottom: '0.5rem' }}>🔐</div>
          <h3 style={{ marginBottom: '0.25rem' }}>Unlock your encryption keys</h3>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.92rem', marginBottom: '1.25rem' }}>
            Enter your recovery passphrase to decrypt your device keys into this browser's
            memory. For older accounts, enter the original password that encrypted your backup —
            you will then be asked to choose a separate recovery passphrase. Your passphrase is
            never sent to the server, and your keys are never stored on this device.
          </p>

          <form onSubmit={(e) => { e.preventDefault(); if (passphrase.trim()) onRestore(passphrase); }}
            style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
            <div className="input-group" style={{ marginBottom: 0 }}>
              <label className="input-label" htmlFor="restore-passphrase">Recovery passphrase</label>
              <input
                id="restore-passphrase"
                type="password"
                className="input-field"
                placeholder="Enter your recovery passphrase"
                value={passphrase}
                onChange={(e) => setPassphrase(e.target.value)}
                autoFocus
                disabled={isLoading}
              />
            </div>

            {error && (
              <div style={{
                color: 'var(--accent-red, #ff5555)',
                fontSize: '0.88rem',
                background: 'rgba(255,85,85,0.1)',
                borderRadius: '8px',
                padding: '0.6rem 0.75rem',
              }}>
                {error}
              </div>
            )}

            <button
              type="submit"
              className="btn btn-primary"
              disabled={isLoading || !passphrase.trim()}
              style={{ marginTop: '0.25rem' }}
            >
              {isLoading ? 'Unlocking…' : 'Unlock keys'}
            </button>
          </form>
        </div>
      </div>
    );
  }

  // ── new_device_join (default): fresh device — register + create backup. ──
  return (
    <div className="modal-overlay">
      <div className="modal-content" style={{ maxWidth: 420 }}>
        <div style={{ fontSize: '2.5rem', marginBottom: '0.5rem' }}>🔑</div>
        <h3 style={{ marginBottom: '0.5rem' }}>Set up this device</h3>
        <p style={{ color: 'var(--text-secondary)', fontSize: '0.92rem', marginBottom: '1.25rem' }}>
          This browser doesn't have encryption keys yet. Choose a recovery passphrase — it
          protects your encrypted key backup on the server so you can recover on any device.
          Store it somewhere safe; without it, a lost device's keys cannot be recovered.
        </p>

        <form onSubmit={(e) => { e.preventDefault(); if (passphrase.trim()) onRegister(passphrase); }}
          style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
          <div className="input-group" style={{ marginBottom: 0 }}>
            <label className="input-label" htmlFor="new-passphrase">Recovery passphrase</label>
            <input
              id="new-passphrase"
              type="password"
              className="input-field"
              placeholder="Choose a recovery passphrase"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              autoFocus
              disabled={isLoading}
            />
          </div>

          {error && (
            <div style={{
              color: 'var(--accent-red, #ff5555)',
              fontSize: '0.88rem',
              background: 'rgba(255,85,85,0.1)',
              borderRadius: '8px',
              padding: '0.6rem 0.75rem',
            }}>
              {error}
            </div>
          )}

          <button
            type="submit"
            className="btn btn-primary"
            disabled={isLoading || !passphrase.trim()}
            style={{ marginTop: '0.25rem' }}
          >
            {isLoading ? 'Setting up…' : 'Set up device'}
          </button>
        </form>
      </div>
    </div>
  );
}
