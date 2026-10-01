import { useState } from 'react';
import { useAuth } from '../context/AuthContext';
import { useNavigate } from 'react-router-dom';

const MIN_RECOVERY_LENGTH = 12;

/**
 * RecoverySetup — shown immediately after account creation.
 * The account password is for authentication only; this passphrase is the
 * sole key material used to encrypt the device's private-key backup.
 * Layout intentionally mirrors Login/Register (same auth-container/auth-card
 * classes and dimensions).
 */
export default function RecoverySetup() {
  const [passphrase, setPassphrase] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const { completeRecoverySetup, isSameAsAccountPassword } = useAuth();
  const navigate = useNavigate();

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');

    if (passphrase.length < MIN_RECOVERY_LENGTH) {
      setError(`Use at least ${MIN_RECOVERY_LENGTH} characters for your recovery passphrase.`);
      return;
    }
    if (passphrase !== confirm) {
      setError('Recovery passphrases do not match.');
      return;
    }
    if (isSameAsAccountPassword(passphrase)) {
      setError('Your recovery passphrase must be different from your account password.');
      return;
    }

    setLoading(true);
    try {
      await completeRecoverySetup(passphrase);
      navigate('/chat', { replace: true });
    } catch (err) {
      setError(err.message || 'Could not set up encryption keys. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  const strength = !passphrase
    ? { level: 0, text: '', color: '' }
    : passphrase.length < MIN_RECOVERY_LENGTH
      ? { level: 1, text: 'Too short', color: 'var(--accent-red)' }
      : passphrase.length < 20
        ? { level: 2, text: 'Fair', color: 'var(--accent-orange)' }
        : { level: 3, text: 'Strong', color: 'var(--accent-green)' };

  return (
    <div className="auth-container">
      <div className="auth-card">
        <div className="auth-logo">
          <div className="auth-logo-icon">🔑</div>
          <h1>Recovery passphrase</h1>
          <p>Protect your encrypted keys</p>
        </div>

        <p style={{ color: 'var(--text-secondary)', fontSize: '0.88rem', marginBottom: '20px', lineHeight: 1.5 }}>
          Choose a passphrase <strong>different from your account password</strong>. It encrypts
          your private keys on this device before the encrypted backup is uploaded. It is never
          sent to the server, and cannot be recovered or reset by us. Store it somewhere safe.
        </p>

        {error && <div className="auth-error">{error}</div>}

        <form onSubmit={handleSubmit}>
          <div className="form-group">
            <label htmlFor="recovery-passphrase">Recovery passphrase</label>
            <input
              id="recovery-passphrase"
              type="password"
              placeholder={`At least ${MIN_RECOVERY_LENGTH} characters`}
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              autoComplete="new-password"
              required
              minLength={MIN_RECOVERY_LENGTH}
            />
            {passphrase && (
              <div style={{ marginTop: 8, display: 'flex', alignItems: 'center', gap: 8 }}>
                <div style={{ flex: 1, height: 3, background: 'var(--border-color)', borderRadius: 2, overflow: 'hidden' }}>
                  <div style={{
                    width: `${strength.level * 33}%`,
                    height: '100%',
                    background: strength.color,
                    transition: 'width 0.3s ease',
                    borderRadius: 2,
                  }} />
                </div>
                <span style={{ fontSize: '0.75rem', color: strength.color, minWidth: 60 }}>{strength.text}</span>
              </div>
            )}
          </div>

          <div className="form-group">
            <label htmlFor="recovery-confirm">Confirm recovery passphrase</label>
            <input
              id="recovery-confirm"
              type="password"
              placeholder="Repeat your recovery passphrase"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              autoComplete="new-password"
              required
            />
          </div>

          <button
            type="submit"
            className="btn btn-primary"
            disabled={loading || !passphrase || !confirm}
          >
            {loading ? 'Creating encrypted keys...' : 'Finish setup'}
          </button>
        </form>
      </div>
    </div>
  );
}
