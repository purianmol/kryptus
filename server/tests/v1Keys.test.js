const request = require('supertest');
const mongoose = require('mongoose');
const DeviceBundle = require('../src/models/DeviceBundle');
const { app, server } = require('../src/index');
const { startReplSetMongo, stopMongo } = require('./setup/mongo');

let mongoServer;

beforeAll(async () => {
  const uri = await startReplSetMongo();
  process.env.MONGO_URI = uri;
  await mongoose.disconnect();
  await mongoose.connect(uri, { serverSelectionTimeoutMS: 10000 });
});

afterAll(async () => {
  await mongoose.disconnect();
  await stopMongo();
  server.close();
});

beforeEach(async () => {
  const collections = mongoose.connection.collections;
  for (const key in collections) {
    const collection = collections[key];
    await collection.deleteMany();
  }
});

async function registerUser(username, deviceId) {
  const res = await request(app).post('/api/auth/register').send({
    username,
    password: 'Password123!',
    deviceId,
  });
  return { user: res.body.user, accessToken: res.body.accessToken };
}

const KEY_32 = Buffer.alloc(32, 1).toString('base64');
const SIG_64 = Buffer.alloc(64, 2).toString('base64');
const UUID = () => 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
  const r = (Math.random() * 16) | 0;
  const v = c === 'x' ? r : (r & 0x3) | 0x8;
  return v.toString(16);
});

async function registerDevice(user, overrides = {}) {
  const body = {
    deviceId: UUID(),
    identityKey: KEY_32,
    signingKey: KEY_32,
    signedPreKey: { keyId: 1, publicKey: KEY_32, signature: SIG_64 },
    oneTimePreKeys: [{ keyId: 1, publicKey: KEY_32 }, { keyId: 2, publicKey: KEY_32 }],
    ...overrides,
  };
  await request(app).post('/api/v1/devices').set('Authorization', `Bearer ${user.accessToken}`).send(body);
  return body;
}

async function makeFriends(a, b) {
  await request(app).post(`/api/users/request/${b.user._id}`).set('Authorization', `Bearer ${a.accessToken}`);
  await request(app).post(`/api/users/accept/${a.user._id}`).set('Authorization', `Bearer ${b.accessToken}`);
}

describe('Peer key routes (Phase 1) — /api/v1/keys', () => {
  it('GET /me lists own devices without leaking private keys', async () => {
    const u = await registerUser('meuser', UUID());
    const devA = await registerDevice(u);
    const devB = await registerDevice(u);

    const res = await request(app)
      .get('/api/v1/keys/me')
      .set('Authorization', `Bearer ${u.accessToken}`);

    expect(res.statusCode).toBe(200);
    expect(res.headers['cache-control']).toBe('no-store'); // stale 304s must not pin a device to 'new_device_join'
    expect(res.body.devices).toHaveLength(2);
    const ids = res.body.devices.map((d) => d.deviceId);
    expect(ids).toContain(devA.deviceId);
    expect(ids).toContain(devB.deviceId);
    for (const d of res.body.devices) {
      expect(d).toHaveProperty('identityKey');
      expect(d).toHaveProperty('hasBackup');
      expect(d).not.toHaveProperty('signingKey'); // private-ish; /me exposes identityKey for self-check only
      expect(d).not.toHaveProperty('oneTimePreKeys');
    }
  });

  it('GET /:userId/devices lists a peer unrevoked devices (public keys only)', async () => {
    const alice = await registerUser('alice', UUID());
    const bob = await registerUser('bob', UUID());
    await makeFriends(alice, bob);
    const devB1 = await registerDevice(bob);
    const devB2 = await registerDevice(bob);
    // Revoke one of bob's devices.
    await request(app).delete(`/api/v1/devices/${devB2.deviceId}`).set('Authorization', `Bearer ${bob.accessToken}`);

    const res = await request(app)
      .get(`/api/v1/keys/${bob.user._id}/devices`)
      .set('Authorization', `Bearer ${alice.accessToken}`);

    expect(res.statusCode).toBe(200);
    // The revoked device must not appear; the active one must.
    expect(res.body.devices.every((d) => d.deviceId !== devB2.deviceId)).toBe(true);
    expect(res.body.devices.length).toBe(1);
    expect(res.body.devices[0].deviceId).toBe(devB1.deviceId);
    expect(res.body.devices[0]).toHaveProperty('identityKey');
    expect(res.body.devices[0]).toHaveProperty('signingKey');
    expect(res.body.devices[0]).not.toHaveProperty('signedPreKey');
    expect(res.body.devices[0]).not.toHaveProperty('oneTimePreKeys');
  });

  it('GET /:userId/device/:deviceId atomically consumes ONE distinct OTP per fetch', async () => {
    const alice = await registerUser('alice', UUID());
    const bob = await registerUser('bob', UUID());
    await makeFriends(alice, bob);
    const devB = await registerDevice(bob, {
      oneTimePreKeys: [
        { keyId: 1, publicKey: KEY_32 },
        { keyId: 2, publicKey: KEY_32 },
        { keyId: 3, publicKey: KEY_32 },
      ],
    });

    // Two concurrent fetches must receive DISTINCT one-time pre-keys.
    const [r1, r2] = await Promise.all([
      request(app).get(`/api/v1/keys/${bob.user._id}/device/${devB.deviceId}`).set('Authorization', `Bearer ${alice.accessToken}`),
      request(app).get(`/api/v1/keys/${bob.user._id}/device/${devB.deviceId}`).set('Authorization', `Bearer ${alice.accessToken}`),
    ]);

    expect(r1.statusCode).toBe(200);
    expect(r2.statusCode).toBe(200);
    expect(r1.body.oneTimePreKey).not.toBeNull();
    expect(r2.body.oneTimePreKey).not.toBeNull();
    expect(r1.body.oneTimePreKey.keyId).not.toBe(r2.body.oneTimePreKey.keyId);

    // Third fetch: consumes the last remaining OTP.
    const r3 = await request(app).get(`/api/v1/keys/${bob.user._id}/device/${devB.deviceId}`).set('Authorization', `Bearer ${alice.accessToken}`);
    expect(r3.statusCode).toBe(200);
    expect(r3.body.oneTimePreKey).not.toBeNull();

    // Fourth fetch: OTPs exhausted → bundle without OTP.
    const r4 = await request(app).get(`/api/v1/keys/${bob.user._id}/device/${devB.deviceId}`).set('Authorization', `Bearer ${alice.accessToken}`);
    expect(r4.statusCode).toBe(200);
    expect(r4.body.oneTimePreKey).toBeNull();
    expect(r4.body.identityKey).toBe(devB.identityKey);

    // Exactly 3 OTPs used.
    const stored = await DeviceBundle.findOne({ userId: bob.user._id, deviceId: devB.deviceId }).lean();
    expect(stored.oneTimePreKeys.filter((k) => k.used)).toHaveLength(3);
  });

  it('does not serve a revoked device bundle', async () => {
    const alice = await registerUser('alice', UUID());
    const bob = await registerUser('bob', UUID());
    await makeFriends(alice, bob);
    const devB = await registerDevice(bob);
    await request(app).delete(`/api/v1/devices/${devB.deviceId}`).set('Authorization', `Bearer ${bob.accessToken}`);

    const res = await request(app)
      .get(`/api/v1/keys/${bob.user._id}/device/${devB.deviceId}`)
      .set('Authorization', `Bearer ${alice.accessToken}`);

    expect(res.statusCode).toBe(404);
  });

  it('returns 404 for a missing device', async () => {
    const alice = await registerUser('alice', UUID());
    const bob = await registerUser('bob', UUID());
    await makeFriends(alice, bob);

    const res = await request(app)
      .get(`/api/v1/keys/${bob.user._id}/device/${UUID()}`)
      .set('Authorization', `Bearer ${alice.accessToken}`);

    expect(res.statusCode).toBe(404);
  });

  it('PATCH /backup stores versioned v2 metadata and never stores a passphrase', async () => {
    const u = await registerUser('backupuser', UUID());
    const dev = await registerDevice(u);
    const aad = Buffer.from(`kryptus-backup-v2|${u.user._id}|${dev.deviceId}`).toString('base64');
    const backup = {
      ciphertext: KEY_32,
      iv: Buffer.alloc(12, 3).toString('base64'),
      salt: Buffer.alloc(16, 4).toString('base64'),
      aad,
      version: 2,
      kdf: 'argon2id',
      kdfParams: { t: 3, m: 64 * 1024, p: 2 },
      cipher: 'AES-256-GCM',
    };

    const res = await request(app)
      .patch('/api/v1/keys/backup')
      .set('Authorization', `Bearer ${u.accessToken}`)
      .send({ deviceId: dev.deviceId, encryptedPrivateKeyBackup: backup, passphrase: 'secret-passphrase' });

    expect(res.statusCode).toBe(200);
    const stored = await DeviceBundle.findOne({ userId: u.user._id, deviceId: dev.deviceId }).lean();
    expect(stored.encryptedPrivateKeyBackup.version).toBe(2);
    expect(stored.encryptedPrivateKeyBackup.aad).toBe(aad);
    expect(stored.encryptedPrivateKeyBackup.kdf).toBe('argon2id');
    expect(JSON.stringify(stored)).not.toContain('secret-passphrase');
  });

  it('PATCH /backup rejects a mismatched AAD without changing the stored backup', async () => {
    const u = await registerUser('backupuser2', UUID());
    const dev = await registerDevice(u);
    const before = await DeviceBundle.findOne({ userId: u.user._id, deviceId: dev.deviceId }).lean();
    const wrongAad = Buffer.from(`kryptus-backup-v2|${u.user._id}|${UUID()}`).toString('base64');

    const res = await request(app)
      .patch('/api/v1/keys/backup')
      .set('Authorization', `Bearer ${u.accessToken}`)
      .send({
        deviceId: dev.deviceId,
        encryptedPrivateKeyBackup: {
          ciphertext: KEY_32,
          iv: Buffer.alloc(12, 3).toString('base64'),
          salt: Buffer.alloc(16, 4).toString('base64'),
          aad: wrongAad,
          version: 2,
        },
      });

    expect(res.statusCode).toBe(400);
    const after = await DeviceBundle.findOne({ userId: u.user._id, deviceId: dev.deviceId }).lean();
    expect(after.encryptedPrivateKeyBackup.ciphertext).toBe(before.encryptedPrivateKeyBackup.ciphertext);
  });
});
