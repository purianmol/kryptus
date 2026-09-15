const request = require('supertest');
const mongoose = require('mongoose');
const PublicKeyBundle = require('../src/models/PublicKeyBundle');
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

async function registerUser(username) {
  const res = await request(app).post('/api/auth/register').send({
    username,
    password: 'Password123!',
  });
  return { user: res.body.user, accessToken: res.body.accessToken };
}

// Valid 32-byte base64 key (44 chars with '=' padding)
const KEY_32 = Buffer.alloc(32, 1).toString('base64');
const SIG_64 = Buffer.alloc(64, 2).toString('base64');

function makeBundle(overrides = {}) {
  return {
    identityKey: KEY_32,
    signedPreKey: { keyId: 1, publicKey: KEY_32, signature: SIG_64 },
    oneTimePreKeys: [{ keyId: 1, publicKey: KEY_32 }, { keyId: 2, publicKey: KEY_32 }],
    ...overrides,
  };
}

describe('Keys API — upload validation & OTP consumption', () => {
  it('accepts a valid key bundle', async () => {
    const u = await registerUser('keyuser');
    const res = await request(app)
      .post('/api/keys/upload')
      .set('Authorization', `Bearer ${u.accessToken}`)
      .send(makeBundle());

    expect(res.statusCode).toBe(200);
    expect(res.body.availableOneTimeKeys).toBe(2);
  });

  it('rejects a missing identityKey', async () => {
    const u = await registerUser('keyuser');
    const res = await request(app)
      .post('/api/keys/upload')
      .set('Authorization', `Bearer ${u.accessToken}`)
      .send(makeBundle({ identityKey: undefined }));

    expect(res.statusCode).toBe(400);
  });

  it('rejects a wrong-length identityKey', async () => {
    const u = await registerUser('keyuser');
    const res = await request(app)
      .post('/api/keys/upload')
      .set('Authorization', `Bearer ${u.accessToken}`)
      .send(makeBundle({ identityKey: Buffer.alloc(16, 1).toString('base64') }));

    expect(res.statusCode).toBe(400);
    expect(res.body.error).toMatch(/32-byte/);
  });

  it('rejects non-base64 public keys', async () => {
    const u = await registerUser('keyuser');
    const res = await request(app)
      .post('/api/keys/upload')
      .set('Authorization', `Bearer ${u.accessToken}`)
      .send(makeBundle({ identityKey: 'not-valid-base64!!!' }));

    expect(res.statusCode).toBe(400);
  });

  it('rejects more than 20 one-time pre-keys', async () => {
    const u = await registerUser('keyuser');
    const manyKeys = Array.from({ length: 21 }, (_, i) => ({ keyId: i + 1, publicKey: KEY_32 }));
    const res = await request(app)
      .post('/api/keys/upload')
      .set('Authorization', `Bearer ${u.accessToken}`)
      .send(makeBundle({ oneTimePreKeys: manyKeys }));

    expect(res.statusCode).toBe(400);
    expect(res.body.error).toMatch(/20/);
  });

  it('rejects duplicate one-time pre-key keyIds', async () => {
    const u = await registerUser('keyuser');
    const res = await request(app)
      .post('/api/keys/upload')
      .set('Authorization', `Bearer ${u.accessToken}`)
      .send(makeBundle({
        oneTimePreKeys: [
          { keyId: 1, publicKey: KEY_32 },
          { keyId: 1, publicKey: KEY_32 },
        ],
      }));

    expect(res.statusCode).toBe(400);
    expect(res.body.error).toMatch(/Duplicate/);
  });

  it('rejects a malformed encryptedPrivateKeyBackup (wrong salt size)', async () => {
    const u = await registerUser('keyuser');
    const res = await request(app)
      .post('/api/keys/upload')
      .set('Authorization', `Bearer ${u.accessToken}`)
      .send(makeBundle({
        encryptedPrivateKeyBackup: {
          ciphertext: Buffer.alloc(16, 3).toString('base64'),
          iv: Buffer.alloc(12, 4).toString('base64'),
          salt: Buffer.alloc(8, 5).toString('base64'), // 8 bytes, must be 16
        },
      }));

    expect(res.statusCode).toBe(400);
    expect(res.body.error).toMatch(/salt must be 16/);
  });

  it('atomically consumes one-time pre-keys on fetch (no reuse)', async () => {
    const u = await registerUser('keyuser');
    await request(app)
      .post('/api/keys/upload')
      .set('Authorization', `Bearer ${u.accessToken}`)
      .send(makeBundle());

    // Two concurrent fetches must yield two DISTINCT one-time pre-keys.
    const [r1, r2] = await Promise.all([
      request(app).get(`/api/keys/${u.user._id}`).set('Authorization', `Bearer ${u.accessToken}`),
      request(app).get(`/api/keys/${u.user._id}`).set('Authorization', `Bearer ${u.accessToken}`),
    ]);

    expect(r1.statusCode).toBe(200);
    expect(r2.statusCode).toBe(200);
    expect(r1.body.oneTimePreKey).not.toBeNull();
    expect(r2.body.oneTimePreKey).not.toBeNull();
    expect(r1.body.oneTimePreKey.keyId).not.toBe(r2.body.oneTimePreKey.keyId);

    // Third fetch: OTPs exhausted → falls back to bundle without OTP.
    const r3 = await request(app).get(`/api/keys/${u.user._id}`).set('Authorization', `Bearer ${u.accessToken}`);
    expect(r3.statusCode).toBe(200);
    expect(r3.body.oneTimePreKey).toBeNull();
  });

  it('stores an encrypted private key backup via PATCH without touching the bundle', async () => {
    const u = await registerUser('keyuser');
    await request(app)
      .post('/api/keys/upload')
      .set('Authorization', `Bearer ${u.accessToken}`)
      .send(makeBundle());

    const backup = {
      ciphertext: Buffer.alloc(16, 3).toString('base64'),
      iv: Buffer.alloc(12, 4).toString('base64'),
      salt: Buffer.alloc(16, 5).toString('base64'),
    };

    const res = await request(app)
      .patch('/api/keys/backup')
      .set('Authorization', `Bearer ${u.accessToken}`)
      .send({ encryptedPrivateKeyBackup: backup });

    expect(res.statusCode).toBe(200);

    const bundle = await PublicKeyBundle.findOne({ userId: u.user._id }).lean();
    expect(bundle.identityKey).toBe(KEY_32); // untouched
    expect(bundle.encryptedPrivateKeyBackup.ciphertext).toBe(backup.ciphertext);
  });
});
