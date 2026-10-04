const mongoose = require('mongoose');
const PublicKeyBundle = require('../src/models/PublicKeyBundle');
const DeviceBundle = require('../src/models/DeviceBundle');
const Message = require('../src/models/Message');
const LogicalMessage = require('../src/models/LogicalMessage');
const MessageEnvelope = require('../src/models/MessageEnvelope');
const User = require('../src/models/User');
const { migrateBundles, migrateMessages } = require('../scripts/migrate-device-bundles');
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
});

beforeEach(async () => {
  const collections = mongoose.connection.collections;
  for (const key in collections) {
    const collection = collections[key];
    await collection.deleteMany();
  }
});

const KEY_32 = Buffer.alloc(32, 1).toString('base64');
const SIG_64 = Buffer.alloc(64, 2).toString('base64');

async function seedLegacy() {
  const request = require('supertest');
  const { app } = require('../src/index');
  const aDevice = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  const bDevice = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
  const aliceReg = await request(app).post('/api/auth/register').send({
    username: 'alice',
    password: 'Password123!',
    deviceId: aDevice,
  });
  const bobReg = await request(app).post('/api/auth/register').send({
    username: 'bob',
    password: 'Password123!',
    deviceId: bDevice,
  });
  const alice = { _id: aliceReg.body.user._id, token: aliceReg.body.accessToken };
  const bob = { _id: bobReg.body.user._id, token: bobReg.body.accessToken };

  // Register the JWT-bound devices so device-scoped history resolves them.
  const KEY_32 = Buffer.alloc(32, 1).toString('base64');
  const SIG_64 = Buffer.alloc(64, 2).toString('base64');
  await request(app).post('/api/v1/devices').set('Authorization', `Bearer ${aliceReg.body.accessToken}`).send({
    deviceId: aDevice, identityKey: KEY_32, signingKey: KEY_32,
    signedPreKey: { keyId: 1, publicKey: KEY_32, signature: SIG_64 },
    oneTimePreKeys: [{ keyId: 1, publicKey: KEY_32 }],
  });
  await request(app).post('/api/v1/devices').set('Authorization', `Bearer ${bobReg.body.accessToken}`).send({
    deviceId: bDevice, identityKey: KEY_32, signingKey: KEY_32,
    signedPreKey: { keyId: 1, publicKey: KEY_32, signature: SIG_64 },
    oneTimePreKeys: [{ keyId: 1, publicKey: KEY_32 }],
  });

  const aliceBundle = await PublicKeyBundle.create({
    userId: alice._id,
    identityKey: Buffer.alloc(32, 7).toString('base64'),
    signingKey: Buffer.alloc(32, 7).toString('base64'),
    signedPreKey: { keyId: 1, publicKey: KEY_32, signature: SIG_64 },
    oneTimePreKeys: [{ keyId: 1, publicKey: KEY_32 }, { keyId: 2, publicKey: KEY_32 }],
    encryptedPrivateKeyBackup: {
      ciphertext: Buffer.alloc(16, 3).toString('base64'),
      iv: Buffer.alloc(12, 4).toString('base64'),
      salt: Buffer.alloc(16, 5).toString('base64'),
    },
  });

  const bobBundle = await PublicKeyBundle.create({
    userId: bob._id,
    identityKey: Buffer.alloc(32, 8).toString('base64'),
    signingKey: Buffer.alloc(32, 8).toString('base64'),
    signedPreKey: { keyId: 1, publicKey: KEY_32, signature: SIG_64 },
    oneTimePreKeys: [],
  });

  const m1 = await Message.create({
    messageId: '11111111-1111-4111-8111-111111111111',
    senderId: alice._id,
    recipientId: bob._id,
    ciphertext: 'ct1',
    iv: 'iv1',
    status: 'QUEUED',
    createdAt: new Date('2026-01-01T00:00:00Z'),
  });
  const m2 = await Message.create({
    messageId: '22222222-2222-4222-8222-222222222222',
    senderId: alice._id,
    recipientId: bob._id,
    ciphertext: 'ct2',
    iv: 'iv2',
    status: 'DELIVERED',
    createdAt: new Date('2026-01-02T00:00:00Z'),
  });

  return { alice, bob, aliceBundle, bobBundle, m1, m2 };
}

describe('Phase 3 migration — backfill to per-device format', () => {
  it('migrates bundles and messages, idempotently', async () => {
    await seedLegacy();

    await migrateBundles();
    await migrateMessages();

    // Bundles
    const devices = await DeviceBundle.find({ legacy: true }).lean();
    expect(devices).toHaveLength(2);
    const aliceDev = devices.find((d) => String(d.userId) === String(devices[0].userId));
    expect(aliceDev.deviceId).toMatch(/^legacy-/);
    expect(aliceDev.oneTimePreKeys.length).toBe(2);
    expect(aliceDev.encryptedPrivateKeyBackup.ciphertext).toBeTruthy();

    // Messages: one LogicalMessage + one Envelope each, seq ordered by createdAt
    const logical = await LogicalMessage.find().sort({ seq: 1 }).lean();
    expect(logical).toHaveLength(2);
    expect(logical[0].seq).toBe(1);
    expect(logical[1].seq).toBe(2);
    expect(logical[0]._id).toBe('11111111-1111-4111-8111-111111111111');
    expect(logical[0].conversationId).toContain(':');

    const env = await MessageEnvelope.find().lean();
    expect(env).toHaveLength(2);
    expect(env[0].kdfVersion).toBe(0);
    expect(env[0].ciphertext).toBe('ct1');
    expect(env[0].status).toBe('QUEUED');
    expect(env[1].status).toBe('DELIVERED');
    expect(env[0].senderDeviceId).toMatch(/^legacy-/);

    // Idempotency: re-run is a no-op.
    await migrateBundles();
    await migrateMessages();
    expect(await DeviceBundle.countDocuments({ legacy: true })).toBe(2);
    expect(await LogicalMessage.countDocuments()).toBe(2);
    expect(await MessageEnvelope.countDocuments()).toBe(2);
  });

  it('dual-read history merges legacy rows with new rows (flag on)', async () => {
    const { alice, bob } = await seedLegacy();

    // Simulate a post-migration new message (new format only).
    await LogicalMessage.create({
      _id: '33333333-3333-4333-8333-333333333333',
      conversationId: `${String(alice._id)}:${String(bob._id)}`.split(':').sort().join(':'),
      senderId: alice._id,
      recipientId: bob._id,
      seq: 999, // distinct high seq so ordering is deterministic
      createdAt: new Date('2026-02-01T00:00:00Z'),
    });
    await MessageEnvelope.create({
      _id: '33333333-3333-4333-8333-333333333333:legacy',
      messageId: '33333333-3333-4333-8333-333333333333',
      conversationId: `${String(alice._id)}:${String(bob._id)}`.split(':').sort().join(':'),
      senderId: alice._id,
      recipientId: bob._id,
      senderDeviceId: 'legacy',
      ciphertext: 'ct-new',
      iv: 'iv-new',
      kdfVersion: 0,
      status: 'QUEUED',
    });

    // Not migrated (legacy rows stay in legacy collection).
    await Message.create({
      messageId: '44444444-4444-4444-8444-444444444444',
      senderId: alice._id,
      recipientId: bob._id,
      ciphertext: 'ct-legacy-unmigrated',
      iv: 'iv4',
      status: 'QUEUED',
    });

    const request = require('supertest');
    const { app } = require('../src/index');

    // Enable dual-read for the request scope.
    const prev = process.env.USE_DEVICE_BUNDLES;
    process.env.USE_DEVICE_BUNDLES = 'true';
    try {
      const history = await request(app)
        .get(`/api/messages/history/${bob._id}`)
        .set('Authorization', `Bearer ${alice.token}`);

      expect(history.statusCode).toBe(200);
      // Unmigrated legacy row must appear alongside new rows (dedup: only 3 unique ids).
      const ids = history.body.messages.map((m) => m.messageId);
      expect(ids).toContain('44444444-4444-4444-8444-444444444444');
      expect(ids).toContain('33333333-3333-4333-8333-333333333333');
      // kdfVersion 0 on legacy-derived rows.
      const legacyRow = history.body.messages.find((m) => m.messageId === '44444444-4444-4444-8444-444444444444');
      expect(legacyRow.kdfVersion).toBe(0);
      expect(legacyRow.senderDeviceId).toBe('legacy');
    } finally {
      if (prev === undefined) delete process.env.USE_DEVICE_BUNDLES;
      else process.env.USE_DEVICE_BUNDLES = prev;
    }
  });

  it('dual-read history excludes migrated legacy rows (dedup by messageId)', async () => {
    const { alice, bob } = await seedLegacy();
    await migrateBundles();
    await migrateMessages();

    const request = require('supertest');
    const { app } = require('../src/index');

    const prev = process.env.USE_DEVICE_BUNDLES;
    process.env.USE_DEVICE_BUNDLES = 'true';
    try {
      const history = await request(app)
        .get(`/api/messages/history/${bob._id}`)
        .set('Authorization', `Bearer ${alice.token}`);

      // Migrated messages appear exactly once (deduped against legacy copy).
      const ids = history.body.messages.map((m) => m.messageId);
      expect(ids).toContain('11111111-1111-4111-8111-111111111111');
      const count = ids.filter((id) => id === '11111111-1111-4111-8111-111111111111').length;
      expect(count).toBe(1);
    } finally {
      if (prev === undefined) delete process.env.USE_DEVICE_BUNDLES;
      else process.env.USE_DEVICE_BUNDLES = prev;
    }
  });
});
