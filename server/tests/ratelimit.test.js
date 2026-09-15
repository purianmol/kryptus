const request = require('supertest');
const mongoose = require('mongoose');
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

describe('Rate limiting', () => {
  it('allows requests under the key-upload limit', async () => {
    // keyUploadLimiter: 30 req / 15 min, and a fresh store per worker is not
    // guaranteed — so verify the *general* apiLimiter (100/15min) doesn't 429
    // a small number of requests, and that the key-upload limit responds 429
    // when driven over its cap.
    const reg = await request(app).post('/api/auth/register').send({
      username: 'ratelimituser',
      password: 'Password123!',
    });
    expect(reg.statusCode).toBe(201);

    // Fire just over the keyUploadLimiter cap (30) using a minimal bundle.
    const key = Buffer.alloc(32, 1).toString('base64');
    const sig = Buffer.alloc(64, 2).toString('base64');
    const bundle = {
      identityKey: key,
      signedPreKey: { keyId: 1, publicKey: key, signature: sig },
      oneTimePreKeys: [{ keyId: 1, publicKey: key }, { keyId: 2, publicKey: key }],
    };

    let saw429 = false;
    for (let i = 0; i < 35; i++) {
      const res = await request(app)
        .post('/api/keys/upload')
        .set('Authorization', `Bearer ${reg.body.accessToken}`)
        .send(bundle);
      if (res.statusCode === 429) {
        saw429 = true;
        break;
      }
    }
    expect(saw429).toBe(true);
  });
});
