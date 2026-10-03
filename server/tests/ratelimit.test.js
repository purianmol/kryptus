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
  it('allows requests under a limit', async () => {
    // A handful of register calls are all under the auth limiter.
    let lastStatus = 0;
    for (let i = 0; i < 3; i++) {
      const res = await request(app)
        .post('/api/auth/register')
        .send({ username: `underlimit${i}_${Date.now()}`, password: 'Password123!' });
      lastStatus = res.statusCode;
    }
    expect(lastStatus).toBe(201);
  });

  it('rejects backup fetches beyond the backup limiter (20/15min)', async () => {
    // backupLimiter (not raised in tests): 20 fetches / 15 min / (IP,userId).
    // A device with no backup returns 404 — the limiter still counts the request.
    const reg = await request(app).post('/api/auth/register').send({
      username: `rluser_${Date.now()}`,
      password: 'Password123!',
    });
    expect(reg.statusCode).toBe(201);

    let saw429 = false;
    for (let i = 0; i < 25; i++) {
      const res = await request(app)
        .get('/api/v1/keys/backup')
        .set('Authorization', `Bearer ${reg.body.accessToken}`);
      if (res.statusCode === 429) {
        saw429 = true;
        break;
      }
    }
    expect(saw429).toBe(true);
  });
});
