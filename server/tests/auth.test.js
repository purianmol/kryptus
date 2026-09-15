const request = require('supertest');
const mongoose = require('mongoose');
const { app, server } = require('../src/index');
const { startReplSetMongo, stopMongo, getUri } = require('./setup/mongo');

let mongoServer;

beforeAll(async () => {
  const uri = await startReplSetMongo();

  // The server connects at require-time via src/index.js's connectDB with
  // process.env.MONGO_URI. Point it at the in-memory replica set before the
  // app is imported... but src/index.js is already imported at the top.
  // Instead we reconnect mongoose to the memory server here.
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
  // Clear collections before each test
  const collections = mongoose.connection.collections;
  for (const key in collections) {
    const collection = collections[key];
    await collection.deleteMany();
  }
});

describe('Auth API', () => {
  describe('POST /api/auth/register', () => {
    it('should register a new user successfully', async () => {
      const res = await request(app)
        .post('/api/auth/register')
        .send({
          username: 'testuser',
          password: 'Password123!',
        });

      expect(res.statusCode).toBe(201);
      expect(res.body).toHaveProperty('message', 'Registration successful.');
      expect(res.body).toHaveProperty('accessToken');
      expect(res.body).toHaveProperty('refreshToken');
      expect(res.body.user).toHaveProperty('username', 'testuser');
    });

    it('should return error if username already exists', async () => {
      // Create first user
      await request(app).post('/api/auth/register').send({
        username: 'duplicateuser',
        password: 'Password123!',
      });

      // Try creating again
      const res = await request(app).post('/api/auth/register').send({
        username: 'duplicateuser',
        password: 'Password123!',
      });

      expect(res.statusCode).toBe(409);
      expect(res.body).toHaveProperty('error', 'Username already taken.');
    });
  });

  describe('POST /api/auth/login', () => {
    beforeEach(async () => {
      await request(app).post('/api/auth/register').send({
        username: 'loginuser',
        password: 'Password123!',
      });
    });

    it('should login successfully', async () => {
      const res = await request(app)
        .post('/api/auth/login')
        .send({
          username: 'loginuser',
          password: 'Password123!',
        });

      expect(res.statusCode).toBe(200);
      expect(res.body).toHaveProperty('accessToken');
      expect(res.body).toHaveProperty('refreshToken');
      expect(res.body.user).toHaveProperty('username', 'loginuser');
    });

    it('should fail with incorrect password', async () => {
      const res = await request(app)
        .post('/api/auth/login')
        .send({
          username: 'loginuser',
          password: 'WrongPassword!',
        });

      expect(res.statusCode).toBe(401);
      expect(res.body).toHaveProperty('error', 'Invalid credentials.');
    });
  });

  describe('POST /api/auth/refresh — rotation & reuse detection', () => {
    let tokens;

    beforeEach(async () => {
      const reg = await request(app).post('/api/auth/register').send({
        username: 'refreshuser',
        password: 'Password123!',
      });
      tokens = reg.body;
    });

    it('rotates the refresh token on each refresh', async () => {
      const res1 = await request(app).post('/api/auth/refresh').send({
        refreshToken: tokens.refreshToken,
      });
      expect(res1.statusCode).toBe(200);
      expect(res1.body).toHaveProperty('refreshToken');
      expect(res1.body.refreshToken).not.toBe(tokens.refreshToken);

      // The new token must work; the old one must be rejected.
      const res2 = await request(app).post('/api/auth/refresh').send({
        refreshToken: res1.body.refreshToken,
      });
      expect(res2.statusCode).toBe(200);

      // Reusing the very first token → 401 (rotation invalidated it).
      const res3 = await request(app).post('/api/auth/refresh').send({
        refreshToken: tokens.refreshToken,
      });
      expect(res3.statusCode).toBe(401);
    });

    it('revokes all sessions when a rotated token is reused', async () => {
      // Issue a second session for the same user.
      const login = await request(app).post('/api/auth/login').send({
        username: 'refreshuser',
        password: 'Password123!',
      });
      const secondSessionToken = login.body.refreshToken;

      // Rotate the first token once, then reuse the ORIGINAL (already-rotated) token.
      await request(app).post('/api/auth/refresh').send({
        refreshToken: tokens.refreshToken,
      });
      // Reuse triggers theft detection → all sessions revoked.
      await request(app).post('/api/auth/refresh').send({
        refreshToken: tokens.refreshToken,
      });

      // The second session's token must now be rejected too.
      const res = await request(app).post('/api/auth/refresh').send({
        refreshToken: secondSessionToken,
      });
      expect(res.statusCode).toBe(401);
    });
  });

  describe('POST /api/auth/logout', () => {
    it('revokes the session', async () => {
      const reg = await request(app).post('/api/auth/register').send({
        username: 'logoutuser',
        password: 'Password123!',
      });

      const res = await request(app).post('/api/auth/logout').send({
        refreshToken: reg.body.refreshToken,
      });
      expect(res.statusCode).toBe(200);

      // The revoked token must no longer refresh.
      const refreshRes = await request(app).post('/api/auth/refresh').send({
        refreshToken: reg.body.refreshToken,
      });
      expect(refreshRes.statusCode).toBe(401);
    });
  });
});
