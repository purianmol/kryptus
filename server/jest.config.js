module.exports = {
  testEnvironment: 'node',
  setupFiles: ['./tests/setup-env.js'],
  globalSetup: './tests/global-setup.js',
  globalTeardown: './tests/global-teardown.js',
  testTimeout: 60000,
  // mongodb-memory-server launches mongod on first run; hooks need room.
  openHandlesTimeout: 0,
  verbose: true,
};
