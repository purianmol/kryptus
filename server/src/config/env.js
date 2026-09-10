const PLACEHOLDER = 'change_this_to_a_strong_random_secret_in_production';

/**
 * Validate the environment at startup and fail fast if misconfigured.
 * Prevents shipping with a weak/missing/placeholder JWT secret or a
 * non-replica-set Mongo URI in production (transactions require a replica set).
 *
 * @returns {{ jwtSecret: string, jwtSecretPrevious: string|null, jwtExpiry: string, refreshExpiryDays: number }}
 */
function assertEnv() {
  const problems = [];

  const jwtSecret = process.env.JWT_SECRET;
  if (!jwtSecret || jwtSecret.length < 32 || jwtSecret === PLACEHOLDER) {
    problems.push(
      'JWT_SECRET must be a cryptographically random string of at least 32 characters. ' +
        'Generate one with: node -e "console.log(require(\'crypto\').randomBytes(64).toString(\'hex\'))"'
    );
  }

  if (
    process.env.NODE_ENV === 'production' &&
    process.env.MONGO_URI &&
    !process.env.MONGO_URI.includes('mongodb+srv')
  ) {
    problems.push(
      'MONGO_URI should use a replica-set-capable Atlas connection string (mongodb+srv://) in production. ' +
        'Multi-document transactions and the required write concern require a replica set.'
    );
  }

  if (problems.length > 0) {
    console.error(`❌ Invalid environment configuration:\n  - ${problems.join('\n  - ')}`);
    process.exit(1);
  }

  return {
    jwtSecret,
    jwtSecretPrevious: process.env.JWT_SECRET_PREVIOUS || null,
    jwtExpiry: process.env.JWT_EXPIRY || '15m',
    refreshExpiryDays: parseInt(process.env.REFRESH_EXPIRY_DAYS, 10) || 7,
  };
}

module.exports = { assertEnv };
