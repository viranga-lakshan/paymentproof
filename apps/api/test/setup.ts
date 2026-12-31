// Runs before each test file is imported: point everything at the test database.
process.env.NODE_ENV = 'test';
process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
process.env.ALLOW_LOCAL_LAB = 'true';
process.env.LAB_ALLOWED_HOSTS = 'localhost,127.0.0.1';
process.env.REQUIRE_MFA_FOR_PRIVILEGED = 'true';
// Disable fire-and-forget assessment execution so tests drive runAssessment()
// explicitly — this makes the start/cancel lifecycle and job-result assertions
// deterministic instead of racing the background run.
process.env.AUTO_RUN_ASSESSMENTS = 'false';
