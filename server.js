'use strict';
/**
 * Entry point: starts the Notes API on PORT (default 3000).
 * The database file `notes.db` is created next to this file on first run.
 *
 * Set JWT_SECRET in the environment for production. The built-in default
 * is for local development only — never use it with real user data.
 */
const { createApp } = require('./app');

const PORT = Number(process.env.PORT || 3000);
const { app, db } = createApp();

const server = app.listen(PORT, () => {
  console.log(`Notes API listening on http://localhost:${PORT}`);
  if (!process.env.JWT_SECRET) {
    console.log('Warning: JWT_SECRET is not set — using the dev-only default secret.');
  }
});

function shutdown() {
  server.close(() => {
    db.close();
    process.exit(0);
  });
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
