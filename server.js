'use strict';
/**
 * Entry point: starts the Notes API on PORT (default 3000).
 * The database file `notes.db` is created next to this file on first run.
 *
 * JWT_SECRET must be set in the environment: without it the server
 * refuses to start (a built-in default would let anyone forge tokens).
 * Only an explicit NODE_ENV=development or test run falls back to a
 * dev-only secret, with a loud warning — never use that with real data.
 */
const { createApp } = require('./app');

const PORT = Number(process.env.PORT || 3000);
const { app, db } = createApp();

const server = app.listen(PORT, () => {
  console.log(`Notes API listening on http://localhost:${PORT}`);
});

function shutdown() {
  server.close(() => {
    db.close();
    process.exit(0);
  });
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
