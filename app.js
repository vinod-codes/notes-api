'use strict';
/**
 * Notes API — application factory.
 *
 * A Markdown notes / mini-blog API with JWT authentication.
 * Stack: Node.js + Express + SQLite (built-in `node:sqlite`), bcryptjs for
 * password hashing, jsonwebtoken for auth tokens.
 *
 * Tables:
 *   users     — id, unique username, bcrypt password hash
 *   notes     — id, owner (user_id), title, markdown body, timestamps
 *   note_tags — one row per (note, tag); a separate table so filtering by
 *               tag is an exact match instead of string-matching JSON.
 *
 * Ownership rule (enforced in every notes query): a user can only see,
 * update or delete their OWN notes. Asking for someone else's note behaves
 * exactly like asking for a note that does not exist — 404 — so the API
 * never leaks whether that note exists at all.
 *
 * `createApp()` returns the Express app and the database handle. Tests pass
 * `dbPath: ':memory:'` for a throwaway database.
 */

const express = require('express');
const { DatabaseSync } = require('node:sqlite');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

// Read lazily (per request) so tests can set JWT_SECRET before requiring
// this module, and so a server started with an env var picks it up.
function jwtSecret() {
  return process.env.JWT_SECRET || 'dev-only-secret-change-me';
}

const BCRYPT_ROUNDS = 10;
const TOKEN_TTL = '7d';
const MAX_TITLE_LENGTH = 200;
const MAX_TAGS = 20;
const MAX_TAG_LENGTH = 30;
const MAX_LIMIT = 50;
