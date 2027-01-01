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

// Fail closed: without JWT_SECRET the server refuses to start, because a
// built-in default secret is printed in this public repo and anyone could
// forge tokens with it. The only exception is an explicitly local run
// (NODE_ENV=development or test), which gets a loud warning and a
// dev-only secret that must never protect real user data.
const DEV_ONLY_SECRET = 'dev-only-secret-change-me';
let warnedAboutDevSecret = false;

function jwtSecret() {
  const secret = process.env.JWT_SECRET;
  if (secret) return secret;
  if (process.env.NODE_ENV === 'development' || process.env.NODE_ENV === 'test') {
    if (!warnedAboutDevSecret) {
      warnedAboutDevSecret = true;
      console.warn(
        'WARNING: JWT_SECRET is not set — using the dev-only default secret. ' +
          'Tokens signed with it can be forged by anyone who has read this code. ' +
          'Set JWT_SECRET to a long random value before using real data.'
      );
    }
    return DEV_ONLY_SECRET;
  }
  console.error(
    'FATAL: JWT_SECRET environment variable is not set. Refusing to start ' +
      'with a forgeable default secret. Set JWT_SECRET to a long random ' +
      'value, or set NODE_ENV=development for a local-only run.'
  );
  process.exit(1);
}

const BCRYPT_ROUNDS = 10;
// Compared against when the username does not exist, so login takes the
// same bcrypt time either way and cannot be used to probe which
// usernames are registered (a timing oracle).
const DUMMY_HASH = bcrypt.hashSync('not-a-real-password', BCRYPT_ROUNDS);
// Login throttling: at most this many failed attempts per IP + username
// inside the window; further attempts get 429 until the window passes.
const LOGIN_MAX_FAILURES = 10;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const TOKEN_TTL = '7d';
const MAX_TITLE_LENGTH = 200;
const MAX_TAGS = 20;
const MAX_TAG_LENGTH = 30;
const MAX_LIMIT = 50;
// bcrypt only uses the first 72 bytes of a password; anything longer is
// silently truncated, so two different long passwords sharing a 72-byte
// prefix would both log in. Reject over-long passwords at registration
// instead of pretending the extra characters add security.
const MAX_PASSWORD_BYTES = 72;

function createDatabase(dbPath) {
  const db = new DatabaseSync(dbPath);
  // SQLite does not enforce foreign keys unless asked, per connection.
  // Without this pragma the REFERENCES clauses below are documentation
  // only: ON DELETE CASCADE would never fire and a note could point at
  // a user that does not exist.
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id            INTEGER PRIMARY KEY AUTOINCREMENT,
      username      TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      created_at    TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS notes (
      id         INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id    INTEGER NOT NULL REFERENCES users(id),
      title      TEXT NOT NULL,
      body       TEXT NOT NULL DEFAULT '',
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE TABLE IF NOT EXISTS note_tags (
      note_id INTEGER NOT NULL REFERENCES notes(id) ON DELETE CASCADE,
      tag     TEXT NOT NULL,
      PRIMARY KEY (note_id, tag)
    );
    CREATE INDEX IF NOT EXISTS idx_notes_user ON notes(user_id);
    CREATE INDEX IF NOT EXISTS idx_tags_tag ON note_tags(tag);
  `);
  return db;
}

/** Escape %, _ and \ so a search string cannot act as a LIKE wildcard. */
function escapeLike(value) {
  return value.replace(/\\/g, '\\\\').replace(/%/g, '\\%').replace(/_/g, '\\_');
}

/** Validate the tags field: an array of short non-empty strings. */
function validTags(tags) {
  return (
    Array.isArray(tags) &&
    tags.length <= MAX_TAGS &&
    // Length is checked on the trimmed tag that will be stored, so a
    // pasted tag with stray spaces is not rejected for its padding.
    tags.every((t) => typeof t === 'string' && t.trim().length > 0 && t.trim().length <= MAX_TAG_LENGTH)
  );
}

function createApp({ dbPath = 'notes.db' } = {}) {
  // Resolve the JWT secret now so a missing secret fails at startup,
  // before the server accepts any request (see jwtSecret above).
  const secret = jwtSecret();
  const db = createDatabase(dbPath);
  const app = express();

  app.use(express.json());

  // --- Helpers -----------------------------------------------------------

  /** Load one note (with its tags) only if it belongs to `userId`. */
  function findOwnNote(noteId, userId) {
    const note = db
      .prepare('SELECT id, user_id, title, body, created_at, updated_at FROM notes WHERE id = ? AND user_id = ?')
      .get(noteId, userId);
    if (!note) return null;
    note.tags = db
      .prepare('SELECT tag FROM note_tags WHERE note_id = ? ORDER BY tag')
      .all(note.id)
      .map((row) => row.tag);
    return note;
  }

  /** Replace a note's tags. Caller wraps this in a transaction if needed. */
  function setTags(noteId, tags) {
    db.prepare('DELETE FROM note_tags WHERE note_id = ?').run(noteId);
    const insert = db.prepare('INSERT INTO note_tags (note_id, tag) VALUES (?, ?)');
    // De-duplicate case-insensitively (keeping the first spelling):
    // the tag filter ignores letter case, so "Work" and "work" are the
    // same tag and must not both be stored and listed.
    const seen = new Set();
    for (const raw of tags) {
      const tag = raw.trim();
      const key = tag.toLowerCase();
      if (seen.has(key)) continue;
      seen.add(key);
      insert.run(noteId, tag);
    }
  }

  /** Shape of a note as returned by the API. */
  const noteView = (note) => ({
    id: note.id,
    title: note.title,
    body: note.body,
    tags: note.tags,
    createdAt: note.created_at,
    updatedAt: note.updated_at,
  });

  // --- Auth --------------------------------------------------------------

  // Failed-login counters, keyed by `${ip}|${username}`. In memory only:
  // restarting the server resets them, which is fine for a single-process
  // demo API (a shared store would be the next step for multiple servers).
  const loginFailures = new Map(); // key -> { count, windowStart }

  function loginKey(req, username) {
    return `${req.ip || 'unknown'}|${username}`;
  }

  /** Seconds until `key` may try again, or 0 if it is not throttled. */
  function loginRetryAfter(key) {
    const entry = loginFailures.get(key);
    if (!entry) return 0;
    const elapsed = Date.now() - entry.windowStart;
    if (elapsed >= LOGIN_WINDOW_MS) {
      loginFailures.delete(key); // window passed; forget the old failures
      return 0;
    }
    if (entry.count < LOGIN_MAX_FAILURES) return 0;
    return Math.ceil((LOGIN_WINDOW_MS - elapsed) / 1000);
  }

  function recordLoginFailure(key) {
    // Opportunistic cleanup so the map cannot grow without bound.
    if (loginFailures.size > 1000) {
      const now = Date.now();
      for (const [k, e] of loginFailures) {
        if (now - e.windowStart >= LOGIN_WINDOW_MS) loginFailures.delete(k);
      }
    }
    const entry = loginFailures.get(key);
    if (!entry || Date.now() - entry.windowStart >= LOGIN_WINDOW_MS) {
      loginFailures.set(key, { count: 1, windowStart: Date.now() });
    } else {
      entry.count += 1;
    }
  }

  /**
   * Auth middleware for every /api/notes route. Expects
   * `Authorization: Bearer <token>`. Missing, malformed or expired token
   * -> 401. On success `req.user = { id, username }`.
   */
  function requireAuth(req, res, next) {
    const header = req.get('authorization') || '';
    // HTTP auth schemes are case-insensitive, so "bearer <token>" from a
    // client is the same scheme as "Bearer <token>"; extra spaces
    // between the scheme and the token are tolerated too.
    const match = /^Bearer\s+(\S+)$/i.exec(header.trim());
    const token = match ? match[1] : null;
    if (!token) return res.status(401).json({ error: 'Missing Authorization header. Send "Bearer <token>".' });
    try {
      const payload = jwt.verify(token, secret);
      req.user = { id: payload.userId, username: payload.username };
      next();
    } catch {
      return res.status(401).json({ error: 'Invalid or expired token.' });
    }
  }

  function issueToken(user) {
    return jwt.sign({ userId: user.id, username: user.username }, secret, { expiresIn: TOKEN_TTL });
  }

  /** POST /api/auth/register — { username, password } -> 201 { id, username }. */
  app.post('/api/auth/register', (req, res) => {
    const { username, password } = req.body ?? {};
    // Length is checked on the trimmed name that will actually be stored,
    // so stray spaces around a pasted username do not push a valid
    // 30-character name over the limit (login already trims).
    if (typeof username !== 'string' || username.trim().length < 3 || username.trim().length > 30) {
      return res.status(400).json({ error: 'Username must be 3-30 characters.' });
    }
    if (typeof password !== 'string' || password.length < 6) {
      return res.status(400).json({ error: 'Password must be at least 6 characters.' });
    }
    if (Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_BYTES) {
      return res.status(400).json({ error: 'Password must be at most 72 bytes (bcrypt limit).' });
    }
    // Usernames are case-insensitive: store and look them up lowercased,
    // so "Alice" and "alice" are the same account.
    const cleanName = username.trim().toLowerCase();
    // bcryptjs hashes the password with a random salt; the plain password
    // is never stored. `hashSync` with 10 rounds is the standard default.
    const hash = bcrypt.hashSync(password, BCRYPT_ROUNDS);
    try {
      const result = db
        .prepare('INSERT INTO users (username, password_hash) VALUES (?, ?)')
        .run(cleanName, hash);
      return res.status(201).json({ id: Number(result.lastInsertRowid), username: cleanName });
    } catch (err) {
      if (err.code === 'ERR_SQLITE_ERROR' && String(err.message).includes('UNIQUE')) {
        return res.status(409).json({ error: `Username "${cleanName}" is already taken.` });
      }
      throw err;
    }
  });

  /** POST /api/auth/login — { username, password } -> 200 { token }. */
  app.post('/api/auth/login', (req, res) => {
    const { username, password } = req.body ?? {};
    if (typeof username !== 'string' || typeof password !== 'string') {
      return res.status(400).json({ error: 'Username and password are required.' });
    }
    const cleanName = username.trim().toLowerCase();
    const key = loginKey(req, cleanName);
    const retryAfter = loginRetryAfter(key);
    if (retryAfter > 0) {
      res.set('Retry-After', String(retryAfter));
      return res.status(429).json({ error: 'Too many failed login attempts. Please try again later.' });
    }
    const user = db.prepare('SELECT id, username, password_hash FROM users WHERE username = ?').get(cleanName);
    // Always run one bcrypt comparison — against the real hash when the
    // user exists, against DUMMY_HASH when not — so both cases take the
    // same time and return the same generic message. Neither the reply
    // nor its timing reveals whether the username is registered.
    // Registration rejects passwords over 72 bytes, but login must too:
    // bcrypt ignores everything past byte 72, so without this check a
    // 72-byte password plus any extra characters would still log in.
    // The comparison still runs first so timing stays uniform.
    const comparedOk = bcrypt.compareSync(password, user ? user.password_hash : DUMMY_HASH);
    const passwordOk = comparedOk && Buffer.byteLength(password, 'utf8') <= MAX_PASSWORD_BYTES;
    if (!user || !passwordOk) {
      recordLoginFailure(key);
      return res.status(401).json({ error: 'Invalid username or password.' });
    }
    loginFailures.delete(key); // a successful login clears the counter
    return res.json({ token: issueToken(user) });
  });

  // --- Notes (all require auth) ------------------------------------------

  /** POST /api/notes — create a note. 201 with the created note. */
  app.post('/api/notes', requireAuth, (req, res) => {
    const { title, body = '', tags = [] } = req.body ?? {};
    // Title length is checked after trimming (the stored title is
    // trimmed), like usernames: padding must not push a valid title out.
    if (typeof title !== 'string' || title.trim().length === 0 || title.trim().length > MAX_TITLE_LENGTH) {
      return res.status(400).json({ error: 'Title is required, max 200 characters.' });
    }
    if (typeof body !== 'string') {
      return res.status(400).json({ error: 'Body must be a string (markdown).' });
    }
    if (!validTags(tags)) {
      return res.status(400).json({ error: 'Tags must be an array of up to 20 non-empty strings, max 30 characters each.' });
    }
    const result = db
      .prepare('INSERT INTO notes (user_id, title, body) VALUES (?, ?, ?)')
      .run(req.user.id, title.trim(), body);
    const noteId = Number(result.lastInsertRowid);
    setTags(noteId, tags);
    return res.status(201).json(noteView(findOwnNote(noteId, req.user.id)));
  });

  /**
   * GET /api/notes — list the caller's own notes, newest first.
   *   ?q=    substring search across title and body
   *   ?tag=  exact tag match
   *   ?page= & ?limit=  pagination (limit capped at 50)
   * Returns { notes, page, limit, total, totalPages }.
   */
  app.get('/api/notes', requireAuth, (req, res) => {
    const page = Math.max(1, Number.parseInt(req.query.page, 10) || 1);
    const limit = Math.min(MAX_LIMIT, Math.max(1, Number.parseInt(req.query.limit, 10) || 10));
    const offset = (page - 1) * limit;

    const where = ['n.user_id = ?'];
    const params = [req.user.id];

    // Substring search: LIKE with escaped wildcards, case-insensitive for
    // ASCII in SQLite. (A real full-text index — FTS5 — would be the next
    // step if the note collection grew large.)
    if (typeof req.query.q === 'string' && req.query.q.trim() !== '') {
      const pattern = `%${escapeLike(req.query.q.trim())}%`;
      where.push("(n.title LIKE ? ESCAPE '\\' OR n.body LIKE ? ESCAPE '\\')");
      params.push(pattern, pattern);
    }
    // Exact tag match via the note_tags table. Case-insensitive, like
    // the substring search above: a note tagged "Work" is found by
    // ?tag=work instead of silently returning an empty list.
    if (typeof req.query.tag === 'string' && req.query.tag.trim() !== '') {
      where.push('EXISTS (SELECT 1 FROM note_tags t WHERE t.note_id = n.id AND t.tag = ? COLLATE NOCASE)');
      params.push(req.query.tag.trim());
    }

    const total = db
      .prepare(`SELECT COUNT(*) AS n FROM notes n WHERE ${where.join(' AND ')}`)
      .get(...params).n;
    const rows = db
      .prepare(
        `SELECT n.id, n.user_id, n.title, n.body, n.created_at, n.updated_at
         FROM notes n WHERE ${where.join(' AND ')}
         ORDER BY n.id DESC LIMIT ? OFFSET ?`
      )
      .all(...params, limit, offset);
    const notes = rows.map((row) => {
      row.tags = db.prepare('SELECT tag FROM note_tags WHERE note_id = ? ORDER BY tag').all(row.id).map((r) => r.tag);
      return noteView(row);
    });
    res.json({ notes, page, limit, total, totalPages: Math.max(1, Math.ceil(total / limit)) });
  });

  /** GET /api/notes/:id — one note. 404 if missing or owned by someone else. */
  app.get('/api/notes/:id', requireAuth, (req, res) => {
    const note = findOwnNote(req.params.id, req.user.id);
    if (!note) return res.status(404).json({ error: `No note found with id ${req.params.id}.` });
    return res.json(noteView(note));
  });

  /**
   * PUT /api/notes/:id — update title/body/tags (any subset). 404 if the
   * note is not the caller's. `updated_at` is refreshed on every edit.
   */
  app.put('/api/notes/:id', requireAuth, (req, res) => {
    const note = findOwnNote(req.params.id, req.user.id);
    if (!note) return res.status(404).json({ error: `No note found with id ${req.params.id}.` });

    const { title, body, tags } = req.body ?? {};
    // An update with no fields is a client mistake, not an edit: without
    // this check it would still bump updated_at, making the note look
    // freshly edited when nothing changed.
    if (title === undefined && body === undefined && tags === undefined) {
      return res.status(400).json({ error: 'Nothing to update: send title, body and/or tags.' });
    }
    if (title !== undefined && (typeof title !== 'string' || title.trim().length === 0 || title.trim().length > MAX_TITLE_LENGTH)) {
      return res.status(400).json({ error: 'Title must be a non-empty string, max 200 characters.' });
    }
    if (body !== undefined && typeof body !== 'string') {
      return res.status(400).json({ error: 'Body must be a string (markdown).' });
    }
    if (tags !== undefined && !validTags(tags)) {
      return res.status(400).json({ error: 'Tags must be an array of up to 20 non-empty strings, max 30 characters each.' });
    }

    db.prepare(
      `UPDATE notes SET
         title = COALESCE(?, title),
         body = COALESCE(?, body),
         updated_at = datetime('now')
       WHERE id = ?`
    ).run(title !== undefined ? title.trim() : null, body !== undefined ? body : null, note.id);
    if (tags !== undefined) setTags(note.id, tags);
    return res.json(noteView(findOwnNote(note.id, req.user.id)));
  });

  /** DELETE /api/notes/:id — 204 on success, 404 if not the caller's note. */
  app.delete('/api/notes/:id', requireAuth, (req, res) => {
    const note = findOwnNote(req.params.id, req.user.id);
    if (!note) return res.status(404).json({ error: `No note found with id ${req.params.id}.` });
    db.prepare('DELETE FROM note_tags WHERE note_id = ?').run(note.id);
    db.prepare('DELETE FROM notes WHERE id = ?').run(note.id);
    return res.status(204).send();
  });

  // --- Error handling ----------------------------------------------------
  // express.json() rejects malformed JSON; answer with a clean 400.
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err.type === 'entity.parse.failed') {
      return res.status(400).json({ error: 'Invalid JSON in request body.' });
    }
    // express.json() also rejects bodies over its size limit; that is
    // the client's mistake (413), not a server fault (500).
    if (err.type === 'entity.too.large') {
      return res.status(413).json({ error: 'Request body too large.' });
    }
    console.error(err);
    return res.status(500).json({ error: 'Internal server error.' });
  });

  return { app, db };
}

module.exports = { createApp };
