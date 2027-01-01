'use strict';
/**
 * Tests for the Notes API — run with `npm test` (node --test).
 *
 * A fresh app with an in-memory SQLite database listens on a random port.
 * JWT_SECRET is set here before the app is required, so tokens are signed
 * with a known test-only secret.
 */
process.env.JWT_SECRET = 'test-only-secret';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../app');

let server;
let baseUrl;

before(async () => {
  const { app, db } = createApp({ dbPath: ':memory:' });
  globalThis.__db = db;
  await new Promise((resolve) => {
    server = app.listen(0, () => {
      baseUrl = `http://127.0.0.1:${server.address().port}`;
      resolve();
    });
  });
});

after(async () => {
  await new Promise((resolve) => server.close(resolve));
  globalThis.__db.close();
});

async function req(path, { method = 'GET', token, body } = {}) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${baseUrl}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let parsed = null;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = null; // e.g. the empty 204 response
  }
  return { status: res.status, body: parsed };
}

/** Register a user and return their login token. */
async function makeUser(username) {
  const reg = await req('/api/auth/register', {
    method: 'POST',
    body: { username, password: 'secret123' },
  });
  assert.equal(reg.status, 201, `register ${username} should succeed`);
  const login = await req('/api/auth/login', {
    method: 'POST',
    body: { username, password: 'secret123' },
  });
  assert.equal(login.status, 200);
  assert.ok(login.body.token, 'login returns a token');
  return login.body.token;
}

test('register + login flow', async () => {
  const reg = await req('/api/auth/register', {
    method: 'POST',
    body: { username: 'alice', password: 'secret123' },
  });
  assert.equal(reg.status, 201);
  assert.equal(reg.body.username, 'alice');
  assert.equal(typeof reg.body.id, 'number');

  // Duplicate username -> 409.
  const dup = await req('/api/auth/register', {
    method: 'POST',
    body: { username: 'alice', password: 'secret123' },
  });
  assert.equal(dup.status, 409);

  // Short password -> 400.
  const short = await req('/api/auth/register', {
    method: 'POST',
    body: { username: 'bob', password: '123' },
  });
  assert.equal(short.status, 400);

  // Correct login works; wrong password -> 401.
  const ok = await req('/api/auth/login', { method: 'POST', body: { username: 'alice', password: 'secret123' } });
  assert.equal(ok.status, 200);
  assert.equal(typeof ok.body.token, 'string');

  const bad = await req('/api/auth/login', { method: 'POST', body: { username: 'alice', password: 'wrongpass' } });
  assert.equal(bad.status, 401);

  // Unknown user -> same generic 401 (no username probing).
  const ghost = await req('/api/auth/login', { method: 'POST', body: { username: 'nobody', password: 'secret123' } });
  assert.equal(ghost.status, 401);
});

test('unauthenticated request to /api/notes returns 401', async () => {
  const noHeader = await req('/api/notes');
  assert.equal(noHeader.status, 401);

  const badToken = await req('/api/notes', { token: 'this.is.not.a.valid.token' });
  assert.equal(badToken.status, 401);

  const postNoAuth = await req('/api/notes', {
    method: 'POST',
    body: { title: 'x', body: 'y' },
  });
  assert.equal(postNoAuth.status, 401);
});

test('full CRUD happy path', async () => {
  const token = await makeUser('carol');

  // Create.
  const created = await req('/api/notes', {
    method: 'POST',
    token,
    body: { title: 'My first note', body: '# Hello\nSome *markdown*.', tags: ['personal', 'draft'] },
  });
  assert.equal(created.status, 201);
  assert.equal(created.body.title, 'My first note');
  assert.equal(created.body.body, '# Hello\nSome *markdown*.');
  assert.deepEqual(created.body.tags, ['draft', 'personal']); // tags come back sorted
  const id = created.body.id;

  // Read back.
  const read = await req(`/api/notes/${id}`, { token });
  assert.equal(read.status, 200);
  assert.equal(read.body.title, 'My first note');

  // List contains it.
  const list = await req('/api/notes', { token });
  assert.equal(list.status, 200);
  assert.equal(list.body.total, 1);
  assert.equal(list.body.notes[0].id, id);

  // Update title and tags.
  const updated = await req(`/api/notes/${id}`, {
    method: 'PUT',
    token,
    body: { title: 'Renamed note', tags: ['personal', 'published'] },
  });
  assert.equal(updated.status, 200);
  assert.equal(updated.body.title, 'Renamed note');
  assert.deepEqual(updated.body.tags, ['personal', 'published']);

  // Delete.
  const deleted = await req(`/api/notes/${id}`, { method: 'DELETE', token });
  assert.equal(deleted.status, 204);

  // Gone afterwards.
  const gone = await req(`/api/notes/${id}`, { token });
  assert.equal(gone.status, 404);
});

test('cross-user access returns 404 (no existence leak)', async () => {
  const dave = await makeUser('dave');
  const erin = await makeUser('erin');

  const created = await req('/api/notes', {
    method: 'POST',
    token: dave,
    body: { title: 'Daves secret', body: 'private' },
  });
  assert.equal(created.status, 201);
  const id = created.body.id;

  // Erin's list must not contain Dave's note at all.
  const erinList = await req('/api/notes', { token: erin });
  assert.equal(erinList.body.notes.find((n) => n.id === id), undefined);

  // Read / update / delete of someone else's note all look like "not found".
  assert.equal((await req(`/api/notes/${id}`, { token: erin })).status, 404);
  assert.equal((await req(`/api/notes/${id}`, { method: 'PUT', token: erin, body: { title: 'hijack' } })).status, 404);
  assert.equal((await req(`/api/notes/${id}`, { method: 'DELETE', token: erin })).status, 404);

  // Dave's note is untouched.
  const stillThere = await req(`/api/notes/${id}`, { token: dave });
  assert.equal(stillThere.status, 200);
  assert.equal(stillThere.body.title, 'Daves secret');
});

test('search and pagination work', async () => {
  const token = await makeUser('frank');
  const fixtures = [
    { title: 'Node.js basics', body: 'Event loop and streams', tags: ['node'] },
    { title: 'Express routing', body: 'How routers work', tags: ['node', 'web'] },
    { title: 'SQLite notes', body: 'Storing data locally', tags: ['db'] },
    { title: 'Docker intro', body: 'Containers and images', tags: ['devops'] },
    { title: 'Kubernetes pods', body: 'Pods and services', tags: ['devops'] },
  ];
  for (const note of fixtures) {
    const res = await req('/api/notes', { method: 'POST', token, body: note });
    assert.equal(res.status, 201);
  }

  // ?q= matches title and body.
  const byTitle = await req('/api/notes?q=express', { token });
  assert.equal(byTitle.body.total, 1);
  assert.equal(byTitle.body.notes[0].title, 'Express routing');

  const byBody = await req('/api/notes?q=containers', { token });
  assert.equal(byBody.body.total, 1);
  assert.equal(byBody.body.notes[0].title, 'Docker intro');

  // ?tag= is an exact tag match.
  const byTag = await req('/api/notes?tag=devops', { token });
  assert.equal(byTag.body.total, 2);

  // Combined q + tag narrows further.
  const combined = await req('/api/notes?q=pods&tag=devops', { token });
  assert.equal(combined.body.total, 1);
  assert.equal(combined.body.notes[0].title, 'Kubernetes pods');

  // Pagination: 5 notes, limit 2 -> 3 pages, newest first.
  const page1 = await req('/api/notes?limit=2&page=1', { token });
  assert.equal(page1.body.total, 5);
  assert.equal(page1.body.totalPages, 3);
  assert.equal(page1.body.notes.length, 2);
  assert.equal(page1.body.notes[0].title, 'Kubernetes pods'); // newest first

  const page3 = await req('/api/notes?limit=2&page=3', { token });
  assert.equal(page3.body.notes.length, 1);
  assert.equal(page3.body.notes[0].title, 'Node.js basics'); // oldest last
});

test('validation errors return 400', async () => {
  const token = await makeUser('grace');

  const noTitle = await req('/api/notes', { method: 'POST', token, body: { body: 'no title' } });
  assert.equal(noTitle.status, 400);

  const badTags = await req('/api/notes', {
    method: 'POST',
    token,
    body: { title: 't', tags: 'not-an-array' },
  });
  assert.equal(badTags.status, 400);

  // Updating a note that does not exist -> 404, not 400.
  const missing = await req('/api/notes/99999', { method: 'PUT', token, body: { title: 'x' } });
  assert.equal(missing.status, 404);
});

test('login is throttled after 10 failed attempts', async () => {
  await req('/api/auth/register', { method: 'POST', body: { username: 'henry', password: 'secret123' } });

  // 10 wrong passwords -> plain 401 each time.
  for (let i = 0; i < 10; i++) {
    const res = await req('/api/auth/login', { method: 'POST', body: { username: 'henry', password: 'wrongpass' } });
    assert.equal(res.status, 401, `failed attempt ${i + 1} should be 401`);
  }
  // The 11th attempt is refused with 429 — even with the right password.
  const blocked = await req('/api/auth/login', { method: 'POST', body: { username: 'henry', password: 'secret123' } });
  assert.equal(blocked.status, 429);

  // A different username from the same IP is not affected.
  const other = await req('/api/auth/login', { method: 'POST', body: { username: 'nobody', password: 'secret123' } });
  assert.equal(other.status, 401);
});

test('foreign keys are enforced: deleting a note cascades to its tags', async () => {
  const token = await makeUser('irene');
  const created = await req('/api/notes', {
    method: 'POST',
    token,
    body: { title: 'Cascade check', body: 'x', tags: ['alpha', 'beta'] },
  });
  assert.equal(created.status, 201);
  const id = created.body.id;

  const db = globalThis.__db;
  // The pragma must be on for this connection...
  assert.equal(db.prepare('PRAGMA foreign_keys').get().foreign_keys, 1);
  // ...so deleting the note row directly removes its tag rows too,
  // without the manual tag cleanup the DELETE route also does.
  db.prepare('DELETE FROM notes WHERE id = ?').run(id);
  const orphans = db.prepare('SELECT COUNT(*) AS n FROM note_tags WHERE note_id = ?').get(id).n;
  assert.equal(orphans, 0, 'tag rows must cascade-delete with their note');

  // And a note cannot reference a user that does not exist.
  assert.throws(
    () => db.prepare("INSERT INTO notes (user_id, title, body) VALUES (99999, 'x', 'y')").run(),
    /FOREIGN KEY/
  );
});

test('server refuses to start without JWT_SECRET outside development', () => {
  const { spawnSync } = require('node:child_process');
  const path = require('node:path');
  const env = { ...process.env };
  delete env.JWT_SECRET;
  delete env.NODE_ENV;
  const result = spawnSync(
    process.execPath,
    ['-e', "require('./app').createApp({ dbPath: ':memory:' }); console.log('started');"],
    { cwd: path.join(__dirname, '..'), env, encoding: 'utf8', timeout: 15000 }
  );
  assert.notEqual(result.status, 0, 'process must exit non-zero without JWT_SECRET');
  assert.match(result.stderr, /JWT_SECRET/, 'error message names the missing variable');
  assert.doesNotMatch(result.stdout, /started/);
});

test('passwords over the 72-byte bcrypt limit are rejected, exactly 72 bytes works', async () => {
  const tooLong = await req('/api/auth/register', {
    method: 'POST',
    body: { username: 'longpw', password: 'a'.repeat(73) },
  });
  assert.equal(tooLong.status, 400);
  assert.match(tooLong.body.error, /72 bytes/);
  // Multi-byte characters count by bytes, not characters: 37 x 2-byte = 74.
  const multibyte = await req('/api/auth/register', {
    method: 'POST',
    body: { username: 'longpw2', password: '\u00e9'.repeat(37) },
  });
  assert.equal(multibyte.status, 400);
  const exact = await req('/api/auth/register', {
    method: 'POST',
    body: { username: 'exactpw', password: 'a'.repeat(72) },
  });
  assert.equal(exact.status, 201);
});

test('tag filter ignores letter case', async () => {
  const token = await makeUser('tagcase');
  const created = await req('/api/notes', {
    method: 'POST',
    token,
    body: { title: 'Tagged note', body: 'x', tags: ['Work'] },
  });
  assert.equal(created.status, 201);
  const lower = await req('/api/notes?tag=work', { token });
  assert.equal(lower.status, 200);
  assert.equal(lower.body.total, 1);
  assert.equal(lower.body.notes[0].id, created.body.id);
  const other = await req('/api/notes?tag=personal', { token });
  assert.equal(other.body.total, 0);
});

test('tags differing only by letter case are stored once', async () => {
  const token = await makeUser('tagdup');
  const created = await req('/api/notes', {
    method: 'POST',
    token,
    body: { title: 'Tagged note', body: 'x', tags: ['Work', 'work', ' WORK ', 'personal'] },
  });
  assert.equal(created.status, 201);
  // First spelling wins; the case variants are the same tag.
  assert.deepEqual(created.body.tags, ['Work', 'personal']);
});

test('Bearer auth scheme is case-insensitive', async () => {
  const token = await makeUser('bearercase');
  // HTTP auth schemes are case-insensitive; clients sending a lowercase
  // scheme (or extra spaces) must not be locked out with a 401.
  for (const header of [`bearer ${token}`, `BEARER  ${token}`]) {
    const res = await fetch(`${baseUrl}/api/notes`, {
      headers: { Authorization: header },
    });
    assert.equal(res.status, 200, `Authorization: ${header.split(' ')[0]} should be accepted`);
  }
  // A different scheme is still rejected.
  const wrong = await fetch(`${baseUrl}/api/notes`, {
    headers: { Authorization: `Basic ${token}` },
  });
  assert.equal(wrong.status, 401);
});

test('username length is checked after trimming stray spaces', async () => {
  // A valid 30-character name pasted with surrounding spaces must register
  // (the stored name is trimmed); 31 trimmed characters still fail.
  const name30 = 'u'.repeat(30);
  const created = await req('/api/auth/register', {
    method: 'POST',
    body: { username: `  ${name30}  `, password: 'secret123' },
  });
  assert.equal(created.status, 201);
  assert.equal(created.body.username, name30);
  const login = await req('/api/auth/login', {
    method: 'POST',
    body: { username: name30, password: 'secret123' },
  });
  assert.equal(login.status, 200);
  const tooLong = await req('/api/auth/register', {
    method: 'POST',
    body: { username: ` ${'v'.repeat(31)} `, password: 'secret123' },
  });
  assert.equal(tooLong.status, 400);
});

test('title and tag lengths are checked after trimming stray spaces', async () => {
  const token = await makeUser('trimlen');
  const title200 = 't'.repeat(200);
  const tag30 = 'g'.repeat(30);
  const created = await req('/api/notes', {
    method: 'POST',
    token,
    body: { title: `  ${title200}  `, body: 'x', tags: [` ${tag30} `] },
  });
  assert.equal(created.status, 201);
  assert.equal(created.body.title, title200);
  assert.deepEqual(created.body.tags, [tag30]);
  // Genuinely over-long values still fail, padding or not.
  const longTitle = await req('/api/notes', {
    method: 'POST', token, body: { title: ` ${'t'.repeat(201)} `, body: 'x' },
  });
  assert.equal(longTitle.status, 400);
  const longTag = await req('/api/notes', {
    method: 'POST', token, body: { title: 'Ok', body: 'x', tags: [` ${'g'.repeat(31)} `] },
  });
  assert.equal(longTag.status, 400);
});

test('an update with no fields is rejected instead of bumping updated_at', async () => {
  const token = await makeUser('emptyput');
  const created = await req('/api/notes', {
    method: 'POST', token, body: { title: 'Keep me', body: 'original' },
  });
  assert.equal(created.status, 201);
  const empty = await req(`/api/notes/${created.body.id}`, {
    method: 'PUT', token, body: {},
  });
  assert.equal(empty.status, 400);
  // A real partial update still works.
  const updated = await req(`/api/notes/${created.body.id}`, {
    method: 'PUT', token, body: { body: 'edited' },
  });
  assert.equal(updated.status, 200);
  assert.equal(updated.body.title, 'Keep me');
  assert.equal(updated.body.body, 'edited');
});

test('login rejects extra characters past the 72-byte password limit', async () => {
  // bcrypt ignores everything past byte 72: without an explicit check,
  // the real 72-byte password plus any suffix would still log in.
  const password72 = 'p'.repeat(72);
  const reg = await req('/api/auth/register', {
    method: 'POST', body: { username: 'longpass', password: password72 },
  });
  assert.equal(reg.status, 201);
  const exact = await req('/api/auth/login', {
    method: 'POST', body: { username: 'longpass', password: password72 },
  });
  assert.equal(exact.status, 200);
  const withSuffix = await req('/api/auth/login', {
    method: 'POST', body: { username: 'longpass', password: `${password72}extra` },
  });
  assert.equal(withSuffix.status, 401);
});

test('an oversize request body returns 413, not 500', async () => {
  // express.json() rejects bodies over its size limit with
  // entity.too.large; that used to fall through to the generic 500
  // handler even though the client sent the bad request.
  const token = await makeUser('bigbody');
  const res = await req('/api/notes', {
    method: 'POST', token, body: { title: 'Too big', body: 'x'.repeat(150_000) },
  });
  assert.equal(res.status, 413);
  // A normal note still works afterwards.
  const ok = await req('/api/notes', {
    method: 'POST', token, body: { title: 'Normal size', body: 'hello' },
  });
  assert.equal(ok.status, 201);
});
