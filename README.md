# Notes API

A Markdown notes API with JWT authentication — register, log in, and manage your own notes, with ownership enforced on every request.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE) ![Node 22+](https://img.shields.io/badge/Node-22%2B-339933) ![Express](https://img.shields.io/badge/Express-4-000000) ![Tests: 18 passing](https://img.shields.io/badge/tests-18%20passing-brightgreen)

```text
$ curl -s -X POST http://localhost:3000/api/auth/register \
    -H 'Content-Type: application/json' -d '{"username":"alice","password":"secret123"}'
{"id":1,"username":"alice"}

$ curl -s http://localhost:3000/api/notes
{"error":"Missing Authorization header. Send \"Bearer <token>\"."}   # HTTP 401

$ curl -s http://localhost:3000/api/notes/1 -H "Authorization: Bearer <bob's token>"
{"error":"No note found with id 1."}    # HTTP 404 — bob cannot see alice's note
```

## What it is

A notes app needs two things that are easy to get wrong: proving who you are, and making sure you can only touch your own data. This API is a backend for a notes or blogging app — users register and log in, then create, search, and manage their own Markdown notes. Every notes route checks ownership, and asking for another user's note returns `404` (not `403`), so the API never leaks whether that note even exists. Built with Node.js, Express, and SQLite (the built-in `node:sqlite` module — no native add-ons, no separate database server).

## Quick start

Requires **Node.js 22.5+** (for the built-in `node:sqlite`).

```bash
npm install
JWT_SECRET=$(openssl rand -hex 32) npm start   # listens on http://localhost:3000 (or $PORT)
npm test           # runs the test suite
```

The SQLite file `notes.db` is created next to `server.js` on first run. `JWT_SECRET` must be set in the environment: without it the server refuses to start, because a built-in default secret would let anyone forge tokens. For a local-only run, `NODE_ENV=development npm start` falls back to a dev-only secret with a loud startup warning.

## Features

| Feature | What it does |
| ------- | ------------ |
| `POST /api/auth/register` | `{ username, password }` → `201`; passwords hashed with bcrypt; duplicate username → `409` |
| `POST /api/auth/login` | `{ username, password }` → `{ token }`; same generic `401` for unknown user and wrong password, so usernames cannot be probed; 10 failed attempts per IP + username per 15 minutes → `429` |
| `GET /api/notes` | Own notes, newest first, with `?q=` substring search, `?tag=` exact tag filter, `?page=` / `?limit=` pagination (limit capped at 50) |
| `POST /api/notes` | Create (`201`); `GET`, `PUT`, `DELETE /api/notes/:id` (`204` on delete) |
| Auth middleware | Every `/api/notes` route needs a valid `Bearer` token (`401` without one); ownership enforced in every query |
| Validation | Title required (max 200 chars), body is Markdown text, tags are an array of up to 20 short strings |

## Example session

Real commands and output from a live run on 3 Dec 2026 (run with `JWT_SECRET` set; the JWT itself is long and omitted here):

```bash
$ TOKEN_ALICE=$(curl -s -X POST http://localhost:3000/api/auth/login \
    -H 'Content-Type: application/json' -d '{"username":"alice","password":"secret123"}' \
    | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')

$ curl -s -X POST http://localhost:3000/api/notes \
    -H "Authorization: Bearer $TOKEN_ALICE" -H 'Content-Type: application/json' \
    -d '{"title":"Node.js basics","body":"# Event loop","tags":["node"]}'
{"id":1,"title":"Node.js basics","body":"# Event loop","tags":["node"],
 "createdAt":"2026-12-03 04:19:45","updatedAt":"2026-12-03 04:19:45"}

$ curl -s "http://localhost:3000/api/notes" -H "Authorization: Bearer $TOKEN_ALICE"
{"notes":[{"id":1,"title":"Node.js basics","body":"# Event loop","tags":["node"],
 "createdAt":"2026-12-03 04:19:45","updatedAt":"2026-12-03 04:19:45"}],
 "page":1,"limit":10,"total":1,"totalPages":1}
```

## Tech stack

| Layer | Technology | Why |
| ----- | ---------- | --- |
| HTTP | Express 4 | Routing, JSON parsing, error handling |
| Auth | bcryptjs + jsonwebtoken | Password hashing, 7-day JWTs |
| Storage | SQLite via `node:sqlite` | Zero native dependencies, single file |
| Tests | `node:test` + built-in `fetch` | No test framework to install |

## Project structure

```text
notes-api/
├── app.js            # auth, notes routes, validation, SQLite schema
├── server.js         # entry point: listen on $PORT, graceful shutdown
├── tests/
│   └── api.test.js   # 18 end-to-end tests (in-memory DB, random port)
├── package.json
└── package-lock.json
```

## Testing

```bash
npm test
```

18 tests, all passing (verified 1 Jan 2027): register + login flow; unauthenticated request returns 401; full CRUD happy path; cross-user access returns 404 (no existence leak); search and pagination work; validation errors return 400; login is throttled with 429 after 10 failed attempts; foreign keys are enforced (deleting a note cascades to its tags, and a note cannot reference a missing user); the server refuses to start without `JWT_SECRET` outside development; passwords over bcrypt's 72-byte limit are rejected instead of being silently truncated; the tag filter ignores letter case; tags differing only by letter case are stored once; the Bearer auth scheme is case-insensitive; username, title and tag lengths are checked after trimming stray spaces; an update with no fields is rejected instead of bumping updated_at; login rejects extra characters past the 72-byte password limit instead of letting bcrypt ignore them; an oversize request body returns 413 instead of 500. Tests use an in-memory database and a server on a random port.

## Limits

- Search is substring matching (`LIKE %q%`), not a full-text index. For a large note collection the next step would be SQLite FTS5; for a handful of notes, `LIKE` is the honest, explainable choice.
- Tags live in a separate `note_tags` table so `?tag=` is an exact match instead of string-matching a JSON blob.
- There is no token revocation (logout) or password reset — a token stays valid until it expires in 7 days. Refresh tokens would be the next step.
- The server fails closed without `JWT_SECRET` (exit with an error); only an explicit `NODE_ENV=development`/`test` run uses a dev-only secret, with a loud warning. Login attempts are throttled per IP + username (10 failures per 15 minutes → 429), counted in memory, so a restart resets the counters.
- Runs locally only — it is not deployed anywhere.

## Contributing

A personal project by Vinod Guruswamy. Issues and suggestions are welcome.

## License

MIT — see [LICENSE](LICENSE).
