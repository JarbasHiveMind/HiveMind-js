# AGENTS.md for HiveMind-js

JavaScript client for the HiveMind protocol, for the browser and for Node.js 22.12 or later (or
20.19 or later in the 20 series). It speaks protocol v3 (Noise), which
[hivemind-core](https://github.com/JarbasHiveMind/HiveMind-core) 5 requires.

## Map

| Path | Content |
| :--- | :--- |
| `static/js/hivemind.js` | The client: plain browser script and CommonJS module. Hand-written, no build step |
| `static/js/hivemind.mjs` | ES module entry point. It re-exports `hivemind.js` |
| `static/js/hivemind.d.ts` | TypeScript declarations, hand-written |
| `test/` | Unit tests, Python vector generators and `test/e2e/` |
| `docs/` | The documentation. Start at `docs/index.md` |

## Setup and tests

```bash
npm install
npm test
uv venv && uv pip install --python .venv/bin/python --prerelease=allow -r test/e2e/requirements.txt
PATH="$PWD/.venv/bin:$PATH" npm run test:e2e
```

`npm test` includes `test/readme.test.js`, which checks `readme.md` against the repository.
Read it before you change the README. `test/types.test.js` downloads TypeScript with `npx`.

`package-lock.json` is committed for the CI install. The ranges in `package.json` decide what a
consumer gets.

## Rules of this code

- Stay compatible with the Python client on the wire: suite order, envelope fields, prologue
  bytes. `test/noise_vectors.json` and `test/vectors.json` come from the Python code.
- Never regenerate a persisted static key. The server pins it on first contact, so another key
  locks the client out. In Node.js, the library writes a key to disk only through
  `localStorage`.
- Never choose the legacy handshake because of what a server offers. Only the `legacyHub`
  option allows it.
- A close with code 1008 before the handshake completes is fatal. Report it through
  `onHiveError`, before `onHiveDisconnected`. The client never reconnects by itself.
- `onMycroftSpeak` accepts `ovos.utterance.speak` and `speak`.
- Read `globalThis.HiveMindNoble` at each use. In a browser it is set after the script loads.
- Handle incoming frames one at a time, in arrival order.
- A change to a public name in `hivemind.js` needs the same change in `hivemind.mjs`,
  `hivemind.d.ts` and `docs/api.md`.

## Rules for changes

- Branch from `dev` and open a draft pull request against `dev`. Never push to `dev` or
  `master`, and never merge a release pull request.
- Use conventional commits. `feat:` is only for a feature that a user sees.
- Each pull request, issue and comment that an agent writes starts with a line that names the
  model and says that no human reviewed the text.
- Runtime dependencies stay at `@noble/ciphers` and `@noble/hashes`, with caret ranges. Add no
  GPL or AGPL dependency, and never depend on a git URL.
- A regression test fails before the fix and passes after it, and it checks real bytes or
  values, not only that a mock was called. Never skip a test because a package is absent.
- Documentation is timeless and has no notes about the change. Update the page in the same pull
  request as the code.
