# Testing
<!-- agent-hint
covers: how to run the unit tests, regenerate the test vectors and run the end-to-end test
source: package.json, test/, test/e2e/loopback_hub.py, .github/workflows/
generated: no
verify: for f in $(grep -o 'test/[A-Za-z0-9_./-]*\.\(js\|mjs\|py\|json\|txt\)' docs/testing.md | sort -u); do test -f "$f" || exit 1; done
see: index.md
-->

The tests are not part of the installed package, so run them from a clone of the repository.

## Unit tests

You need Node.js 22.12 or later, or 20.19 or later in the 20 series:

```bash
npm install
npm test
```

No server is necessary. The tests replace the WebSocket, and they compare the cryptography with
values that the Python code made.

The main files are:

| File | What it tests |
| :--- | :--- |
| `test/noise.test.js` | Protocol v3 against Python vectors: both patterns, both suites, PSK derivation, replay |
| `test/handshake.test.js` | The states of a connection |
| `test/noise-persistence.test.js` | The static key across connections |
| `test/legacy-hub.test.js` | The `legacyHub` switch |
| `test/crypto.test.js`, `test/encryption.test.js` | The legacy handshake and its AES-GCM messages |
| `test/binary.test.js` | The binary frame layout |
| `test/types.test.js` | A TypeScript sample against the declarations. It downloads the `typescript` package with `npx` |
| `test/browser-bundle.test.js` | A browser bundle of the client |
| `test/readme.test.js` | Statements of the README against the code |

## Test vectors

`test/vectors.json` and `test/noise_vectors.json` hold values from the Python implementation.
Regenerate them when the protocol changes, in a Python virtual environment with these packages:

```bash
uv venv && . .venv/bin/activate
uv pip install --prerelease=allow hivemind-bus-client poorman-handshake noiseprotocol
python test/generate_vectors.py
python test/generate_noise_vectors.py
```

## End-to-end test

This test starts a real hivemind-core on a free local port, connects the client to it with
Node.js and sends one utterance. It then checks that the server received the same text with a
session ID.

```bash
uv venv && . .venv/bin/activate
uv pip install --prerelease=allow -r test/e2e/requirements.txt
npm install
npm run test:e2e
```

The output of the Node.js client contains these lines:

```text
HiveMind: starting protocol v3 handshake: Noise_XXpsk2_25519_ChaChaPoly_SHA256
HiveMind: protocol v3 Noise session established
HiveMind: HELLO sent — Connected
[+] Handshake complete, connected
[*] Sending utterance: "hello from javascript"
[+] Test PASSED: utterance sent successfully
```

A run that passes prints a line that starts with `[+] E2E PASSED`.

`test/e2e/loopback_hub.py` starts the server with
[hivescope](https://github.com/JarbasHiveMind/hivescope), and `test/e2e/js_e2e_driver.mjs` runs
the client. Set `HIVEMIND_JS_PATH` to test another copy of `hivemind.js`.

GitHub Actions runs the unit tests and the end-to-end test on each pull request to `dev` or
`master`, and on each push to those branches.

---
[← Troubleshooting](troubleshooting.md) · [Home](index.md)
