# HiveMind-js documentation
<!-- agent-hint
covers: the reading order of the docs, and which protocol features the client supports
source: docs/, static/js/hivemind.js
generated: no
verify: diff <(ls docs/*.md | grep -v index.md | xargs -n1 basename | sort) <(grep -o '([a-z0-9-]*\.md)' docs/index.md | tr -d '()' | sort -u)
see: ../readme.md
-->

HiveMind-js lets a web page or a Node.js program talk to a voice assistant through
hivemind-core. The client is one JavaScript file with two runtime dependencies,
`@noble/ciphers` and `@noble/hashes`.

## Quickstart

```javascript
const hivemind = new JarbasHiveMind();
hivemind.onHiveConnected = () => hivemind.sendUtterance('tell me a joke');
hivemind.onMycroftSpeak = (msg) => console.log('speak:', msg.data.utterance);
hivemind.connect('127.0.0.1', 5678, 'my-page', 'ACCESS_KEY', 'PASSWORD');
```

These lines need a running server with an agent, and a client that the server lets send
`recognizer_loop:utterance`. A page also needs the script tag and the two `@noble` libraries,
and a Node.js program needs `require('hivemind-js')`. [Getting started](getting-started.md) has
those steps.

## Pages

| Page | What you get there |
| :--- | :--- |
| [Getting started](getting-started.md) | A first message from a page and from Node.js, step by step |
| [API reference](api.md) | Each method, option and hook |
| [Handshake and keys](handshake.md) | Protocol v3, the password, key pinning and the legacy switch |
| [Messages](protocol.md) | The message envelope, and the types that the client handles |
| [Binary messages](binary.md) | Raw audio and the binary frame layout |
| [Troubleshooting](troubleshooting.md) | The common error messages, with the cause and the fix of each |
| [Testing](testing.md) | The unit tests, the test vectors and the end-to-end test |

## What the client supports

| Feature | Support |
| :--- | :--- |
| Protocol v3 (Noise) | Yes. It is the default, and hivemind-core 5 requires it |
| Noise patterns | `XXpsk2` and `KKpsk0` |
| Noise cipher suites | ChaCha20-Poly1305 and AES-GCM |
| Legacy password handshake (protocol v1) | Only with the `legacyHub` option |
| RSA handshake, preshared key without a handshake | No |
| Text messages | Yes: `bus`, `broadcast`, `propagate`, `intercom` and `ping` have a hook |
| `query`, `cascade`, `escalate`, `shared_bus`, `rendezvous` | You can send them with `sendMessage`. Incoming ones are dropped |
| Binary messages on protocol v3 | No public method and no hook ([issue 49](https://github.com/JarbasHiveMind/HiveMind-js/issues/49)). [Binary messages](binary.md) shows what works |
| Encrypted `intercom` payloads | Delivered as they arrive. The client does not decrypt them |
| Automatic reconnection | No. Call `connect()` again |
