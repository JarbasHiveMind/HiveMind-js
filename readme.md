# HiveMind-js
<!-- agent-hint
covers: what the client does, how to install it, a first message in the browser and in Node.js
source: static/js/hivemind.js, static/js/hivemind.mjs, static/js/hivemind.d.ts, package.json
generated: no
verify: node --test test/readme.test.js
see: docs/index.md
-->

![HiveMind-js logo](./hivemindjs.png)

HiveMind-js connects a web page or a Node.js program to
[hivemind-core](https://github.com/JarbasHiveMind/HiveMind-core). You send text to the
assistant, and you get its replies as events. All traffic after the handshake is encrypted.

The client speaks HiveMind protocol v3, the Noise handshake that hivemind-core 5 requires.
It has both Noise patterns and both cipher suites of hivemind-core.

> [!WARNING]
> HiveMind is pre-release software. Expect bugs and breaking changes between releases.

## Before you start

You need a running hivemind-core with an agent behind it. Without an agent, a question gets no
answer. Install a prerelease of the server, because the stable 4.0.0 is older than protocol v3
and does not start with `bitstring` 5 or later:

```bash
uv venv && . .venv/bin/activate
uv pip install --prerelease=allow hivemind-core
```

[Install and run a server](https://github.com/JarbasHiveMind/HiveMind-core/blob/dev/docs/install-and-run.md)
shows how to set the agent and start the server. You also need an access key and a password for
this client. On the server:

```bash
hivemind-core add-client --name my-page --allow recognizer_loop:utterance
```

The command prints an `Access Key` and a `Password`. The `--allow` option matters: without it,
the server refuses every `bus` message that the client sends, and a question is a `bus` message.

## Quickstart in a web page

The page loads the client from jsDelivr at a fixed commit. Two small libraries give it the
cryptography that browsers lack.

```html
<script src="https://cdn.jsdelivr.net/gh/JarbasHiveMind/HiveMind-js@4e57ec2fc77d6a8e5d6b94c2676790b29c62f797/static/js/hivemind.js"></script>
<script type="module">
  import { chacha20poly1305 } from 'https://esm.sh/@noble/ciphers@2/chacha.js';
  import { argon2id } from 'https://esm.sh/@noble/hashes@2/argon2.js';
  globalThis.HiveMindNoble = { chacha20poly1305, argon2id };

  const hivemind = new JarbasHiveMind();
  hivemind.onHiveConnected = () => hivemind.sendUtterance('tell me a joke');
  hivemind.onMycroftSpeak = (msg) => document.body.append(msg.data.utterance);
  hivemind.onHiveError = (err) => document.body.append(err.message);

  hivemind.connect('127.0.0.1', 5678, 'my-page', 'ACCESS_KEY', 'PASSWORD');
</script>
```

The page shows the reply of the assistant. Serve the page from `http://localhost` or from an
`https://` address. A browser hides the cryptography API from a plain `http://` page on another
address. An `https://` page also needs a server with TLS: add `{ ssl: true }` as the sixth
argument.

## Quickstart in Node.js

The package is not on npm. Clone it into the folder of your program and install it from there:

```bash
git clone https://github.com/JarbasHiveMind/HiveMind-js
npm install ./HiveMind-js
```

The program needs Node.js 22.12 or later, or 20.19 or later in the 20 series.
[Getting started](docs/getting-started.md#in-nodejs) has a full program.

## The hooks and methods that you use most

| Name | What it does |
| :--- | :--- |
| `connect(host, port, username, accessKey, password, options)` | Opens the connection and runs the handshake |
| `sendUtterance(text)` | Sends text to the assistant |
| `onHiveConnected()` | You can send messages from here |
| `onMycroftSpeak(msg)` | A reply: a message of type `ovos.utterance.speak`, or the legacy type `speak` |
| `onHiveError(err)` | A connection or message error, with its reason |
| `onHiveDisconnected()` | The socket closed |

[API reference](docs/api.md) has the complete list.

## Documentation

| Page | What you get there |
| :--- | :--- |
| [Documentation index](docs/index.md) | The reading order and a table of what the client supports |
| [Getting started](docs/getting-started.md) | A first message from a page and from Node.js, step by step |
| [API reference](docs/api.md) | Each method, option and hook |
| [Handshake and keys](docs/handshake.md) | Protocol v3, the password, key pinning and the legacy switch |
| [Messages](docs/protocol.md) | The message envelope, and the types that the client handles |
| [Binary messages](docs/binary.md) | Raw audio and the binary frame layout |
| [Troubleshooting](docs/troubleshooting.md) | The common error messages, with the cause and the fix of each |
| [Testing](docs/testing.md) | The unit tests, the test vectors and the end-to-end test |
| [HiveMind community docs: client libraries](https://jarbashivemind.github.io/HiveMind-community-docs/developers/client-library/) | This client next to the other HiveMind client libraries |

## Files

`static/js/hivemind.js` is the client. It is a plain script for a browser and a CommonJS
module for Node.js. `static/js/hivemind.mjs` is the ES module entry point, and
`static/js/hivemind.d.ts` has the TypeScript declarations. The tests are in `test/`, for
example `test/handshake.test.js`.

## Related projects

- [hivemind-webspeech](https://github.com/JarbasHiveMind/hivemind-webspeech): a page that
  sends speech, built on this client.
- [HiveMind-webchat](https://github.com/JarbasHiveMind/HiveMind-webchat): a text chat page,
  built on this client.
- [hivemind-websocket-client](https://github.com/JarbasHiveMind/hivemind-websocket-client):
  the Python client.

## License

Apache-2.0
