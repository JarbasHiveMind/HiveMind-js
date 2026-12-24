# Handshake and keys
<!-- agent-hint
covers: how the client proves who it is, which keys it uses and stores, and when a server refuses it
source: static/js/hivemind.js:JarbasHiveMind.prototype._handleServerHandshake, static/js/hivemind.js:_noiseStorageKey, static/js/hivemind.js:PasswordHandShake
generated: no
verify: node --test test/noise.test.js test/noise-persistence.test.js test/legacy-hub.test.js
see: protocol.md
-->

`connect()` runs the handshake for you. Read this page when a server refuses your client, or
when you must store, move or pin a key.

## Protocol v3

The handshake follows the [Noise Protocol Framework](https://noiseprotocol.org/noise.html).
Both sides prove that they know the password or the key that comes from it. A person who only
listens to the connection cannot test passwords against what was sent. Each session has its own
keys.

```mermaid
sequenceDiagram
    participant C as Client
    participant S as hivemind-core
    C->>S: WebSocket open, with name and access key in the URL
    S->>C: hello (node ID)
    S->>C: shake (protocol version, Noise patterns and suites)
    C->>S: shake (first Noise message)
    S->>C: shake (second Noise message)
    C->>S: shake (third Noise message, XXpsk2 only)
    C->>S: hello (session ID), encrypted
    Note over C: onHiveConnected
```

After the handshake, every message is an encrypted binary WebSocket frame. Each side counts the
frames and uses the count in the encryption. A frame does not carry the count. The client closes
the connection when a frame was changed, repeated or arrives out of order.

The client picks the first suite of its own list that the server offers:

1. `25519_ChaChaPoly_SHA256`, when the `@noble/ciphers` library is present.
2. `25519_AESGCM_SHA256`, which uses Web Crypto only.

It uses the `XXpsk2` pattern. It uses `KKpsk0` when two conditions are true: you pass the
`serverNoiseKey` option, and the server offers `KKpsk0`. hivemind-core offers it after it has
stored the key of your client.

## The password and the PSK

The handshake does not use the password itself. Both sides derive a 32-byte key from it, the
PSK: `argon2id(password, SHA-256(node_id))`, with 3 passes, 64 MiB and 1 lane. The client gets
the node ID from the `hello` message of the server.

argon2id comes from the `@noble/hashes` library. Without that library, pass the PSK yourself.
Print it on the server. `SERVER_NODE_ID` is the `node_id` value of the `hello` message. After
that message arrives, the client holds the value in `hivemind._serverNodeId`.

```bash
hivemind-core derive-psk --password PASSWORD --node-id "SERVER_NODE_ID"
```

```javascript
hivemind.connect(host, port, 'my-page', accessKey, null, { psk: '64 hex characters' });
```

Protect the PSK like the password: it opens the same connection.

When a server names PBKDF2 in its `shake` message, the client uses PBKDF2-HMAC-SHA256 with at
least 100000 rounds in place of argon2id. hivemind-core does not do that.

## The server pins your key

The client has a static key pair. On the first connection, hivemind-core stores the public key
next to the access key. Later connections must present the same key, or the server refuses them.

| Where the client runs | Where the key stays |
| :--- | :--- |
| Browser | `localStorage`, under a name that starts with `hivemind:noise-static-key:v2:`. The name holds a SHA-256 digest of host, port and access key |
| Node.js without `localStorage` | In memory, until the process ends |
| Node.js with `localStorage` (the `--localstorage-file` flag) | In that storage |

In Node.js, pass your own `noiseStaticKey` option.
[Getting started](getting-started.md#in-nodejs) shows how to keep it in a file.

When the browser refuses to write to `localStorage`, the client warns in the console. The next
`connect()` then makes another key.

The server refuses you when the key is lost: the user cleared the site data, opened a private
window or moved to another browser. Give each browser its own access key. To pair a client
again, remove the pin on the server:

```bash
hivemind-core reset-noise-pin NODE_ID
```

```text
Forgot the pinned Noise key for my-node-client. Its next connection will pin the key it presents.
```

Here, `NODE_ID` is the number of the client in `hivemind-core list-clients`.

## Pin the server key

The client does not remember the key of the server. To make sure that you always reach the same
server, read its key after a first connection that you trust, and pass it later:

```javascript
hivemind.onHiveConnected = () => {
    console.log(hivemind._serverNoiseKey);   // 64 hex characters
};
```

```javascript
hivemind.connect(host, port, 'my-page', accessKey, password, { serverNoiseKey: '64 hex characters' });
```

With a wrong key, the handshake fails. The message depends on the pattern. With `KKpsk0`, the
server refuses the client:

```text
HiveMind connection refused: credentials rejected by server (close code 1008): handshake failure: InvalidTag
```

With `XXpsk2`, the client closes the connection, and the error message contains
`server Noise static key mismatch — possible man-in-the-middle`.

## Legacy handshake

Servers older than protocol v3 use a password handshake that this project calls legacy. The
client refuses them unless you set `legacyHub: true`:

```javascript
hivemind.connect(host, port, 'my-page', accessKey, password, { legacyHub: true });
```

With this option, the client still runs protocol v3 when three conditions are true: the server
offers it, the client has a PSK, and `maxProtocolVersion` is not below 3. In all other cases, it
uses the legacy handshake.

Set it only for a server that you cannot update. The legacy handshake has no forward secrecy,
and someone who records it can test passwords offline. The client writes one warning for each
such connection, with the version that removes the legacy code. A hivemind-core that requires
protocol v3 refuses this handshake:

```text
HiveMind connection refused: credentials rejected by server (close code 1008): this node requires the v3 Noise handshake
```

The legacy steps are:

1. The client sends an envelope: 8 random bytes, then `SHA-256(random bytes + password)`, cut
   to 48 hex characters.
2. The server sends its own envelope. The client checks it against the password.
3. Both sides combine the two random values with XOR into a salt.
4. Both sides derive the session key: PBKDF2-HMAC-SHA256 of the password, 100000 rounds, 32
   bytes.
5. The client sends its `hello` message, encrypted with that key.

Legacy text messages are JSON objects with the fields `ciphertext`, `tag` and `nonce` in hex.
The cipher is AES-GCM with a 16-byte nonce and a 16-byte tag. The client offers no other cipher
and no other encoding. The `PasswordHandShake` class has these steps, and the client does not
support the RSA handshake.

---
[← API reference](api.md) · [Home](index.md) · [Messages →](protocol.md)
