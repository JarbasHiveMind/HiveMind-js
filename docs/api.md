# API reference
<!-- agent-hint
covers: every public method, option, hook and export of the client
source: static/js/hivemind.js:JarbasHiveMind, static/js/hivemind.js:HIVEMIND_EXPORTS
generated: no
verify: node -e "const p = require('./static/js/hivemind.js').JarbasHiveMind.prototype; for (const n of ['connect','sendMessage','sendUtterance','sendAudioB64','onHiveConnected','onHiveDisconnected','onHiveError','onMycroftMessage','onMycroftSpeak','onHiveBroadcast','onHivePropagate','onHiveIntercom','onHivePing']) if (typeof p[n] !== 'function') process.exit(1)"
see: handshake.md
-->

This page lists what you can call, set and override on a `JarbasHiveMind` object.

## Example

The server must let this client send `recognizer_loop:utterance`.
[Getting started](getting-started.md#create-the-credentials) shows the command.

```javascript
const hivemind = new JarbasHiveMind();

hivemind.onHiveConnected = async () => {
    await hivemind.sendUtterance('what time is it');
};
hivemind.onMycroftSpeak = (msg) => console.log(msg.data.utterance);
hivemind.onHiveError = (err) => console.error(err.message);

hivemind.connect('assistant.example.org', 5678, 'my-page', 'ACCESS_KEY', 'PASSWORD', { ssl: true });
```

## connect

`connect(host, port, username, accessKey, password, options)` opens the WebSocket, runs the
handshake and returns the `WebSocket` object. A second call on the same object closes the first
connection and drops its unfinished work.

| Argument | Type | Description |
| :--- | :--- | :--- |
| `host` | string | Host name or IP address of the server. It can carry its own scheme, `ws://` or `wss://` |
| `port` | number | Port of the server. hivemind-core uses 5678 by default |
| `username` | string | A name for this client in the server log. It is not a credential. It cannot be empty and cannot contain `:` |
| `accessKey` | string | The `Access Key` that `hivemind-core add-client` printed |
| `password` | string | The `Password` that the same command printed |
| `options` | object | Optional. See the next table |

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `ssl` | boolean | `false` | Uses `wss://` when `host` has no scheme |
| `noiseStaticKey` | 32 bytes or 64 hex characters | generated and kept | The static private key of this client. [Key pinning](handshake.md#the-server-pins-your-key) says why it must stay the same |
| `serverNoiseKey` | 64 hex characters, lowercase | none | The static public key of the server. The connection fails when the server has another key |
| `psk` | 32 bytes or 64 hex characters | derived from the password | The key that the handshake uses in place of the password |
| `legacyHub` | boolean | `false` | Allows the legacy handshake with an old server. [Legacy handshake](handshake.md#legacy-handshake) says what you lose |
| `maxProtocolVersion` | number | `3` | The highest protocol version to use. A value below 3 needs `legacyHub` too |

`connect` throws when `psk` is not 32 bytes, or when `psk` or `noiseStaticKey` is a string that
is not valid hex. A failure of the connection or of the handshake arrives at `onHiveError`.

## Send

| Method | Description |
| :--- | :--- |
| `sendUtterance(text)` | Sends a `recognizer_loop:utterance` bus message with your text. The server must allow that type for this client |
| `sendAudioB64(base64)` | Sends a `recognizer_loop:b64_audio` bus message with base64 audio. The server must allow that type for this client |
| `sendMessage(hiveMessage)` | Sends a HiveMessage object that you built. [Messages](protocol.md) has the format |

Each one returns a promise. The promise rejects with
`Not connected: handshake not complete` when you call it before `onHiveConnected`.
A promise that resolves means that the message left this client. It does not mean that the
server accepted it.

On protocol v3, at most 1024 messages can wait for encryption. The next one rejects with
`Noise send queue full`, so send more slowly.

One message holds at most 65518 bytes. [Troubleshooting](troubleshooting.md#known-limits) has
the limit in each direction.

## Hooks

Assign a function to each hook that you need, before you call `connect`.

| Hook | When the client calls it |
| :--- | :--- |
| `onHiveConnected()` | The client finished its part of the handshake. You can send messages |
| `onHiveDisconnected()` | The socket closed |
| `onHiveError(err)` | The connection failed, a frame was refused, or `onHiveConnected` or a message hook threw an exception. `err.message` has the reason |
| `onMycroftMessage(msg)` | Any `bus` message arrived. `msg` has `type`, `data` and `context` |
| `onMycroftSpeak(msg)` | A `bus` message of type `ovos.utterance.speak` or `speak` arrived. `onMycroftMessage` gets it first |
| `onHiveBroadcast(msg)` | A `broadcast` message arrived |
| `onHivePropagate(msg)` | A `propagate` message arrived |
| `onHiveIntercom(msg)` | An `intercom` message arrived |
| `onHivePing(msg)` | A `ping` message arrived |

The first five hooks write to the console until you replace them. The client does not wait for
the promise of an `async` hook, so catch its errors in the hook.

When the server refuses the client after `onHiveConnected`, only `onHiveDisconnected` runs
([issue 50](https://github.com/JarbasHiveMind/HiveMind-js/issues/50)).

## Exports

`require('hivemind-js')` and `import ... from 'hivemind-js'` give the names in this table.
`require` also gives the function `noiseSuitesJs()`, which the ES module does not export by
name. A script tag puts the same object on `globalThis.HiveMindJS`. It also defines
`JarbasHiveMind`, `encodeBitstring`, `decodeBitstring` and `BIN_TYPES` as globals.

To print the current set, run this command in a clone of the repository:

```bash
node -e "console.log(Object.keys(require('./static/js/hivemind.js')).join(' '))"
```

| Group | Names |
| :--- | :--- |
| Client | `JarbasHiveMind`, `States`, `HM_VERSION`, `HM_LEGACY_HUB_REMOVAL_VERSION` |
| Binary frames | `encodeBitstring`, `decodeBitstring`, `BIN_TYPES`, `MSG_TYPE_TO_INT`, `INT_TO_MSG_TYPE` |
| Protocol v3 | `NoiseHandshake`, `NoiseTransport`, `NoiseCipherState`, `NoiseSymmetricState`, `selectNoiseOptions`, `buildNoisePrologue`, `canonicalJson`, `derivePskArgon2`, `derivePskPBKDF2`, `noiseHkdf`, `x25519`, `x25519PublicFromPrivate`, `NOISE_PATTERN_XX`, `NOISE_PATTERN_KK`, `NOISE_SUITE_CHACHA`, `NOISE_SUITE_AESGCM`, `NOISE_SUITES_JS` |
| Legacy handshake | `PasswordHandShake`, `encryptAesGcm`, `decryptAesGcm`, `encryptAesGcmBin`, `decryptAesGcmBin` |

## TypeScript

The package ships `static/js/hivemind.d.ts`. The file does not declare the `legacyHub` option,
`sendAudioB64` and a few exports
([issue 51](https://github.com/JarbasHiveMind/HiveMind-js/issues/51)).

---
[← Getting started](getting-started.md) · [Home](index.md) · [Handshake and keys →](handshake.md)
