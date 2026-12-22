# Troubleshooting
<!-- agent-hint
covers: each error that the client reports, its cause and its fix
source: static/js/hivemind.js:JarbasHiveMind.prototype._onWsClose, static/js/hivemind.js:JarbasHiveMind.prototype._resolveNoisePsk
generated: no
verify: for t in 'credentials rejected by server' 'refused before handshake completed' 'no PSK can be derived' 'handshake not complete'; do grep -q "$t" static/js/hivemind.js || exit 1; done
see: testing.md
-->

Find the message that you see, and do the fix next to it. The messages arrive at `onHiveError`
and in the browser console.

## The connection never opens

### `credentials rejected by server (close code 1008): invalid api key`

The access key is wrong, or the client was deleted on the server. Compare it with
`hivemind-core list-clients`.

### `Noise handshake authentication failure (wrong PSK/password or tampered negotiation)`

The password is wrong. A wrong `psk` option gives the same message. A PSK is valid for one
server only.

### `credentials rejected by server (close code 1008): handshake failure: InvalidTag`

The `serverNoiseKey` option does not match the key of the server. When you did not change the
server, find out why its key changed before you connect again.

### `server offers protocol v3 (Noise) but no PSK can be derived`

The page did not set `globalThis.HiveMindNoble` before it called `connect()`. See
[the two @noble libraries](getting-started.md#the-two-noble-libraries).

### `hub could not negotiate the v3 Noise handshake and legacyHub is not set`

The server is older than protocol v3. Update it. When you cannot, read about the
[legacy handshake](handshake.md#legacy-handshake). The same message appears when you set
`maxProtocolVersion` below 3.

### `this node requires the v3 Noise handshake`

You set `legacyHub` together with `maxProtocolVersion` below 3, and the server accepts protocol
v3 only. Remove both options.

### `connection refused before handshake completed (close code 1006)`

The browser or Node.js did not reach the server. Check the host, the port and the firewall. An
`https://` page cannot open `ws://` to another machine: use `ssl: true` and a server with TLS.

### An error that `importKey` or `digest` is undefined

The page is on plain `http://` and not on `localhost`, so the browser hides `crypto.subtle`.
Serve it over `https://`.

## The connection opens and closes at once

`onHiveConnected` runs, then `onHiveDisconnected`, and no error arrives. The server log tells
the reason. The usual one is a changed static
key:

```text
client Noise static key contradicts the pinned key
```

[The server pins your key](handshake.md#the-server-pins-your-key) has the two fixes: keep the
key, or reset the pin.

The other reason is a message above 65518 bytes, such as long audio in base64. The server log
then has `rejecting invalid Noise transport message`. Send shorter messages
([issue 53](https://github.com/JarbasHiveMind/HiveMind-js/issues/53)).

## The connection stays open and no reply comes

1. Read the server log. This line means that the client may not send the type:

   ```text
   policy denied 'recognizer_loop:utterance' ... (recognizer_loop:utterance not in allowed_types)
   ```

   Allow it with `hivemind-core allow-msg recognizer_loop:utterance NODE_ID`. The server uses
   the change at once.
2. When the log has no such line, check that the assistant behind hivemind-core runs. Look at
   `onMycroftMessage` for messages that are not speech.

## Known limits

- A message above 65518 bytes ends a protocol v3 connection, in both directions
  ([issue 53](https://github.com/JarbasHiveMind/HiveMind-js/issues/53)).
- Binary messages have no public API on protocol v3
  ([issue 49](https://github.com/JarbasHiveMind/HiveMind-js/issues/49)).
- A refusal after the handshake gives no error
  ([issue 50](https://github.com/JarbasHiveMind/HiveMind-js/issues/50)).
- The TypeScript declarations are not complete
  ([issue 51](https://github.com/JarbasHiveMind/HiveMind-js/issues/51)).

---
[← Binary messages](binary.md) · [Home](index.md) · [Testing →](testing.md)
