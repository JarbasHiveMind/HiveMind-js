# Troubleshooting
<!-- agent-hint
covers: the common errors that the client reports, each with its cause and its fix
source: static/js/hivemind.js:JarbasHiveMind.prototype._onWsClose, static/js/hivemind.js:JarbasHiveMind.prototype._resolveNoisePsk
generated: no
verify: for t in 'credentials rejected by server' 'refused before handshake completed' 'no PSK can be derived' 'handshake not complete'; do grep -q "$t" static/js/hivemind.js || exit 1; done
see: testing.md
-->

Find the message that you see, and do the fix next to it. `onHiveError` gets most messages.
Two of them go to the console only, and the text says which.

## The connection never opens

### `credentials rejected by server (close code 1008): invalid api key`

The access key is wrong, or the client was deleted on the server. Compare it with
`hivemind-core list-clients`. A `username` that contains `:` gives the same message, because the
server reads the text after the first `:` as the access key.

### `credentials rejected by server (close code 1008): invalid authorization`

The `username` or the access key is empty.

### `credentials rejected by server (close code 1008): password below strength policy`

The password that the server holds for this client is too weak for the server. Delete that
client on the server, and add it again with a stronger password.

### `credentials rejected by server (close code 1008): too many failed handshakes`

The server saw too many failed handshakes from this access key or address. Correct the
password, wait, and connect again.

### `Noise handshake authentication failure (wrong PSK/password or tampered negotiation)`

The password is wrong. A wrong `psk` option gives the same message. A PSK is valid for one
server only.

### `credentials rejected by server (close code 1008): handshake failure: InvalidTag`

This message comes with the `serverNoiseKey` option. One of these values does not match: the
key of the server, the password, or the static key of this client. When you did not change the
server, find out why its key changed before you connect again. For the static key of the client,
see [the server pins your key](handshake.md#the-server-pins-your-key).

### `server Noise static key mismatch — possible man-in-the-middle`

The `serverNoiseKey` option does not match the key of the server. Find out why before you
connect again.

### `server offers protocol v3 (Noise) but no PSK can be derived`

This message is in the console only. The client has no `psk` option, and it cannot derive one.
In a web page, set `globalThis.HiveMindNoble` before you call `connect()`. See
[the two @noble libraries](getting-started.md#the-two-noble-libraries). In Node.js, compare your
version with the one in [Getting started](getting-started.md#in-nodejs), because an older version
cannot load the two libraries with `require()`. Also check that `connect()` got the password.

### `could not negotiate the v3 Noise handshake and legacyHub is not set`

This message is in the console only, and `onHiveError` gets
`connection refused before handshake completed`. The client cannot run protocol v3 with this
server. There are these causes:

- The client has no PSK. See the message above.
- `maxProtocolVersion` is below 3.
- The server is older than protocol v3. Update it. When you cannot, read about the
  [legacy handshake](handshake.md#legacy-handshake).

### `this node requires the v3 Noise handshake`

You set `legacyHub`, and the client used the legacy handshake with a server that accepts
protocol v3 only. Remove `legacyHub` and a `maxProtocolVersion` below 3. Then make sure that
the client has a PSK.

### `connection refused before handshake completed (close code 1006)`

The browser or Node.js did not reach the server. Check the host, the port and the firewall. An
`https://` page cannot use `ws://` to another machine: use `ssl: true` and a server with TLS.

### An error that names `importKey` or `digest`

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

The log can show one of these causes instead:

- Your client sent a message above 65518 bytes, such as long audio in base64. The server log then
  has `rejecting invalid Noise transport message`. Send shorter messages
  ([issue 53](https://github.com/JarbasHiveMind/HiveMind-js/issues/53)).
- Your client sent a `broadcast`, `propagate`, `escalate`, `query` or `cascade` message without
  the permission for it. The server closes the connection with code 4003. The server log then has
  `illegal action`, `without escalate permission` or `without propagate permission`.

Only an administrator client can send `broadcast`. A client from `add-client` is not an
administrator by default, and `hivemind-core make-admin NODE_ID` makes it one. A new client has
the permission for the other four types. When the operator removes it,
`hivemind-core allow-propagate NODE_ID` gives it back for `propagate` and `cascade`.
`hivemind-core allow-escalate NODE_ID` gives it back for `escalate` and `query`.

## The connection closes after a long reply

`onHiveError` gets a message with
`Noise transport message rejected (tampered, replayed or out-of-order)`. A message above 65000
bytes from hivemind-core causes this: the server splits it, and the client cannot join the
parts. A changed or repeated frame gives the same message.

## The connection stays open and no reply comes

1. Read the server log. A line with these words means that the client may not send the type:

   ```text
   policy denied 'recognizer_loop:utterance'
   ```

   Allow it with `hivemind-core allow-msg recognizer_loop:utterance NODE_ID`. The server reads
   the change at most 5 seconds later, and the client does not have to connect again. The client
   also gets a `hive.policy.denied` message at
   `onMycroftMessage`.
2. When the log has no such line, check that hivemind-core has an agent and that the agent
   runs. Look at `onMycroftMessage` for messages that are not speech.

## Known limits

- On protocol v3, a message above 65518 bytes to the server ends the connection. A message
  above 65000 bytes from the server ends it too
  ([issue 53](https://github.com/JarbasHiveMind/HiveMind-js/issues/53)).
- Binary messages have no public API on protocol v3
  ([issue 49](https://github.com/JarbasHiveMind/HiveMind-js/issues/49)).
- A refusal after the handshake gives no error
  ([issue 50](https://github.com/JarbasHiveMind/HiveMind-js/issues/50)).
- The TypeScript declarations are not complete
  ([issue 51](https://github.com/JarbasHiveMind/HiveMind-js/issues/51)).

---
[← Binary messages](binary.md) · [Home](index.md) · [Testing →](testing.md)
