# Messages
<!-- agent-hint
covers: the format of a HiveMessage, and which message types the client sends and handles
source: static/js/hivemind.js:JarbasHiveMind.prototype._wrap, static/js/hivemind.js:JarbasHiveMind.prototype._handleUserMessage
generated: no
verify: node -e "const h = new (require('./static/js/hivemind.js').JarbasHiveMind)(); if (Object.keys(h._wrap('bus', {})).join() !== 'msg_type,payload,metadata,route,node,target_site_id,target_pubkey,source_peer') process.exit(1)"
see: binary.md
-->

Read this page to send something other than text, or to read what arrives. The JSON shown here
is the content before encryption.

## Example

Send any bus message to the assistant:

```javascript
await hivemind.sendMessage({
    msg_type: 'bus',
    payload: {
        type: 'mycroft.stop',
        data: {},
        context: { session: { session_id: hivemind._sessionId } },
    },
    metadata: {}, route: [], node: null,
    target_site_id: null, target_pubkey: null, source_peer: null,
});
```

The server must allow the type for this client:
`hivemind-core allow-msg mycroft.stop NODE_ID`. The
context carries the session ID of this connection, as `sendUtterance` does.

## The envelope

| Field | Type | Description |
| :--- | :--- | :--- |
| `msg_type` | string | The type of the message, see the next table |
| `payload` | object or string | The content |
| `metadata` | object | Extra keys and values |
| `route` | array | The nodes that the message passed |
| `node` | string or null | The node that sent the message |
| `target_site_id` | string or null | Deliver to one site only |
| `target_pubkey` | string or null | Deliver to one node only |
| `source_peer` | string or null | The connection that the message came from |

## Message types

| Type | Meaning | When it arrives at this client |
| :--- | :--- | :--- |
| `bus` | A message of the assistant bus | `onMycroftMessage`, and `onMycroftSpeak` for a reply |
| `broadcast` | From a server to all its clients | `onHiveBroadcast` |
| `propagate` | To all nodes, up and down | `onHivePropagate` |
| `intercom` | From one satellite to another | `onHiveIntercom`. The payload is not decrypted |
| `ping` | Finds the nodes of the mesh | `onHivePing`. The client does not answer by itself |
| `hello`, `shake` | The handshake | Handled by the client |
| `bin` | Binary data, see [Binary messages](binary.md) | Dropped |
| `escalate` | To the servers above | Dropped |
| `query` | Like `escalate`, and the first node that knows the answer replies | Dropped |
| `cascade` | Like `propagate`, and each node can reply | Dropped |
| `shared_bus` | A satellite shares its own bus traffic | Dropped |
| `rendezvous` | Messages that a server keeps for a node that is offline | Dropped |

"Dropped" means that the client decrypts the message and calls no hook.

When hivemind-core refuses a `bus` message of this client, it answers with a `bus` message of
type `hive.policy.denied`. `data.denied_type` names the refused type, and `data.reason` says
why. It reaches `onMycroftMessage`.

## The connection address

The client opens this address, with the Base64 text percent-encoded:

```text
ws://HOST:PORT?authorization=BASE64(username:accessKey)
```

The access key identifies the client. The password never leaves the client.

## What the client says about itself

The encrypted `hello` message holds a random session ID for each connection, and the site ID
`browser`. The client has no option for another site ID. `sendUtterance` and `sendAudioB64` put
the session ID in the message context.

---
[← Handshake and keys](handshake.md) · [Home](index.md) · [Binary messages →](binary.md)
