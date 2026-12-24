# Getting started
<!-- agent-hint
covers: how to send a first message from a web page and from a Node.js program
source: static/js/hivemind.js:JarbasHiveMind.prototype.connect, package.json
generated: no
verify: node -e "const m = require('./static/js/hivemind.js'); if (!m.JarbasHiveMind.prototype.sendUtterance) process.exit(1)"
see: api.md
-->

This page takes you from nothing to a reply of your assistant, first in Node.js and then in a
web page.

## Start a server

The client needs hivemind-core, and hivemind-core needs an agent that answers. Without an
agent, a question gets no answer. Install a prerelease of the server, because the stable 4.0.0
is older than protocol v3 and does not start with `bitstring` 5 or later:

```bash
uv venv && . .venv/bin/activate
uv pip install --prerelease=allow hivemind-core
```

[Install and run a server](https://github.com/JarbasHiveMind/HiveMind-core/blob/dev/docs/install-and-run.md)
shows how to set the agent and run `hivemind-core listen`.

## Create the credentials

On the machine that runs hivemind-core, add one client for each page or program:

```bash
hivemind-core add-client --name my-node-client --allow recognizer_loop:utterance
```

The command prints one line that names the database backend, and then these lines. `NODE_ID`,
`ACCESS_KEY` and `PASSWORD` stand for your values:

```text
Credentials added to database!

Node ID: NODE_ID
Admin Privileges: False
Friendly Name: my-node-client
Access Key: ACCESS_KEY
Password: PASSWORD
Allowed Message Types: recognizer_loop:utterance
```

The server admits only the `bus` message types that you allow. Without `--allow`, a client has
none. To allow a type for a client that exists, use its node ID:
`hivemind-core allow-msg recognizer_loop:utterance NODE_ID`.

## In Node.js

You need Node.js 22.12 or later, or 20.19 or later in the 20 series. The package is not on npm,
so install it from a clone inside your project folder. npm then installs the two `@noble`
libraries with it:

```bash
mkdir my-app && cd my-app
npm init -y
git clone https://github.com/JarbasHiveMind/HiveMind-js
npm install ./HiveMind-js
```

Save this program as `chat.js`:

```javascript
const fs = require('node:fs');
const crypto = require('node:crypto');
const { JarbasHiveMind } = require('hivemind-js');

const [host, port, accessKey, password] = process.argv.slice(2);

// hivemind-core pins the static key of a client, so keep one key per access key.
const keyFile = 'noise.key';
if (!fs.existsSync(keyFile)) {
    fs.writeFileSync(keyFile, crypto.randomBytes(32).toString('hex'), { mode: 0o600 });
}

const hivemind = new JarbasHiveMind();
hivemind.onHiveConnected = () => hivemind.sendUtterance('tell me a joke');
hivemind.onMycroftMessage = (msg) => {
    // The server sends this type when it refuses your message.
    if (msg.type === 'hive.policy.denied') console.error('denied:', msg.data.reason);
};
hivemind.onMycroftSpeak = (msg) => {
    console.log('speak:', msg.data.utterance);
    hivemind.ws.close();
};
hivemind.onHiveError = (err) => console.error(err.message);

hivemind.connect(host, Number(port), 'my-node-client', accessKey, password, {
    noiseStaticKey: fs.readFileSync(keyFile, 'utf8'),
});
```

Run it with the values that `add-client` printed:

```bash
node chat.js 127.0.0.1 5678 ACCESS_KEY PASSWORD
```

When the assistant answers, the program prints these lines and ends. `REPLY` stands for the
words of your assistant:

```text
HiveMind: HELLO received
HiveMind: HANDSHAKE request received
HiveMind: starting protocol v3 handshake: Noise_XXpsk2_25519_ChaChaPoly_SHA256
HiveMind: protocol v3 Noise session established
HiveMind: HELLO sent — Connected
speak: REPLY
HiveMind disconnected
```

Two facts about Node.js:

- The key file is necessary. Without `localStorage`, the library keeps its static key in memory
  only. A second run without `noiseStaticKey` presents another key, and the server refuses it.
  See [key pinning](handshake.md#the-server-pins-your-key).
- The client uses the global `WebSocket`. When your Node.js version has none, install `ws` and
  add `globalThis.WebSocket = require('ws');` before `connect()`.

An ES module program imports the same names:
`import { JarbasHiveMind } from 'hivemind-js';`.

## In a web page

Add a second client for the page. The server pins the key of the Node.js program to the first
client, so the page cannot use the same credentials:

```bash
hivemind-core add-client --name my-page --allow recognizer_loop:utterance
```

Save this page as `index.html`, and put the access key and password of the second client in the
`connect` line:

```html
<!DOCTYPE html>
<html>
<body>
<ul id="log"></ul>
<script src="https://cdn.jsdelivr.net/gh/JarbasHiveMind/HiveMind-js@4e57ec2fc77d6a8e5d6b94c2676790b29c62f797/static/js/hivemind.js"></script>
<script type="module">
  import { chacha20poly1305 } from 'https://esm.sh/@noble/ciphers@2/chacha.js';
  import { argon2id } from 'https://esm.sh/@noble/hashes@2/argon2.js';
  globalThis.HiveMindNoble = { chacha20poly1305, argon2id };

  const log = (text) => {
    const item = document.createElement('li');
    item.textContent = text;
    document.getElementById('log').append(item);
  };

  const hivemind = new JarbasHiveMind();
  hivemind.onHiveConnected = () => hivemind.sendUtterance('tell me a joke');
  hivemind.onMycroftSpeak = (msg) => log(msg.data.utterance);
  hivemind.onHiveError = (err) => log(err.message);

  hivemind.connect('127.0.0.1', 5678, 'my-page', 'ACCESS_KEY', 'PASSWORD');
</script>
</body>
</html>
```

Serve the folder and open `http://localhost:8000`:

```bash
python3 -m http.server 8000 --bind 127.0.0.1
```

The page shows the reply. The browser keeps the static key in `localStorage`, so a reload
connects again with the same key.

Anyone who can read the page can read an access key and password that you write in it. For a
page that other people open, ask for them in a form, as
[HiveMind-webchat](https://github.com/JarbasHiveMind/HiveMind-webchat) does.

### The two @noble libraries

Browsers have no ChaCha20-Poly1305 and no argon2id in Web Crypto. The client reads both from
`globalThis.HiveMindNoble` during the handshake. Set that global before you call `connect()`,
as the page above does, or put the same three lines in your bundle.

Without the two libraries, the client offers AES-GCM only, and it cannot derive the key that
hivemind-core uses from the password. It then needs the `psk` option. See
[the password and the PSK](handshake.md#the-password-and-the-psk).

### Pages on https

A browser does not let an `https://` page open a `ws://` connection to another machine. The
server must have TLS. Then pass `{ ssl: true }` as the sixth argument, or put the scheme in the
host: `connect('wss://assistant.example.org', 5678, ...)`.

A page on plain `http://` works on `localhost` and `127.0.0.1` only, because browsers hide
`crypto.subtle` from other plain pages.

### Without a script tag

A page can import the ES module:

```html
<script type="module">
  import { JarbasHiveMind } from './static/js/hivemind.mjs';
</script>
```

Serve `hivemind.mjs` and `hivemind.js` from the same folder. The module loads the script and
reads its exports from `globalThis.HiveMindJS`.

---
[Home](index.md) · [API reference →](api.md)
