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

## Create the credentials

On the machine that runs hivemind-core, add one client for each page or program:

```bash
hivemind-core add-client --name my-node-client --allow recognizer_loop:utterance
```

```text
Credentials added to database!

Node ID: 2
Admin Privileges: False
Friendly Name: my-node-client
Access Key: 01645b17eb59ee04684e85f357669019
Password: 67f9abdd7eee7ab2e7348b902271a101
Allowed Message Types: recognizer_loop:utterance
```

Your values are different. The server admits only the message types that you name with
`--allow`. For a client that exists, use its node ID:
`hivemind-core allow-msg recognizer_loop:utterance NODE_ID`.

## In Node.js

You need Node.js 20 or later. The package is not on npm, so install it from a clone:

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
hivemind.onMycroftMessage = () => {};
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

This output is from a test server that repeats what you say. Your assistant answers with its
own words:

```text
HiveMind: HELLO received
HiveMind: HANDSHAKE request received
HiveMind: starting protocol v3 handshake: Noise_XXpsk2_25519_ChaChaPoly_SHA256
HiveMind: protocol v3 Noise session established
HiveMind: HELLO sent — Connected
speak: You said: tell me a joke
HiveMind disconnected
```

Two facts about Node.js:

- The key file is necessary. The library keeps its static key in memory only. A second run
  without `noiseStaticKey` presents another key, and the server refuses it. See
  [key pinning](handshake.md#the-server-pins-your-key).
- The client uses the global `WebSocket`. When your Node.js version has none, install `ws` and
  add `globalThis.WebSocket = require('ws');` before `connect()`.

An ES module program imports the same names:
`import { JarbasHiveMind } from 'hivemind-js';`.

## In a web page

Save this page as `index.html`, and put your access key and password in the `connect` line:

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

Browsers have no ChaCha20-Poly1305 and no argon2id. The client reads both from
`globalThis.HiveMindNoble` at the time that you call `connect()`. Set that global first, as the
page above does, or put the same three lines in your bundle.

Without the two libraries, the client offers AES-GCM only, and it cannot derive a key from the
password. It then needs the `psk` option. See
[the password and the PSK](handshake.md#the-password-and-the-psk).

### Pages on https

A browser does not let an `https://` page open a `ws://` connection. The server must have
TLS. Then pass `{ ssl: true }` as the sixth argument, or put the scheme in the host:
`connect('wss://assistant.example.org', 5678, ...)`.

A page on plain `http://` works on `localhost` only, because browsers hide `crypto.subtle`
from other plain pages.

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
