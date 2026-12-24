'use strict';

// '3rdparty' is the message type for applications of other people. HiveMind gives
// its payload no meaning, and no HiveMind package sends it.

const { test } = require('node:test');
const assert = require('node:assert/strict');

let lastWs = null;
globalThis.WebSocket = class {
    constructor() { this.sent = []; lastWs = this; }
    send(data) { this.sent.push(data); }
    close() {}
};

const {
    JarbasHiveMind, PasswordHandShake, encryptAesGcm, encryptAesGcmBin, decryptAesGcm,
    encodeBitstring, decodeBitstring, MSG_TYPE_TO_INT, INT_TO_MSG_TYPE
} = require('../static/js/hivemind.js');

const PASSWORD = 'correct-horse-battery-staple-42';
const PAYLOAD = { app: 'chess', move: 'e4' };
const inject = (ws, data) => ws.onmessage({ data: typeof data === 'object' && !(data instanceof ArrayBuffer)
    ? JSON.stringify(data) : data });

async function connected(binarize) {
    const hivemind = new JarbasHiveMind();
    hivemind.thirdParty = [];
    hivemind.bus = [];
    hivemind.onHiveConnected = () => {};
    hivemind.onHiveThirdParty = (msg) => hivemind.thirdParty.push(msg.payload);
    hivemind.onMycroftMessage = (msg) => hivemind.bus.push(msg);
    hivemind.connect('localhost', 5678, 'user', 'access-key', PASSWORD, { legacyHub: true });
    const ws = lastWs;
    ws.onopen();
    await inject(ws, { msg_type: 'hello', payload: { node_id: 'node-1' } });
    await inject(ws, { msg_type: 'shake', payload: {
        handshake: true, binarize, encodings: ['JSON-HEX'], ciphers: ['AES-GCM'] } });
    const server = new PasswordHandShake(PASSWORD);
    const { envelope } = await server.generateHandshake();
    server.receiveHandshake(JSON.parse(ws.sent[ws.sent.length - 1]).payload.envelope);
    await inject(ws, { msg_type: 'shake', payload: { envelope, encoding: 'JSON-HEX', cipher: 'AES-GCM' } });
    return { hivemind, ws, key: hivemind._sessionKey };
}

test('a binary frame carries the type as code 11', async () => {
    assert.equal(MSG_TYPE_TO_INT['3rdparty'], 11);
    assert.equal(INT_TO_MSG_TYPE[11], '3rdparty');

    const decoded = await decodeBitstring(encodeBitstring('3rdparty', JSON.stringify(PAYLOAD), {}));

    assert.equal(decoded.msgType, '3rdparty');
    assert.deepEqual(JSON.parse(decoded.payload), PAYLOAD);
});

test('a text frame reaches onHiveThirdParty', async () => {
    const { hivemind, ws, key } = await connected(false);

    await inject(ws, await encryptAesGcm(key, JSON.stringify({ msg_type: '3rdparty', payload: PAYLOAD })));

    assert.deepEqual(hivemind.thirdParty, [PAYLOAD]);
    assert.deepEqual(hivemind.bus, []);
});

test('a binary frame reaches onHiveThirdParty', async () => {
    const { hivemind, ws, key } = await connected(true);

    // the frame is built with the numeric code, as a server does
    const bus = encodeBitstring('bus', JSON.stringify(PAYLOAD), {});
    const frame = await encryptAesGcmBin(key, withTypeCode(bus, 11));
    await inject(ws, frame.buffer);

    assert.deepEqual(hivemind.thirdParty, [PAYLOAD]);
    assert.deepEqual(hivemind.bus, []);
});

test('a type with no binary code is not sent as a 3rdparty frame', async () => {
    assert.throws(() => encodeBitstring('intercom', '{}', {}), /intercom has no binary type code/);

    const { hivemind, ws, key } = await connected(true);
    await hivemind.sendMessage({ msg_type: 'intercom', payload: PAYLOAD });

    const sent = JSON.parse(await decryptAesGcm(key, JSON.parse(ws.sent[ws.sent.length - 1])));
    assert.deepEqual(sent, { msg_type: 'intercom', payload: PAYLOAD });
});

// Replace the 5-bit type code of an unversioned frame.
function withTypeCode(frame, code) {
    let bits = Array.from(frame, (byte) => byte.toString(2).padStart(8, '0')).join('');
    const type = bits.indexOf('1') + 2;
    bits = bits.slice(0, type) + code.toString(2).padStart(5, '0') + bits.slice(type + 5);
    return Uint8Array.from(bits.match(/.{8}/g), (byte) => parseInt(byte, 2));
}
