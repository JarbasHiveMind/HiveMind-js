# Binary messages
<!-- agent-hint
covers: how to send and receive raw audio and other bytes, and the layout of a binary frame
source: static/js/hivemind.js:encodeBitstring, static/js/hivemind.js:decodeBitstring, static/js/hivemind.js:JarbasHiveMind.prototype._handleBinaryWsMessage
generated: no
verify: node --test test/binary.test.js test/metadata-limit.test.js
see: troubleshooting.md
-->

A `bin` message carries bytes, such as microphone audio, without base64. This page shows how to
send and receive one, and the frame layout.

The client has no public method and no hook for `bin` messages on a protocol v3 session
([issue 49](https://github.com/JarbasHiveMind/HiveMind-js/issues/49)). The two examples use
names that start with `_`. Those names can change in any version, so load the client at a fixed
commit.

## Send audio

```javascript
const frame = encodeBitstring('bin', pcmBytes,
    { sample_rate: 16000, sample_width: 2 }, BIN_TYPES.RAW_AUDIO);
const encrypted = await hivemind._noiseTransport.encryptFrame(frame);
hivemind.ws.send(encrypted.buffer);
```

`pcmBytes` is a `Uint8Array` of signed 16-bit little-endian samples at 16 kHz, mono, without a
WAV header. A script tag defines `encodeBitstring` and `BIN_TYPES` as globals. In Node.js,
take them from `require('hivemind-js')`.

The server denies binary frames from a client that has no allowed message type. hivemind-core
also needs a binary plugin that uses the audio. Without one, its default handler logs a line
like this one and does nothing else, where `N` is the number of bytes:

```text
Ignoring received binary audio input: N bytes at sample_rate: 16000
```

One frame to the server holds at most 65518 bytes, about two seconds of this audio. A larger
frame ends the connection
([issue 53](https://github.com/JarbasHiveMind/HiveMind-js/issues/53)).

`_sendEncryptedBinary` works in a legacy session only.

## Receive audio

```javascript
const dispatch = hivemind._handleUserMessage;
hivemind._handleUserMessage = function (msg) {
    if (msg.msg_type === 'bin' && msg.bin_type === BIN_TYPES.TTS_AUDIO) {
        console.log('audio bytes:', msg.payload.length, msg.metadata);
        return;
    }
    dispatch.call(this, msg);
};
```

`msg.payload` is a `Uint8Array`.

hivemind-core splits a message above 65000 bytes into several frames. The client cannot join
them, and it closes the connection. This limit applies to audio from the server too.

## Binary types

| Value | Name | Content |
| :--- | :--- | :--- |
| 0 | `UNDEFINED` | Not specified |
| 1 | `RAW_AUDIO` | A chunk of microphone audio |
| 2 | `NUMPY_IMAGE` | An image as a NumPy array |
| 3 | `FILE` | A file |
| 4 | `STT_AUDIO_TRANSCRIBE` | A full sentence. The server returns the text |
| 5 | `STT_AUDIO_HANDLE` | A full sentence. The server transcribes it and acts on it |
| 6 | `TTS_AUDIO` | Synthesized speech to play |

## The frame layout

`encodeBitstring(msgType, payload, metadata, binType, versioned)` returns the frame, and
`await decodeBitstring(bytes)` returns `{ msgType, payload, metadata, binType }`. Bits go from
the highest to the lowest in each byte.

| Field | Size | Note |
| :--- | :--- | :--- |
| Padding | 0 to 7 bits | Zeros that fill the first byte |
| Marker | 1 bit | Always 1. It ends the padding |
| Versioned | 1 bit | 1 when the next field is present |
| Protocol version | 8 bits | Only when `versioned` is set |
| Message type | 5 bits | `MSG_TYPE_TO_INT` has the codes |
| Compressed | 1 bit | The client reads compressed frames and never writes them |
| Metadata length | 8 bits | In bytes |
| Metadata | 0 to 255 bytes | JSON |
| Binary type | 4 bits | Only for `bin` |
| Payload | the rest | Bytes for `bin`, JSON text for other types |

Metadata above 255 bytes throws an error. `intercom` has no code, so it cannot go in a binary
frame. `encodeBitstring` does not throw for it: it writes the unassigned code 11, and
`decodeBitstring` refuses that frame.

## Binary frames in a legacy session

A legacy server can offer `binarize`. `sendMessage` then sends each message in this layout,
encrypted with AES-GCM: a 16-byte nonce, the ciphertext and a 16-byte tag. A protocol v3
session does not use `binarize`. There, the first byte of each decrypted frame says whether
JSON (`0`) or a binary frame (`1`) follows.

---
[← Messages](protocol.md) · [Home](index.md) · [Troubleshooting →](troubleshooting.md)
