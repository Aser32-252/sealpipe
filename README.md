# sealpipe

A bidirectional authenticated and encrypted socket tunnel with **zero external dependencies** (built exclusively on standard Node.js ≥ 20 modules: `node:crypto`, `node:net`, `node:tls`, `node:stream`, `node:fs`, `node:util`).

Any external application or CLI tool (written in Bash, Python, Go, Rust, C, `curl`, `psql`, etc.) connects to a plain local Unix domain socket (`.sock`) or local TCP port, while mutual authentication, encryption, stream multiplexing, and integrity verification happen transparently underneath.

---

## Architecture & Security

The core library consists of five self-contained ESM modules:
- **[crypto.mjs](./crypto.mjs)** — cryptographic primitives, `Ed25519` keys / `authorized_keys`, `CipherState.ratchet()` key rotation (`HKDF-SHA256`, `AES-256-GCM`), encrypted frame headers (`AES-256-CTR`), and a streaming $O(N)$ frame parser.
- **[transport.mjs](./transport.mjs)** — pluggable carrier transports (`tcp://`, `tls://`, `ws://`, `wss://` per RFC 6455) and shared-port HTTP backend routing (`--fallback`).
- **[tunnel.mjs](./tunnel.mjs)** — `TunnelSocket extends Duplex`, `createServer`, and `connect`. Includes randomized handshake sizing, automatic `MSG_REKEY` key rotation, idle `keepalive` jitter, and authenticated half-close (`MSG_EOF`).
- **[mux.mjs](./mux.mjs)** — `MuxSession` / `MuxStream` multiplexer with per-stream flow-control windows (`256 KiB`) and datagram framing (`MUX_DGRAM`) over a single persistent connection.
- **[cli.mjs](./cli.mjs)** — unified command-line tool: key generation (`keygen`), Unix/TCP socket forwarding (`server` / `client`, including multiplexed `-M / --mux` mode), and raw binary pipes (`--stdio`).

### Protocol Properties
- **Forward Secrecy (PFS):** fresh ephemeral `X25519` keypairs are generated for every session.
- **Mutual Authentication (`Ed25519`):** clients verify pinned server public keys, and servers verify client public keys against `authorized_keys`.
- **Identity Confidentiality:** static public keys and signatures of both peers are transmitted strictly inside encrypted handshake payloads.
- **Replay, Reflection & Truncation Protection:**
  - `Client → Server` and `Server → Client` directions derive distinct keys and `ivSalt` values via `HKDF`, using deterministic 96-bit nonces (`ivSalt XOR seq`) and `AAD` binding frame type, length, and sequence number.
  - Clean stream closure requires an authenticated `MSG_EOF` frame — unexpected carrier disconnects raise `ERR_TUNNEL_TRUNCATED`.

---

## Quick Start (CLI)

### 1. Generate Keys & Authorize Client
```bash
node cli.mjs keygen -o ./keys/server -n prod-server
node cli.mjs keygen -o ./keys/client -n workstation

# Add client public key to the server's authorized_keys list
cat ./keys/client.pub >> ./keys/authorized_keys
```

### 2. Local Socket Forwarding (for Any External Application)
On the server, forward incoming tunnel streams to an internal TCP port or Unix `.sock`:
```bash
node cli.mjs server \
  -l :5001 \
  -k ./keys/server.key \
  -a ./keys/authorized_keys \
  -t 127.0.0.1:8080 \
  --mux
```

On the client, expose a local Unix socket `/tmp/app.sock` (or local TCP port `-l 127.0.0.1:9000`):
```bash
node cli.mjs client \
  -c 203.0.113.10:5001 \
  -k ./keys/client.key \
  -s ./keys/server.pub \
  -l /tmp/app.sock \
  --mux
```

Any application can now talk directly to `/tmp/app.sock` (each connection is isolated inside its own multiplexed stream):
```bash
curl --unix-socket /tmp/app.sock http://localhost/api/status
```

### 3. Direct Binary Pipe (`--stdio`)
```bash
# Receiver:
node cli.mjs server -l :5001 -k ./keys/server.key -a ./keys/client.pub --stdio --once > archive.tar.zst

# Sender:
node cli.mjs client -c 127.0.0.1:5001 -k ./keys/client.key -s ./keys/server.pub --stdio < archive.tar.zst
```

### 4. JSON / JSONC Configuration File (`-c / --config`)
Supports `//` and `/* */` comments, trailing commas, and relative path resolution from the config file directory (CLI flags passed alongside `-c` take precedence):
```json
{
  "role": "server",
  "listen": ":5001",
  "key": "./keys/server.key",
  "auth": "./keys/authorized_keys",
  "target": "127.0.0.1:8080",
  "mux": true
}
```
```bash
node cli.mjs -c ./server.json
```

---

## Node.js API (`tunnel.mjs`)

```js
import { createServer, connect, generateIdentity } from './tunnel.mjs';

const serverKey = generateIdentity('server');
const clientKey = generateIdentity('worker-1');

const server = createServer({
  key: serverKey,
  authorizedKeys: [clientKey],
}, (socket) => {
  console.log('Connected peer:', socket.peerComment, socket.peerFingerprint);
  socket.pipe(socket);
});

server.listen(':5001');

const client = connect({
  endpoint: '127.0.0.1:5001',
  key: clientKey,
  serverPublicKey: serverKey,
});

client.end('Hello over encrypted Duplex stream!\n');
client.pipe(process.stdout);
```

---

## Acknowledgments

Special thanks to **Jing Lee** for detailed architectural reviews and protocol design ideas: stream and datagram multiplexing, automatic session key ratcheting, and pluggable TLS/WebSocket transport support.
