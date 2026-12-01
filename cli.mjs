#!/usr/bin/env node
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { parseArgs } from 'node:util';
import {
  MuxSession,
  bridgeSockets,
  connect,
  createServer,
  formatEndpoint,
  formatError,
  generateIdentity,
  loadAuthorizedKeys,
  loadJsonConfig,
  loadPrivateKey,
  parseEndpoint,
  prepareUnixSocketPath,
  resolveEndpointFromConfig,
  resolveKeySpecFromConfig,
  resolvePathFromConfig,
} from './tunnel.mjs';

const HELP_TEXT = `Usage:
  node cli.mjs <command> [options]
  node cli.mjs -c <config.json> [overrides]

Commands:
  keygen    Generate an Ed25519 identity keypair (.key + .pub)
  server    Start encrypted tunnel server (forward to --target socket/port or --stdio)
  client    Start encrypted tunnel client (expose local --listen socket/port or --stdio)

Examples:
  # 1. Generate server & client keys and authorize client
  node cli.mjs keygen --out ./keys/server --name prod-server
  node cli.mjs keygen --out ./keys/client --name my-laptop
  cat ./keys/client.pub >> ./keys/authorized_keys

  # 2. Local Unix/TCP socket tunnel (programs just write to /tmp/app.sock!)
  node cli.mjs server -l :5001 -k ./keys/server.key -a ./keys/authorized_keys -t 127.0.0.1:8080
  node cli.mjs client -c 127.0.0.1:5001 -k ./keys/client.key -s ./keys/server.pub -l /tmp/app.sock

  # 3. Launch from a JSON/JSONC config file
  node cli.mjs -c ./server.json

Options (keygen):
  -o, --out <prefix>       Output path prefix (creates <prefix>.key and <prefix>.pub)
  -n, --name <comment>     Optional key label/comment
  -f, --force              Overwrite existing key files

Options (server):
  -c, --config <file>      Load server settings from JSON / JSONC config file
  -l, --listen <endpoint>  Listen address (:5001, ws://:5001/ws, wss://:443/secret, or /path.sock)
  -k, --key <file>         Server private key (.key)
  -a, --auth <file>        Authorized client public keys file (authorized_keys or .pub)
  -t, --target <endpoint>  Target local TCP host:port or Unix socket to forward into
  -M, --mux                Multiplex all streams over persistent tunnel connection(s)
      --tls-cert <file>    TLS certificate PEM (for tls:// or wss:// server)
      --tls-key <file>     TLS private key PEM (for tls:// or wss:// server)
      --fallback <ep>      Fallback HTTP backend (host:port) for plain HTTP requests on shared port
      --stdio              Bridge a single client connection to stdin/stdout
      --once               With --stdio: exit after the first client session finishes
  -q, --quiet              Suppress informational logs on stderr

Options (client):
  -C, --config <file>      Load client settings from JSON / JSONC config file
  -c, --connect <endpoint> Remote server (host:port, tls://..., ws://..., wss://host:443/secret)
  -k, --key <file>         Client private key (.key)
  -s, --server-pub <file>  Expected server public key(s) (.pub)
  -l, --listen <endpoint>  Expose a local plain Unix socket (.sock) or TCP port for apps
  -M, --mux                Multiplex all local connections over one persistent tunnel
      --tls-ca <file>      Custom CA certificate PEM for verifying server TLS
      --tls-sni <domain>   Override TLS SNI hostname
      --tls-insecure       Skip X.509 TLS verification (Ed25519 tunnel auth still enforced!)
      --stdio              Bridge stdin/stdout through the tunnel (default if -l omitted)
  -q, --quiet              Suppress informational logs on stderr
`;

function die(message, showHelp = false) {
  console.error(`Error: ${message}`);
  if (showHelp) console.error(`\n${HELP_TEXT}`);
  process.exit(1);
}

function connectEndpoint(ep) {
  return ep.path
    ? net.connect({ path: ep.path, allowHalfOpen: true })
    : net.connect({ host: ep.host, port: ep.port, allowHalfOpen: true });
}

function attachStdio(tunnel, onDone) {
  let uploadDone = false;
  let downloadDone = false;
  let finished = false;

  const checkBothDone = () => {
    if (!finished && uploadDone && downloadDone) {
      finished = true;
      process.stdin.unpipe(tunnel);
      process.stdin.pause();
      onDone(null);
    }
  };

  tunnel.on('error', (err) => {
    if (!finished) {
      finished = true;
      process.stdin.unpipe(tunnel);
      process.stdin.pause();
      onDone(err);
    }
  });

  tunnel.on('finish', () => {
    uploadDone = true;
    checkBothDone();
  });

  tunnel.on('end', () => {
    downloadDone = true;
    if (process.stdin.isTTY && !process.stdout.isTTY && !tunnel.writableEnded) {
      tunnel.end();
    }
    checkBothDone();
  });

  tunnel.pipe(process.stdout, { end: false });

  if (process.stdin.isTTY && !process.stdout.isTTY) {
    // Receive-into-file mode: don't consume interactive TTY stdin
  } else {
    process.stdin.pipe(tunnel);
  }
}

function cmdKeygen(argv) {
  const { values } = parseArgs({
    args: argv,
    options: {
      out: { type: 'string', short: 'o' },
      name: { type: 'string', short: 'n', default: '' },
      force: { type: 'boolean', short: 'f', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
    strict: true,
  });

  if (values.help) {
    console.log(HELP_TEXT);
    return;
  }
  if (!values.out) {
    die('keygen requires --out <prefix> (e.g. --out ./keys/server)', true);
  }

  const privPath = `${values.out}.key`;
  const pubPath = `${values.out}.pub`;

  if (!values.force && (fs.existsSync(privPath) || fs.existsSync(pubPath))) {
    die(`Key files already exist (${privPath} / ${pubPath}). Pass --force to overwrite.`);
  }

  fs.mkdirSync(path.dirname(path.resolve(privPath)), { recursive: true });
  const id = generateIdentity(values.name);

  fs.writeFileSync(privPath, id.privateKeyPem, { mode: 0o600 });
  if (process.platform !== 'win32') {
    fs.chmodSync(privPath, 0o600);
  }
  fs.writeFileSync(pubPath, `${id.publicKeyLine}\n`, { mode: 0o644 });

  console.error(`Generated Ed25519 identity:`);
  console.error(`  Private key : ${privPath} (0600)`);
  console.error(`  Public key  : ${pubPath}`);
  console.error(`  Fingerprint : ${id.fingerprint}`);
  console.log(id.publicKeyLine);
}

function cmdServer(argv, preloadedCfg = null) {
  const { values } = parseArgs({
    args: argv,
    options: {
      config: { type: 'string', short: 'c' },
      listen: { type: 'string', short: 'l' },
      key: { type: 'string', short: 'k' },
      auth: { type: 'string', short: 'a' },
      target: { type: 'string', short: 't' },
      mux: { type: 'boolean', short: 'M' },
      'tls-cert': { type: 'string' },
      'tls-key': { type: 'string' },
      fallback: { type: 'string' },
      stdio: { type: 'boolean' },
      once: { type: 'boolean' },
      quiet: { type: 'boolean', short: 'q' },
      help: { type: 'boolean', short: 'h', default: false },
    },
    strict: true,
  });

  if (values.help) {
    console.log(HELP_TEXT);
    return;
  }

  const loaded = values.config ? loadJsonConfig(values.config) : preloadedCfg;
  const cfg = loaded ? loaded.config : {};
  const baseDir = loaded ? loaded.baseDir : process.cwd();
  const tlsBlock = cfg.tls && typeof cfg.tls === 'object' ? cfg.tls : {};

  const listen = values.listen ?? resolveEndpointFromConfig(cfg.listen, baseDir);
  const key = values.key ?? resolvePathFromConfig(cfg.key, baseDir);
  const auth = values.auth ?? resolveKeySpecFromConfig(cfg.auth ?? cfg.authorizedKeys, baseDir);
  const target = values.target ?? resolveEndpointFromConfig(cfg.target, baseDir);
  const useMux = values.mux ?? Boolean(cfg.mux);
  const tlsCert = values['tls-cert'] ?? resolvePathFromConfig(cfg.tlsCert ?? tlsBlock.cert, baseDir);
  const tlsKey = values['tls-key'] ?? resolvePathFromConfig(cfg.tlsKey ?? tlsBlock.key, baseDir);
  const fallback = values.fallback ?? resolveEndpointFromConfig(cfg.fallback, baseDir);
  const useStdio = values.stdio ?? Boolean(cfg.stdio);
  const useOnce = values.once ?? Boolean(cfg.once);
  const quiet = values.quiet ?? Boolean(cfg.quiet);

  if (!listen) die('server requires --listen <endpoint>', true);
  if (!key) die('server requires --key <server.key>', true);
  if (!auth) die('server requires --auth <authorized_keys>', true);
  if (Boolean(target) === Boolean(useStdio)) {
    die('server requires exactly one of --target <endpoint> or --stdio', true);
  }

  const log = (...args) => {
    if (!quiet) console.error(...args);
  };

  const serverId = loadPrivateKey(key);
  const authMap = loadAuthorizedKeys(auth);
  if (authMap.size === 0) {
    die(`No authorized public keys found`);
  }

  const listenEp = parseEndpoint(listen, '');
  const targetEp = target ? parseEndpoint(target, '127.0.0.1') : null;
  let activeStdioSession = false;

  const server = createServer({
    key: serverId,
    authorizedKeys: authMap,
    protocol: listenEp.protocol,
    wsPath: listenEp.wsPath,
    tlsCert,
    tlsKey,
    fallback,
  }, (tunnel) => {
    const peerLabel = tunnel.peerComment
      ? `${tunnel.peerFingerprint} (${tunnel.peerComment})`
      : tunnel.peerFingerprint;

    if (useStdio) {
      if (activeStdioSession) {
        log(`[server] Busy with an active --stdio session; rejecting extra client ${peerLabel}`);
        tunnel.destroy();
        return;
      }
      activeStdioSession = true;
      log(`[server] Client authenticated: ${peerLabel}`);

      if (useOnce) {
        server.close();
      }

      attachStdio(tunnel, (err) => {
        activeStdioSession = false;
        if (err) {
          log(`[server] Session error: ${err.message}`);
          if (useOnce) process.exit(1);
        } else {
          log(`[server] Session finished cleanly`);
          if (useOnce) process.exit(0);
        }
      });
      return;
    }

    if (useMux) {
      log(`[server:mux] Session opened from ${peerLabel}`);
      new MuxSession(tunnel, {
        initiator: false,
        onStream: (stream, _meta, accept, reject) => {
          const targetSocket = connectEndpoint(targetEp);
          targetSocket.setNoDelay?.(true);
          targetSocket.once('connect', () => {
            if (stream.destroyed) {
              targetSocket.destroy();
              return;
            }
            accept();
            bridgeSockets(stream, targetSocket);
          });
          targetSocket.once('error', (err) => {
            reject(formatError(err));
          });
        },
      });
      return;
    }

    log(`[server] Forwarding ${peerLabel} -> ${formatEndpoint(targetEp)}`);
    const targetSocket = connectEndpoint(targetEp);
    targetSocket.setNoDelay?.(true);
    bridgeSockets(tunnel, targetSocket, (err, side) => {
      log(`[server] Pipe error (${side === 'A' ? 'tunnel' : 'target'}): ${formatError(err)}`);
    });
  });

  server.on('clientError', (err, rawSocket) => {
    const addr = rawSocket?.remoteAddress ? `${rawSocket.remoteAddress}:${rawSocket.remotePort}` : 'peer';
    log(`[server] Rejected ${addr}: ${formatError(err)}`);
  });

  server.on('error', (err) => die(`Server listen error: ${formatError(err)}`));

  server.listen(listenEp, () => {
    const actual = server.address();
    const shown = typeof actual === 'string' ? `unix:${actual}` : formatEndpoint(actual);
    log(`[server] Listening on ${shown} | fingerprint ${server.fingerprint} | authorized keys: ${authMap.size}`);
  });

  const shutdown = () => {
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 1000).unref();
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

function cmdClient(argv, preloadedCfg = null) {
  const { values } = parseArgs({
    args: argv,
    options: {
      config: { type: 'string', short: 'C' },
      connect: { type: 'string', short: 'c' },
      key: { type: 'string', short: 'k' },
      'server-pub': { type: 'string', short: 's' },
      listen: { type: 'string', short: 'l' },
      mux: { type: 'boolean', short: 'M' },
      'tls-ca': { type: 'string' },
      'tls-sni': { type: 'string' },
      'tls-insecure': { type: 'boolean' },
      stdio: { type: 'boolean' },
      quiet: { type: 'boolean', short: 'q' },
      help: { type: 'boolean', short: 'h', default: false },
    },
    strict: true,
  });

  if (values.help) {
    console.log(HELP_TEXT);
    return;
  }

  const loaded = values.config ? loadJsonConfig(values.config) : preloadedCfg;
  const cfg = loaded ? loaded.config : {};
  const baseDir = loaded ? loaded.baseDir : process.cwd();
  const tlsBlock = cfg.tls && typeof cfg.tls === 'object' ? cfg.tls : {};

  const connectSpec = values.connect ?? resolveEndpointFromConfig(cfg.connect ?? cfg.server, baseDir);
  const key = values.key ?? resolvePathFromConfig(cfg.key, baseDir);
  const serverPubSpec = values['server-pub'] ?? resolveKeySpecFromConfig(
    cfg.serverPub ?? cfg.serverPublicKey ?? cfg['server-pub'],
    baseDir,
  );
  const listen = values.listen ?? (cfg.listen ? resolveEndpointFromConfig(cfg.listen, baseDir) : undefined);
  const useMux = values.mux ?? Boolean(cfg.mux);
  const tlsCa = values['tls-ca'] ?? resolvePathFromConfig(cfg.tlsCa ?? tlsBlock.ca, baseDir);
  const tlsSni = values['tls-sni'] ?? (cfg.tlsSni ?? tlsBlock.sni);
  const tlsInsecure = values['tls-insecure'] ?? Boolean(cfg.tlsInsecure ?? tlsBlock.insecure);
  const useStdio = values.stdio ?? Boolean(cfg.stdio);
  const quiet = values.quiet ?? Boolean(cfg.quiet);

  if (!connectSpec) die('client requires --connect <endpoint>', true);
  if (!key) die('client requires --key <client.key>', true);
  if (!serverPubSpec) die('client requires --server-pub <server.pub>', true);
  if (listen && useStdio) {
    die('client accepts either --listen <endpoint> or --stdio, not both', true);
  }

  const log = (...args) => {
    if (!quiet) console.error(...args);
  };

  const clientId = loadPrivateKey(key);
  const serverPub = loadAuthorizedKeys(serverPubSpec);
  const remoteEp = parseEndpoint(connectSpec, '127.0.0.1');
  const tlsClientOpts = {
    tlsCa,
    tlsServername: tlsSni,
    tlsInsecure,
  };

  // Mode 1: Local Socket Proxy (--listen /tmp/app.sock or 127.0.0.1:9000)
  if (listen) {
    const localEp = parseEndpoint(listen, '127.0.0.1');
    let unixPathToClean = null;

    let muxSession = null;
    let muxConnecting = null;

    const getMuxSession = () => {
      if (muxSession && muxSession.canOpenStreams) return Promise.resolve(muxSession);
      if (muxConnecting) return muxConnecting;

      muxConnecting = new Promise((resolve, reject) => {
        const tunnel = connect({
          ...remoteEp,
          ...tlsClientOpts,
          key: clientId,
          serverPublicKey: serverPub,
        });
        const onConnect = () => {
          tunnel.off('error', onError);
          const session = new MuxSession(tunnel, { initiator: true });
          muxSession = session;
          muxConnecting = null;
          session.once('close', () => {
            if (muxSession === session) muxSession = null;
          });
          log(`[client:mux] Persistent tunnel established -> ${formatEndpoint(remoteEp)} (${tunnel.peerFingerprint})`);
          resolve(session);
        };
        const onError = (err) => {
          muxConnecting = null;
          reject(err);
        };
        tunnel.once('secureConnect', onConnect);
        tunnel.once('error', onError);
      });
      return muxConnecting;
    };

    const localServer = net.createServer({ allowHalfOpen: true }, async (localSocket) => {
      localSocket.setNoDelay?.(true);

      if (useMux) {
        localSocket.on('error', () => {});
        localSocket.pause();
        try {
          let session = await getMuxSession();
          let stream;
          try {
            stream = await session.openStream();
          } catch (err) {
            if (err.code === 'ERR_MUX_CLOSED') {
              session = await getMuxSession();
              stream = await session.openStream();
            } else {
              throw err;
            }
          }
          if (localSocket.destroyed) {
            stream.destroy();
            return;
          }
          localSocket.resume();
          bridgeSockets(localSocket, stream);
        } catch (err) {
          log(`[client:mux] Stream error: ${formatError(err)}`);
          if (!localSocket.destroyed) localSocket.destroy();
        }
        return;
      }

      const tunnel = connect({
        ...remoteEp,
        ...tlsClientOpts,
        key: clientId,
        serverPublicKey: serverPub,
      });

      tunnel.once('secureConnect', () => {
        log(`[client] Tunnel established -> ${formatEndpoint(remoteEp)} (${tunnel.peerFingerprint})`);
      });

      bridgeSockets(localSocket, tunnel, (err, side) => {
        log(`[client] Tunnel error (${side === 'A' ? 'local' : 'remote'}): ${formatError(err)}`);
      });
    });

    localServer.on('error', (err) => die(`Local listener error: ${err.message}`));

    if (localEp.path) {
      prepareUnixSocketPath(localEp.path);
      unixPathToClean = localEp.path;
      localServer.listen(localEp.path, () => {
        log(`[client] Local socket ready at unix:${localEp.path} -> encrypted ${formatEndpoint(remoteEp)}`);
      });
    } else {
      localServer.listen(localEp.port, localEp.host, () => {
        const addr = localServer.address();
        log(`[client] Local socket ready at ${formatEndpoint(addr)} -> encrypted ${formatEndpoint(remoteEp)}`);
      });
    }

    const cleanupUnix = () => {
      if (unixPathToClean) {
        try {
          if (fs.existsSync(unixPathToClean) && fs.lstatSync(unixPathToClean).isSocket()) {
            fs.unlinkSync(unixPathToClean);
          }
        } catch {
          // Ignore cleanup errors
        }
        unixPathToClean = null;
      }
    };

    const shutdown = () => {
      if (muxSession) muxSession.close();
      localServer.close(() => {
        cleanupUnix();
        process.exit(0);
      });
      setTimeout(() => {
        cleanupUnix();
        process.exit(0);
      }, 1000).unref();
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
    process.on('exit', cleanupUnix);
    return;
  }

  // Mode 2: Direct stdio pipe
  const tunnel = connect({
    ...remoteEp,
    ...tlsClientOpts,
    key: clientId,
    serverPublicKey: serverPub,
  }, () => {
    log(`[client] Connected & authenticated server ${tunnel.peerFingerprint}`);
  });

  attachStdio(tunnel, (err) => {
    if (err) {
      log(`[client] Error: ${err.message}`);
      process.exit(1);
    }
    process.exit(0);
  });
}

function stripTopLevelConfigArg(argv) {
  const out = [];
  let configPath = null;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if ((a === '-c' || a === '--config' || a === '-C') && argv[i + 1]) {
      configPath = argv[i + 1];
      i += 1;
      continue;
    }
    if (a.startsWith('--config=')) {
      configPath = a.slice('--config='.length);
      continue;
    }
    out.push(a);
  }
  return { configPath, restArgs: out };
}

function main() {
  const rawArgs = process.argv.slice(2);
  if (rawArgs.length === 0 || rawArgs[0] === 'help' || rawArgs[0] === '--help' || rawArgs[0] === '-h') {
    console.log(HELP_TEXT);
    return;
  }

  try {
    if (rawArgs[0].startsWith('-')) {
      const { configPath, restArgs } = stripTopLevelConfigArg(rawArgs);
      if (!configPath) {
        die(`Unknown command or missing -c <config.json>`, true);
      }
      const loaded = loadJsonConfig(configPath);
      const role = String(loaded.config.role ?? loaded.config.command ?? '').trim().toLowerCase();
      if (role === 'server') {
        cmdServer(restArgs, loaded);
        return;
      }
      if (role === 'client') {
        cmdClient(restArgs, loaded);
        return;
      }
      die(`Config file "${configPath}" must specify "role": "server" | "client"`);
    }

    const [command, ...rest] = rawArgs;
    switch (command) {
      case 'keygen':
        cmdKeygen(rest);
        break;
      case 'server':
        cmdServer(rest);
        break;
      case 'client':
        cmdClient(rest);
        break;
      default:
        die(`Unknown command "${command}"`, true);
    }
  } catch (err) {
    die(err.message);
  }
}

main();
