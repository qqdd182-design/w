#!/usr/bin/env node
/** app server: prepares runtime core, writes config from env, spawns it on the panel port. Env: PORT, ID, WSPATH, CORE_URL, LOGLEVEL. */
'use strict';

const fs = require('fs');
const path = require('path');
const https = require('https');
const http = require('http');
const zlib = require('zlib');
const { spawn } = require('child_process');

const PORT = Number(process.env.SERVER_PORT || process.env.PORT || 8080);
const CORE_PORT = 18080;
const express = require('express');
const net = require('net');
const crypto = require('crypto');
// No baked-in credentials: if env is missing, fall back to per-boot random
// values so a public repo copy can never be used as a working node.
const UUID = process.env.ID || process.env.UUID || crypto.randomUUID();
const RAW_PATH = process.env.WSPATH || process.env.WS_PATH || `/ws-${crypto.randomBytes(6).toString('hex')}`;
const WS_PATH = RAW_PATH.startsWith('/') ? RAW_PATH : `/${RAW_PATH}`;

const HERE = __dirname;
const CORE_BIN = path.join(HERE, 'core');
const CONFIG_PATH = path.join(require('os').tmpdir(), 'cfg.json');
const ZIP_PATH = path.join(require('os').tmpdir(), 'dl.zip');

const CORE_URL =
  process.env.CORE_URL || process.env.CORE_URL ||
  'https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip';

function die(msg) {
  console.error(`[app] FATAL: ${msg}`);
  process.exit(1);
}

function buildConfig() {
  return {
    log: { loglevel: process.env.LOGLEVEL || 'warning' },
    inbounds: [
      {
        listen: '127.0.0.1',
        port: CORE_PORT,
        protocol: 'vless',
        settings: {
          clients: [{ id: UUID, email: 'app' }],
          decryption: 'none',
        },
        streamSettings: (process.env.NETWORK || 'ws') === 'xhttp'
          ? {
              network: 'xhttp',
              security: 'none',
              xhttpSettings: { path: WS_PATH, mode: 'packet-up' },
            }
          : {
              network: 'ws',
              security: 'none',
              wsSettings: { path: WS_PATH },
            },
        sniffing: {
          enabled: true,
          destOverride: ['http', 'tls', 'quic'],
        },
      },
    ],
    outbounds: [
      { protocol: 'freedom', tag: 'direct' },
      { protocol: 'blackhole', tag: 'block' },
    ],
  };
}

function fetchToFile(url, dest, redirectsLeft) {
  const left = redirectsLeft == null ? 5 : redirectsLeft;
  return new Promise((resolve, reject) => {
    const mod = url.startsWith('https') ? https : http;
    const req = mod.get(
      url,
      {
        timeout: 120000,
        headers: { 'User-Agent': 'web-api/1.0' },
      },
      (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          res.resume();
          if (left <= 0) return reject(new Error('too many redirects'));
          return fetchToFile(res.headers.location, dest, left - 1).then(resolve, reject);
        }
        if (res.statusCode !== 200) {
          reject(new Error(`download HTTP ${res.statusCode} for ${url}`));
          res.resume();
          return;
        }
        const out = fs.createWriteStream(dest);
        res.pipe(out);
        out.on('finish', () => out.close(resolve));
        out.on('error', reject);
      }
    );
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('download timeout')));
  });
}

/** Minimal ZIP reader: inflate the largest binary entry. */
function extractCoreFromZip(zipBuf, destPath) {
  const sig = Buffer.from([0x50, 0x4b, 0x03, 0x04]); // PK\x03\x04
  let offset = 0;
  while (offset + 30 <= zipBuf.length) {
    const i = zipBuf.indexOf(sig, offset);
    if (i < 0) break;
    const compression = zipBuf.readUInt16LE(i + 8);
    const compSize = zipBuf.readUInt32LE(i + 18);
    const uncompSize = zipBuf.readUInt32LE(i + 22);
    const nameLen = zipBuf.readUInt16LE(i + 26);
    const extraLen = zipBuf.readUInt16LE(i + 28);
    const nameStart = i + 30;
    const nameEnd = nameStart + nameLen;
    if (nameEnd + extraLen + compSize > zipBuf.length) {
      offset = i + 4;
      continue;
    }
    const name = zipBuf.slice(nameStart, nameEnd).toString('utf8');
    const dataStart = nameEnd + extraLen;
    const dataEnd = dataStart + compSize;
    const base = name.split('/').pop();
    if (uncompSize > 1000000 && !base.includes('.')) {
      const compressed = zipBuf.slice(dataStart, dataEnd);
      let raw;
      if (compression === 0) {
        raw = compressed;
      } else if (compression === 8) {
        raw = zlib.inflateRawSync(compressed);
      } else {
        throw new Error(`unsupported ZIP compression ${compression} for ${name}`);
      }
      if (uncompSize && raw.length !== uncompSize) {
        // allow mismatch only if uncompSize was 0 (zip64 / unset); otherwise warn
        if (uncompSize > 0 && Math.abs(raw.length - uncompSize) > 0) {
          console.warn(
            `[app] size note: inflated=${raw.length} header=${uncompSize} for ${name}`
          );
        }
      }
      fs.writeFileSync(destPath, raw);
      fs.chmodSync(destPath, 0o755);
      return raw.length;
    }
    offset = dataEnd;
  }
  throw new Error('core entry not found in zip');
}

async function downloadWithRetry(url, dest, attempts) {
  let last;
  for (let n = 1; n <= attempts; n++) {
    try {
      console.log(`downloading core, attempt ${n}`);
      await fetchToFile(url, dest);
      return;
    } catch (e) {
      last = e;
      console.error(`[app] download failed attempt ${n}: ${e.message}`);
      try {
        fs.unlinkSync(dest);
      } catch (_) {}
    }
  }
  throw last || new Error('download failed');
}

async function ensureCore() {
  if (fs.existsSync(CORE_BIN)) {
    try {
      fs.chmodSync(CORE_BIN, 0o755);
    } catch (_) {}
    const st = fs.statSync(CORE_BIN);
    if (st.size > 1_000_000) {
      console.log(`[app] reusing cached core, bytes: ${st.size}`);
      return;
    }
  }

  await downloadWithRetry(CORE_URL, ZIP_PATH, 3);
  const zipBuf = fs.readFileSync(ZIP_PATH);
  const bytes = extractCoreFromZip(zipBuf, CORE_BIN);
  console.log(`core extracted, bytes: ${bytes}`);
  try {
    fs.unlinkSync(ZIP_PATH);
  } catch (_) {}
}

async function main() {
  if (!UUID || UUID === 'CHANGE_ME') {
    console.warn('[app] WARNING: UUID is still CHANGE_ME — set env UUID before real use');
  }
  if (!Number.isFinite(PORT) || PORT <= 0) {
    die(`invalid PORT/SERVER_PORT: ${process.env.SERVER_PORT || process.env.PORT}`);
  }

  fs.writeFileSync(CONFIG_PATH, JSON.stringify(buildConfig(), null, 2));
  console.log(`starting core on port ${PORT} path ${WS_PATH}`);

  await ensureCore();

  const child = spawn(CORE_BIN, ['run', '-c', CONFIG_PATH], {
    stdio: 'inherit',
    env: process.env,
  });

  const app = express();
  app.disable('x-powered-by');
  app.use((req, res) => {
    const preq = http.request(
      { host: '127.0.0.1', port: CORE_PORT, path: req.url, method: req.method, headers: req.headers },
      (pres) => {
        res.writeHead(pres.statusCode, pres.headers);
        pres.pipe(res);
      }
    );
    preq.on('error', () => {
      if (!res.headersSent) res.writeHead(502);
      res.end();
    });
    req.pipe(preq);
  });
  const server = http.createServer(app);
  server.on('upgrade', (req, socket, head) => {
    const upstream = net.connect(CORE_PORT, '127.0.0.1', () => {
      const lines = [`${req.method} ${req.url} HTTP/${req.httpVersion}`];
      for (let i = 0; i < req.rawHeaders.length; i += 2) {
        lines.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}`);
      }
      upstream.write(lines.join('\r\n') + '\r\n\r\n');
      if (head && head.length) upstream.write(head);
      upstream.pipe(socket);
      socket.pipe(upstream);
    });
    upstream.on('error', () => socket.destroy());
    socket.on('error', () => upstream.destroy());
  });
  server.listen(PORT, '0.0.0.0', () => console.log(`[app] http listening on ${PORT}`));

  child.on('exit', (code, signal) => {
    console.error(`[app] core exited code=${code} signal=${signal}`);
    process.exit(code || 1);
  });

  process.on('SIGTERM', () => child.kill('SIGTERM'));
  process.on('SIGINT', () => child.kill('SIGINT'));
}

main().catch((err) => die(err.stack || err.message));
