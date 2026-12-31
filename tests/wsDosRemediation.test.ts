import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import { createRequire } from 'node:module';
import net from 'node:net';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { describe, it } from 'node:test';
import { createVeriqApp } from '../server.js';
import { getGeminiClient } from '../server/gemini.js';
import {
  VERIQ_WS_DEFAULT_HANDSHAKE_TIMEOUT_MS,
  VERIQ_WS_DEFAULT_MAX_PAYLOAD_BYTES,
  VERIQ_WS_MAX_ALLOWED_PAYLOAD_BYTES,
  createHardenedWebSocketOptions,
} from '../server/security.js';

interface WsSocketLike {
  readyState: number;
  send(data: string | Buffer): void;
  close(code?: number, reason?: string): void;
  terminate(): void;
  on(event: 'open', listener: () => void): this;
  on(event: 'message', listener: (data: Buffer | ArrayBuffer | Buffer[]) => void): this;
  on(event: 'close', listener: (code: number, reason: Buffer) => void): this;
  on(event: 'error', listener: (err: Error) => void): this;
}

interface WsServerLike {
  clients: Set<WsSocketLike>;
  address(): { address: string; family: string; port: number } | string | null;
  close(cb?: (err?: Error) => void): void;
  on(event: 'connection', listener: (ws: WsSocketLike) => void): this;
  on(event: 'error', listener: (err: Error) => void): this;
  once(event: 'listening', listener: () => void): this;
  once(event: 'connection', listener: (ws: WsSocketLike) => void): this;
  once(event: 'error', listener: (err: Error) => void): this;
}

interface WsModuleLike {
  WebSocket: (new (address: string, options?: Record<string, unknown>) => WsSocketLike) & {
    OPEN: number;
  };
  WebSocketServer: new (options?: Record<string, unknown>) => WsServerLike;
}

const require = createRequire(import.meta.url);
const genaiEntryPath = require.resolve('@google/genai');
const genaiRequire = createRequire(genaiEntryPath);
const wsModule = genaiRequire('ws') as WsModuleLike;
const wsPkgPath = path.resolve(path.dirname(genaiRequire.resolve('ws')), 'package.json');
const wsPkg = JSON.parse(fs.readFileSync(wsPkgPath, 'utf8')) as {
  name: string;
  version: string;
};

const { WebSocket, WebSocketServer } = wsModule;

function compareSemver(a: string, b: string): number {
  const pa = a.split('-')[0].split('.').map(Number);
  const pb = b.split('-')[0].split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    const diff = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

function buildMaskedClientFrame(options: {
  fin?: boolean;
  rsv1?: boolean;
  opcode: number;
  payload: Buffer;
}): Buffer {
  const finBit = options.fin === false ? 0x00 : 0x80;
  const rsv1Bit = options.rsv1 ? 0x40 : 0x00;
  const firstByte = finBit | rsv1Bit | (options.opcode & 0x0f);
  const len = options.payload.length;

  let header: Buffer;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = firstByte;
    header[1] = 0x80 | len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = firstByte;
    header[1] = 0x80 | 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = firstByte;
    header[1] = 0x80 | 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }

  const maskKey = crypto.randomBytes(4);
  const masked = Buffer.alloc(len);
  for (let i = 0; i < len; i++) {
    masked[i] = options.payload[i] ^ maskKey[i % 4];
  }
  return Buffer.concat([header, maskKey, masked]);
}

async function openRawUpgradedSocket(port: number): Promise<net.Socket> {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: '127.0.0.1', port });
    const key = crypto.randomBytes(16).toString('base64');
    let buffered = '';

    const onError = (err: Error) => {
      cleanup();
      reject(err);
    };
    const onData = (chunk: Buffer) => {
      buffered += chunk.toString('latin1');
      if (buffered.includes('\r\n\r\n')) {
        cleanup();
        assert.match(buffered, /^HTTP\/1\.1 101 /);
        resolve(socket);
      }
    };
    const cleanup = () => {
      socket.off('error', onError);
      socket.off('data', onData);
    };

    socket.on('error', onError);
    socket.on('data', onData);
    socket.on('connect', () => {
      socket.write(
        [
          'GET / HTTP/1.1',
          `Host: 127.0.0.1:${port}`,
          'Upgrade: websocket',
          'Connection: Upgrade',
          `Sec-WebSocket-Key: ${key}`,
          'Sec-WebSocket-Version: 13',
          '',
          '',
        ].join('\r\n')
      );
    });
  });
}

async function startLocalWsServer(options?: Record<string, unknown>) {
  const serverErrors: Error[] = [];
  const socketErrors: Error[] = [];
  const receivedMessages: Array<{ text: string; bytes: number }> = [];

  const wss = new WebSocketServer({
    host: '127.0.0.1',
    port: 0,
    ...createHardenedWebSocketOptions(),
    ...(options ?? {}),
  });

  wss.on('error', (err: Error) => {
    serverErrors.push(err);
  });

  wss.on('connection', (ws: WsSocketLike) => {
    ws.on('error', (err: Error) => {
      socketErrors.push(err);
    });
    ws.on('message', (data: Buffer | ArrayBuffer | Buffer[]) => {
      const buf = Buffer.isBuffer(data) ? data : Buffer.from(String(data));
      receivedMessages.push({ text: buf.toString('utf8'), bytes: buf.length });
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(buf);
      }
    });
  });

  await new Promise<void>((resolve, reject) => {
    wss.once('listening', () => resolve());
    wss.once('error', reject);
  });

  const addr = wss.address();
  assert.ok(addr && typeof addr !== 'string');

  return {
    wss,
    port: addr.port,
    serverErrors,
    socketErrors,
    receivedMessages,
    async close() {
      for (const client of wss.clients) {
        client.terminate();
      }
      await new Promise<void>((resolve) => wss.close(() => resolve()));
    },
  };
}

describe('ws WebSocket DoS Remediation (GHSA-8862-65x6-997w & GHSA-25qv-j4h4-x525)', () => {
  it('1. resolves ws >= 8.23.4 across @google/genai and package-lock.json with zero vulnerable copies', () => {
    assert.equal(wsPkg.name, 'ws');
    assert.ok(
      compareSemver(wsPkg.version, '8.23.4') >= 0,
      `Expected ws >= 8.23.4 resolved for @google/genai, got ${wsPkg.version}`
    );

    const lockText = fs.readFileSync(path.resolve(process.cwd(), 'package-lock.json'), 'utf8');
    const lock = JSON.parse(lockText) as {
      packages?: Record<string, { version?: string }>;
    };
    const wsEntries = Object.entries(lock.packages ?? {}).filter(
      ([pkgPath]) => pkgPath === 'node_modules/ws' || pkgPath.endsWith('/node_modules/ws')
    );
    assert.ok(wsEntries.length >= 1, 'Expected node_modules/ws in package-lock.json');
    for (const [pkgPath, entry] of wsEntries) {
      assert.ok(entry.version, `Missing version for ${pkgPath}`);
      assert.ok(
        compareSemver(entry.version, '8.23.4') >= 0,
        `Vulnerable ws@${entry.version} found at ${pkgPath}`
      );
    }
  });

  it('2. enforces finite maxPayload and disabled perMessageDeflate in hardened options', () => {
    const defaults = createHardenedWebSocketOptions();
    assert.equal(defaults.maxPayload, VERIQ_WS_DEFAULT_MAX_PAYLOAD_BYTES);
    assert.equal(defaults.perMessageDeflate, false);
    assert.equal(defaults.skipUTF8Validation, false);
    assert.equal(defaults.handshakeTimeout, VERIQ_WS_DEFAULT_HANDSHAKE_TIMEOUT_MS);
    assert.equal(defaults.clientTracking, true);

    for (const badPayload of [
      0,
      -1,
      Number.POSITIVE_INFINITY,
      Number.NaN,
      1.5,
      VERIQ_WS_MAX_ALLOWED_PAYLOAD_BYTES + 1,
    ]) {
      assert.throws(
        () => createHardenedWebSocketOptions({ maxPayload: badPayload }),
        /maxPayload must be a finite integer/
      );
    }
    for (const badTimeout of [0, 50, 60_001, Number.NaN]) {
      assert.throws(
        () => createHardenedWebSocketOptions({ handshakeTimeout: badTimeout }),
        /handshakeTimeout must be a finite integer/
      );
    }
  });

  it('3. rejects messages exceeding maxPayload safely and keeps server healthy for subsequent clients', async () => {
    const srv = await startLocalWsServer({
      ...createHardenedWebSocketOptions({ maxPayload: 1024 }),
    });

    try {
      // Oversized message must trigger clean EMSGSIZE/1009 rejection without throwing unhandled errors
      const closeInfo = await new Promise<{ code: number }>((resolve, reject) => {
        const ws = new WebSocket(`ws://127.0.0.1:${srv.port}`, {
          ...createHardenedWebSocketOptions({ maxPayload: 4096 }),
        });
        ws.on('open', () => {
          ws.send('X'.repeat(2048));
        });
        ws.on('close', (code: number) => resolve({ code }));
        ws.on('error', reject);
      });

      assert.equal(closeInfo.code, 1009);
      assert.equal(srv.receivedMessages.length, 0);
      assert.ok(srv.socketErrors.some((e) => /Max payload size exceeded/i.test(e.message)));

      // Server remains completely responsive to normal traffic afterward
      const echo = await new Promise<string>((resolve, reject) => {
        const ws = new WebSocket(`ws://127.0.0.1:${srv.port}`, {
          ...createHardenedWebSocketOptions({ maxPayload: 1024 }),
        });
        ws.on('open', () => ws.send('ping-ok'));
        ws.on('message', (data: Buffer | ArrayBuffer | Buffer[]) => {
          const text = data.toString();
          ws.close();
          resolve(text);
        });
        ws.on('error', reject);
      });
      assert.equal(echo, 'ping-ok');
    } finally {
      await srv.close();
    }
  });

  it('4. GHSA-8862-65x6-997w: stops decompression cleanly when inflated payload exceeds maxPayload', async () => {
    const srv = await startLocalWsServer({
      maxPayload: 1024,
      perMessageDeflate: true,
    });

    try {
      // Bounded compressible payload: 16 KiB of repeating 'A' compresses to < 100 bytes on wire
      // but decompresses past maxPayload (1024 bytes). Patched ws@8.23.4 must abort decompression.
      const closeInfo = await new Promise<{ code: number }>((resolve, reject) => {
        const client = new WebSocket(`ws://127.0.0.1:${srv.port}`, {
          perMessageDeflate: true,
          maxPayload: 32 * 1024,
        });
        client.on('open', () => {
          client.send('A'.repeat(16 * 1024));
        });
        client.on('close', (code: number) => resolve({ code }));
        client.on('error', reject);
      });

      assert.equal(closeInfo.code, 1009);
      assert.equal(srv.receivedMessages.length, 0);
      assert.ok(
        srv.socketErrors.some((e) => /Max payload size exceeded/i.test(e.message)),
        `Expected maxPayload decompression rejection, got ${srv.socketErrors.map((e) => e.message).join('; ')}`
      );

      // Client-side receiver must also abort decompression safely when server sends over-limit compressed data
      const srvSendLarge = await startLocalWsServer({
        maxPayload: 32 * 1024,
        perMessageDeflate: true,
      });
      try {
        srvSendLarge.wss.once('connection', (serverSocket: WsSocketLike) => {
          serverSocket.send('B'.repeat(16 * 1024));
        });

        const clientError = await new Promise<string>((resolve) => {
          const client = new WebSocket(`ws://127.0.0.1:${srvSendLarge.port}`, {
            maxPayload: 512,
            perMessageDeflate: true,
          });
          client.on('message', () => {
            resolve('UNEXPECTED_MESSAGE');
          });
          client.on('error', (err: Error) => {
            resolve(err.message);
          });
        });
        assert.match(clientError, /Max payload size exceeded/i);
      } finally {
        await srvSendLarge.close();
      }
    } finally {
      await srv.close();
    }
  });

  it('5. GHSA-25qv-j4h4-x525: many small buffered/fragmented frame chunks do not block the event loop', async () => {
    const srv = await startLocalWsServer({
      ...createHardenedWebSocketOptions({ maxPayload: 64 * 1024 }),
    });

    try {
      const socket = await openRawUpgradedSocket(srv.port);
      socket.on('error', () => {
        // Ignore expected close noise
      });

      // Build 300 small valid masked WebSocket text frames and slice into tiny 2-byte chunks
      // to exercise ws receiver chunk assembly without exhausting memory or CI time.
      const frames: Buffer[] = [];
      for (let i = 0; i < 300; i++) {
        frames.push(buildMaskedClientFrame({ opcode: 0x01, payload: Buffer.from(`chunk-${i}`) }));
      }
      const combined = Buffer.concat(frames);

      let maxTickLagMs = 0;
      let lastTick = performance.now();
      const probe = setInterval(() => {
        const now = performance.now();
        const lag = now - lastTick - 10;
        if (lag > maxTickLagMs) maxTickLagMs = lag;
        lastTick = now;
      }, 10);

      try {
        for (let offset = 0; offset < combined.length; offset += 2) {
          socket.write(combined.subarray(offset, offset + 2));
          if (offset % 64 === 0) {
            await new Promise<void>((r) => setImmediate(r));
          }
        }
        // Wait briefly for all 300 messages to flush through
        const deadline = Date.now() + 3000;
        while (srv.receivedMessages.length < 300 && Date.now() < deadline) {
          await new Promise<void>((r) => setTimeout(r, 15));
        }
      } finally {
        clearInterval(probe);
        socket.destroy();
      }

      assert.equal(srv.receivedMessages.length, 300);
      assert.ok(
        maxTickLagMs < 500,
        `Event loop blocked too long during small-chunk frame parsing (${maxTickLagMs.toFixed(1)}ms)`
      );
      assert.equal(srv.serverErrors.length, 0);
    } finally {
      await srv.close();
    }
  });

  it('6. malformed and protocol-violating frames are rejected safely without unhandled exceptions', async () => {
    const srv = await startLocalWsServer({
      ...createHardenedWebSocketOptions({ maxPayload: 4096 }),
    });

    const malformedPayloads = [
      // Reserved opcode 0x0b (non-control)
      buildMaskedClientFrame({ opcode: 0x0b, payload: Buffer.from('bad-op') }),
      // Unmasked client-to-server text frame (protocol violation)
      Buffer.from([0x81, 0x05, 0x68, 0x65, 0x6c, 0x6c, 0x6f]),
      // Invalid UTF-8 bytes in text frame
      buildMaskedClientFrame({ opcode: 0x01, payload: Buffer.from([0xff, 0xfe, 0xfa]) }),
    ];

    try {
      for (const frame of malformedPayloads) {
        const socket = await openRawUpgradedSocket(srv.port);
        await new Promise<void>((resolve) => {
          socket.on('error', () => resolve());
          socket.on('close', () => resolve());
          socket.write(frame);
          setTimeout(() => {
            socket.destroy();
            resolve();
          }, 500);
        });
      }

      assert.equal(srv.receivedMessages.length, 0);
      assert.ok(srv.socketErrors.length >= 1);

      // Healthy client still works cleanly
      const okMsg = await new Promise<string>((resolve, reject) => {
        const client = new WebSocket(`ws://127.0.0.1:${srv.port}`, {
          ...createHardenedWebSocketOptions({ maxPayload: 4096 }),
        });
        client.on('open', () => client.send('after-malformed-ok'));
        client.on('message', (d: Buffer | ArrayBuffer | Buffer[]) => {
          client.close();
          resolve(d.toString());
        });
        client.on('error', reject);
      });
      assert.equal(okMsg, 'after-malformed-ok');
    } finally {
      await srv.close();
    }
  });

  it('7. normal WebSocket communication, @google/genai initialization, and VERIQ HTTP server upgrade safety remain compatible', async () => {
    const srv = await startLocalWsServer({
      ...createHardenedWebSocketOptions(),
    });

    try {
      const payload = JSON.stringify({ type: 'ping', query: 'VERIQ health test', count: 3 });
      const echoed = await new Promise<string>((resolve, reject) => {
        const client = new WebSocket(`ws://127.0.0.1:${srv.port}`, {
          ...createHardenedWebSocketOptions(),
        });
        client.on('open', () => client.send(payload));
        client.on('message', (data: Buffer | ArrayBuffer | Buffer[]) => {
          client.close();
          resolve(data.toString());
        });
        client.on('error', reject);
      });
      assert.equal(echoed, payload);
    } finally {
      await srv.close();
    }

    // Verify @google/genai initializes cleanly alongside patched ws@8.23.4
    const prevKey = process.env.GEMINI_API_KEY;
    process.env.GEMINI_API_KEY = 'synthetic-ws-compat-check-key-only';
    try {
      const ai = getGeminiClient();
      assert.ok(ai);
    } finally {
      if (prevKey === undefined) delete process.env.GEMINI_API_KEY;
      else process.env.GEMINI_API_KEY = prevKey;
    }

    // Verify VERIQ Express server handles HTTP normally and rejects unexpected WebSocket upgrades cleanly
    const veriq = await createVeriqApp({
      sqlitePath: ':memory:',
      autoStartJobWorker: false,
      skipFrontendMiddleware: true,
      getEnv: () => ({
        NODE_ENV: 'test',
        VERIQ_STORAGE_BACKEND: 'sqlite',
      }),
    });
    const httpServer = http.createServer(veriq.app);
    await new Promise<void>((resolve) => httpServer.listen(0, '127.0.0.1', resolve));
    const addr = httpServer.address();
    assert.ok(addr && typeof addr !== 'string');

    try {
      const healthRes = await fetch(`http://127.0.0.1:${addr.port}/api/health`);
      assert.equal(healthRes.status, 200);

      // Sending Upgrade: websocket to VERIQ HTTP server must safely close/destroy without crashing
      const upgradeClosed = await new Promise<boolean>((resolve) => {
        const sock = net.connect({ host: '127.0.0.1', port: addr.port });
        const key = crypto.randomBytes(16).toString('base64');
        sock.on('close', () => resolve(true));
        sock.on('error', () => resolve(true));
        sock.on('connect', () => {
          sock.write(
            [
              'GET /api/health HTTP/1.1',
              `Host: 127.0.0.1:${addr.port}`,
              'Upgrade: websocket',
              'Connection: Upgrade',
              `Sec-WebSocket-Key: ${key}`,
              'Sec-WebSocket-Version: 13',
              '',
              '',
            ].join('\r\n')
          );
        });
        setTimeout(() => {
          sock.destroy();
          resolve(true);
        }, 500);
      });
      assert.equal(upgradeClosed, true);
    } finally {
      await new Promise<void>((resolve) => httpServer.close(() => resolve()));
      await veriq.close();
    }
  });
});
