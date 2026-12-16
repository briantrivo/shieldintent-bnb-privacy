/**
 * ShieldIntent AI — Local REST API & Static Console Server
 */

import http from 'node:http';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  composeConfidentialIntent,
  verifyConfidentialIntentBundle,
} from '../docs/lib/privacy-engine.js';
import {
  getBscTestnetBalance,
  getBscTestnetStatus,
  serializeBscAnchorTxPayload,
} from './bsc.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DOCS_DIR = path.resolve(__dirname, '..', 'docs');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
};

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
  });
  res.end(body);
}

async function readJsonBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 1024 * 1024) throw new Error('Request payload too large');
    chunks.push(chunk);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  return raw ? JSON.parse(raw) : {};
}

export function createShieldIntentServer(options = {}) {
  const fetchImpl = options.fetchImpl || globalThis.fetch;

  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
      const pathname = url.pathname;

      if (req.method === 'OPTIONS') {
        res.writeHead(204, {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type',
        });
        res.end();
        return;
      }

      if (req.method === 'GET' && pathname === '/api/health') {
        return sendJson(res, 200, {
          ok: true,
          service: 'shieldintent-bnb-privacy',
          version: '1.0.0',
          chainId: 97,
        });
      }

      if (req.method === 'GET' && pathname === '/api/bsc/status') {
        const status = await getBscTestnetStatus(fetchImpl);
        return sendJson(res, 200, status);
      }

      if (req.method === 'GET' && pathname.startsWith('/api/bsc/balance/')) {
        const addr = pathname.slice('/api/bsc/balance/'.length);
        const bal = await getBscTestnetBalance(addr, fetchImpl);
        return sendJson(res, 200, bal);
      }

      if (req.method === 'POST' && pathname === '/api/intent/compose') {
        const body = await readJsonBody(req);
        const bundle = await composeConfidentialIntent(body);
        const verification = await verifyConfidentialIntentBundle(bundle, { nowSec: body.nowSec });
        const bscAnchorTx = serializeBscAnchorTxPayload(bundle);
        return sendJson(res, 200, { bundle, verification, bscAnchorTx });
      }

      if (req.method === 'POST' && pathname === '/api/intent/verify') {
        const body = await readJsonBody(req);
        const target = body.bundle || body;
        const verification = await verifyConfidentialIntentBundle(target, { nowSec: body.nowSec });
        return sendJson(res, verification.valid ? 200 : 422, verification);
      }

      // Serve static files from docs/
      if (req.method === 'GET') {
        const relPath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
        const resolved = path.resolve(DOCS_DIR, relPath);
        if (!resolved.startsWith(DOCS_DIR)) {
          return sendJson(res, 403, { error: 'Forbidden' });
        }
        try {
          const content = await fs.readFile(resolved);
          const ext = path.extname(resolved).toLowerCase();
          res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
          res.end(content);
          return;
        } catch {
          return sendJson(res, 404, { error: 'Not found' });
        }
      }

      return sendJson(res, 405, { error: 'Method not allowed' });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT || 8787);
  const server = createShieldIntentServer();
  server.listen(port, '127.0.0.1', () => {
    console.log(`ShieldIntent AI server listening at http://127.0.0.1:${port}`);
  });
}
