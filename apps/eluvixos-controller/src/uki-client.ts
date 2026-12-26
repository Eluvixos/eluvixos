import * as fs from 'node:fs';
import * as https from 'node:https';
import { UkiApiPathSchema } from '@eluvixos/lib/uki-api';

export interface DirectUkiApiOptions {
  targetUrl: string;
  method: 'GET' | 'POST' | 'PUT' | 'DELETE';
  path: string;
  body?: unknown;
  caCertPath?: string;
  clientCertPath?: string;
  clientKeyPath?: string;
  bearerToken?: string;
  timeoutMs?: number;
}

export interface DirectUkiApiResult {
  status: number;
  headers: Record<string, string>;
  body: unknown;
}

/**
 * Sends a strict HTTPS (mTLS and/or Bearer) request directly to a standalone
 * Axonwall UKI REST/OpenAPI v1 listener. Rejects non-https URLs and invalid paths.
 */
export function requestDirectUkiApi(opts: DirectUkiApiOptions): Promise<DirectUkiApiResult> {
  return new Promise((resolve, reject) => {
    const pathCheck = UkiApiPathSchema.safeParse(opts.path);
    if (!pathCheck.success) {
      reject(new Error(`Invalid UKI API path: ${pathCheck.error.issues[0]?.message || opts.path}`));
      return;
    }
    let parsedUrl: URL;
    try {
      parsedUrl = new URL(opts.targetUrl);
    } catch {
      reject(new Error(`Invalid targetUrl: ${opts.targetUrl}`));
      return;
    }
    if (parsedUrl.protocol !== 'https:' || parsedUrl.username || parsedUrl.password) {
      reject(new Error('Refusing non-https or credential-bearing targetUrl for UKI API'));
      return;
    }

    const reqUrl = new URL(opts.path, parsedUrl.origin);
    const payload = opts.body !== undefined ? JSON.stringify(opts.body) : undefined;
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (payload !== undefined) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = String(Buffer.byteLength(payload, 'utf8'));
    }
    if (opts.bearerToken) {
      headers.Authorization = `Bearer ${opts.bearerToken.trim()}`;
    }

    const tlsOpts: https.RequestOptions = {
      hostname: reqUrl.hostname,
      port: reqUrl.port ? Number(reqUrl.port) : 8443,
      path: `${reqUrl.pathname}${reqUrl.search}`,
      method: opts.method,
      headers,
      timeout: opts.timeoutMs ?? 15_000,
    };

    if (!opts.caCertPath || !fs.existsSync(opts.caCertPath)) {
      reject(new Error('Refusing direct UKI API call without an explicit fleet CA certificate'));
      return;
    }
    const hostLower = parsedUrl.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (
      hostLower === '169.254.169.254' ||
      hostLower.startsWith('169.254.') ||
      hostLower.startsWith('fe80:') ||
      hostLower.startsWith('::ffff:169.254.') ||
      hostLower.startsWith('::ffff:0.') ||
      hostLower === 'metadata.google.internal' ||
      hostLower === '0.0.0.0' ||
      hostLower === '::'
    ) {
      reject(new Error(`Refusing disallowed targetUrl host for UKI API: ${parsedUrl.hostname}`));
      return;
    }
    tlsOpts.ca = fs.readFileSync(opts.caCertPath);
    tlsOpts.rejectUnauthorized = true;
    if (opts.clientCertPath && opts.clientKeyPath && fs.existsSync(opts.clientCertPath) && fs.existsSync(opts.clientKeyPath)) {
      tlsOpts.cert = fs.readFileSync(opts.clientCertPath);
      tlsOpts.key = fs.readFileSync(opts.clientKeyPath);
    }

    const req = https.request(tlsOpts, (res) => {
      let raw = '';
      res.on('data', (chunk) => {
        raw += chunk.toString();
        if (Buffer.byteLength(raw, 'utf8') > 2 * 1024 * 1024) {
          req.destroy(new Error('UKI API response exceeded 2 MiB limit'));
        }
      });
      res.on('end', () => {
        let parsed: unknown = raw;
        if (raw.trim()) {
          try {
            parsed = JSON.parse(raw);
          } catch {}
        } else {
          parsed = null;
        }
        resolve({
          status: res.statusCode ?? 502,
          headers: { 'content-type': String(res.headers['content-type'] || 'application/json') },
          body: parsed,
        });
      });
    });

    req.on('timeout', () => req.destroy(new Error('UKI API request timed out')));
    req.on('error', reject);
    if (payload !== undefined) {
      req.write(payload);
    }
    req.end();
  });
}
