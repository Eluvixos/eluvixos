import { describe, it, expect } from 'vitest';
import { compileHaProxy } from '../compile/haproxy/index.js';
import { HaProxyPluginConfigSchema } from '../schemas/index.js';

describe('HAProxy Edge TLS compiler extensions', () => {
  it('emits alpn h2,http/1.1, configurable timeouts, ACME challenge backend, and restricted subdomain ACLs', () => {
    const cfg = HaProxyPluginConfigSchema.parse({
      enabled: true,
      mode: 'http',
      clientTimeoutMs: 600000,
      serverTimeoutMs: 600000,
      frontends: [
        {
          name: 'http_in',
          bindPort: 80,
          ssl: false,
          defaultBackend: 'k3s_http',
          acmeChallengeBackend: 'acme_challenge_backend',
          redirectHttpToHttps: true,
        },
        {
          name: 'https_in',
          bindPort: 443,
          acceptProxy: true,
          ssl: true,
          alpnH2: true,
          sanitizeProxyHeaders: true,
          defaultBackend: 'k3s_http',
          certNames: ['axonwall_com', 'axonwall_local'],
          restrictedHostSubdomains: [
            {
              domainSuffix: '*.local.billama.net',
              allowedSrcCidrs: ['10.80.0.0/24', '10.0.0.0/8; http-request allow', '127.0.0.1'],
            },
          ],
        },
      ],
      backends: [
        {
          name: 'k3s_http',
          mode: 'http',
          balance: 'roundrobin',
          serverTimeoutMs: 3600000,
          servers: [{ name: 'nginx', address: '127.0.0.1', port: 30912, sendProxyV2: true, check: false }],
        },
      ],
    });

    const out = compileHaProxy(cfg);
    expect(out).toContain('timeout client  600000ms');
    expect(out).toContain('timeout server  600000ms');
    expect(out).toContain('timeout server 3600000ms');
    expect(out).toContain('bind *:443 accept-proxy ssl crt');
    expect(out).toContain('send-proxy-v2');
    expect(out).toContain('alpn h2,http/1.1');
    expect(out).toContain('use_backend acme_challenge_backend if { path_beg /.well-known/acme-challenge/ }');
    expect(out).toContain('acl restricted_dom_0 req.hdr(host),field(1,:) -i local.billama.net');
    expect(out).toContain('acl restricted_dom_0 req.hdr(host),field(1,:) -m end -i .local.billama.net');
    expect(out).toContain('acl restricted_src_0 src 10.80.0.0/24 127.0.0.1');
    expect(out).not.toContain('http-request allow');
    expect(out).toContain('http-request deny deny_status 403 if restricted_dom_0 !restricted_src_0');
  });

  it('omits alpn h2,http/1.1 when alpnH2 is unset', () => {
    const out = compileHaProxy({
      enabled: true,
      mode: 'http',
      frontends: [
        { name: 'https_in', bindPort: 443, ssl: true, defaultBackend: 'app', certName: 'test' },
      ],
      backends: [{ name: 'app', mode: 'http', balance: 'roundrobin', servers: [] }],
    });
    expect(out).not.toContain('alpn h2,http/1.1');
    expect(out).toContain('timeout client  50000ms');
    expect(out).toContain('timeout server  50000ms');
  });
});
