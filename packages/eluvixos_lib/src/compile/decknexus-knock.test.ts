import { describe, expect, it } from 'vitest';
import { compileDecknexusPortKnockNft, decknexusHook } from './decknexus-integration.js';

describe('DeckNexus Stateful Port-Knocking & Stealth WAN Rules', () => {
  it('emits standard TCP/443 rule when exposeWanHttps is true and portKnock is disabled', () => {
    const out = compileDecknexusPortKnockNft({
      enabled: true,
      exposeWanHttps: true,
      portKnock: {
        enabled: false,
        sequence: [
          { port: 17411, proto: 'tcp' },
          { port: 28933, proto: 'udp' },
        ],
        stageTimeoutSeconds: 15,
        openDurationSeconds: 3600,
        allowCidrsBypass: [],
      },
    });
    expect(out.sets).toHaveLength(0);
    expect(out.rules).toEqual(['tcp dport 443 accept comment "decknexus-portal-https"']);
  });

  it('emits stealth dynamic timeout nft sets, progression drops, bypass CIDRs, and knocked accept rule', () => {
    const out = compileDecknexusPortKnockNft({
      enabled: true,
      exposeWanHttps: true,
      portKnock: {
        enabled: true,
        sequence: [
          { port: 17411, proto: 'tcp' },
          { port: 28933, proto: 'udp' },
          { port: 41209, proto: 'tcp' },
        ],
        stageTimeoutSeconds: 12,
        openDurationSeconds: 1800,
        allowCidrsBypass: ['198.51.100.10/32'],
      },
    });

    expect(out.sets).toContain(
      'set decknexus_knock_s1 { type ipv4_addr; flags dynamic,timeout; size 1024; timeout 12s; }',
    );
    expect(out.sets).toContain(
      'set decknexus_knock_s2 { type ipv4_addr; flags dynamic,timeout; size 1024; timeout 12s; }',
    );
    expect(out.sets).toContain(
      'set decknexus_knock_allowed { type ipv4_addr; flags dynamic,timeout; size 1024; timeout 1800s; }',
    );
    expect(out.rules).toContain(
      'tcp flags & (fin|syn|rst|ack) == syn tcp dport 17411 limit rate 30/minute burst 10 packets add @decknexus_knock_s1 { ip saddr } drop comment "decknexus-knock-stage-1"',
    );
    expect(out.rules).toContain(
      'udp dport 28933 ip saddr @decknexus_knock_s1 limit rate 30/minute burst 10 packets add @decknexus_knock_s2 { ip saddr } drop comment "decknexus-knock-stage-2"',
    );
    expect(out.rules).toContain(
      'tcp flags & (fin|syn|rst|ack) == syn tcp dport 41209 ip saddr @decknexus_knock_s2 limit rate 30/minute burst 10 packets add @decknexus_knock_allowed { ip saddr } drop comment "decknexus-knock-unlock"',
    );
    expect(out.rules).toContain(
      'ip saddr { 198.51.100.10/32 } tcp dport 443 accept comment "decknexus-portal-https-bypass"',
    );
    expect(out.rules).toContain(
      'ip saddr @decknexus_knock_allowed tcp dport 443 accept comment "decknexus-portal-https-knocked"',
    );
    expect(out.rules).not.toContain('tcp dport 443 accept comment "decknexus-portal-https"');
  });

  it('includes AXONWALL_RESET_REDEEM_URL and DECKNEXUS_PORT_KNOCK_ENABLED in decknexus.env', () => {
    const files = decknexusHook.compileFiles?.({
      decknexus: {
        enabled: true,
        domain: 'portal.example.org',
        exposeWanHttps: true,
        portKnock: { enabled: true },
      },
      identity: { domain: 'example.org', backend: 'openldap' },
    });
    const envFile = files?.files.find((f) => f.path.endsWith('decknexus.env'));
    expect(envFile?.path).toBe('/etc/eluvixos/decknexus/decknexus.env');
    expect(envFile?.content).not.toContain('/etc/axonwall/');
    expect(envFile?.content).toContain('DECKNEXUS_PORT_KNOCK_ENABLED=true');
    expect(envFile?.content).toContain(
      'AXONWALL_RESET_REDEEM_URL=http://127.0.0.1:8080/v1/system/directory/reset-links/redeem',
    );
  });
});
