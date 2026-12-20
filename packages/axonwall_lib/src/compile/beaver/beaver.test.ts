import { describe, expect, it } from 'vitest';
import { compileBeaverBundle } from './index.js';
import { getNftPluginHook } from '../nft/plugin-hooks.js';
import { DesiredStateSchema, type DesiredState } from '../../schemas/index.js';
import {
  enablePluginWithDependencies,
  enableStarterPack,
  findPluginById,
  findStarterPackById,
  isPluginEnabled,
} from '../../plugins/index.js';

const k3sState: Partial<DesiredState> = {
  capabilities: {
    firewallEnabled: true,
    nasEnabled: false,
    k3sEnabled: true,
    virtEnabled: false,
    vigilanteEnabled: false,
  },
  interfaces: [
    {
      name: 'lan',
      device: 'eth0',
      role: 'lan',
      enabled: true,
      ipv4Address: '10.80.0.202/24',
      ipv4Gateway: '',
      mtu: 1500,
    },
  ],
};

describe('Beaver log server', () => {
  it('registers plugins and starter pack', () => {
    expect(findPluginById('beaver-log-ingest')?.provides).toContain('log-ingest');
    expect(findPluginById('beaver-loki')?.dependencies).toEqual(['core-k3s', 'beaver-log-ingest']);
    expect(findStarterPackById('beaver-log-server')?.pluginIds).toContain('beaver-loki');
  });

  it('enables the pack with dependencies and a valid DesiredState', () => {
    const res = enableStarterPack('beaver-log-server', DesiredStateSchema.parse({}));
    expect(isPluginEnabled('beaver-log-ingest', res.state)).toBe(true);
    expect(isPluginEnabled('beaver-loki', res.state)).toBe(true);
    expect(res.state.beaver?.enabled).toBe(true);
    expect(() => DesiredStateSchema.parse(res.state)).not.toThrow();
  });

  it('enables beaver-log-ingest standalone without core-k3s and passes schema validation', () => {
    const base = DesiredStateSchema.parse({
      capabilities: {
        firewallEnabled: true,
        nasEnabled: false,
        k3sEnabled: false,
        virtEnabled: false,
        vigilanteEnabled: false,
      },
    });
    const res = enablePluginWithDependencies('beaver-log-ingest', base);
    expect(isPluginEnabled('beaver-log-ingest', res.state)).toBe(true);
    expect(res.state.beaver?.enabled).toBe(true);
    expect(res.state.beaver?.loki?.enabled).toBe(false);
    expect(() => DesiredStateSchema.parse(res.state)).not.toThrow();
  });

  it('compiles TLS-first rsyslog ingest, Loki manifest, and unbound override', () => {
    const bundle = compileBeaverBundle({
      ...k3sState,
      beaver: { enabled: true, profile: 'home' },
    } as Partial<DesiredState>);
    expect(bundle.enabled).toBe(true);
    expect(bundle.rsyslogConf).toContain('port="6514"');
    expect(bundle.rsyslogConf).toContain('StreamDriver.AuthMode="anon"');
    expect(bundle.rsyslogConf).toContain('/var/log/axonwall-beaver/');
    expect(bundle.rsyslogConf).toContain('queue.saveonshutdown="on"');
    expect(bundle.k3sManifestYaml).toContain('name: beaver-loki');
    expect(bundle.k3sManifestYaml).toContain('grafana/loki:3.4.2');
    expect(bundle.lokiConfigYaml).toContain('retention_period: 2160h');
    expect(bundle.unboundConf).toContain('logs.axonwall.local');
    expect(bundle.archivePolicyJson).toBe('');
  });

  it('compiles syslog-ng ingest and immutable S3 archive posture', () => {
    const bundle = compileBeaverBundle({
      ...k3sState,
      identity: { isolation: { mode: 'none', breakGlassUsers: ['josh'] } },
      beaver: {
        enabled: true,
        profile: 'sla',
        ingest: { engine: 'syslog-ng', requireClientCert: true },
        loki: { storage: 's3', retentionDays: 90 },
        archive: {
          enabled: true,
          endpoint: 'https://s3.example.com',
          bucket: 'beaver-logs',
          objectLockEnabled: true,
          objectLockMode: 'compliance',
          retentionDays: 365,
        },
      },
    } as Partial<DesiredState>);
    expect(bundle.syslogNgConf).toContain('port(6514)');
    expect(bundle.syslogNgConf).toContain('peer-verify(required-trusted)');
    expect(bundle.lokiConfigYaml).toContain('bucketnames: "beaver-logs"');
    const policy = JSON.parse(bundle.archivePolicyJson);
    expect(policy.beaverArchive.objectLock).toEqual({ mode: 'compliance', retentionDays: 365 });
    expect(policy.bucketPolicy.Statement[0].Action).toContain('s3:DeleteObject');
  });

  it('fences SLA profile fail-closed', () => {
    const base = { ...k3sState, beaver: { enabled: true, profile: 'sla' } };
    expect(DesiredStateSchema.safeParse(base).success).toBe(false);
    const udp = {
      ...k3sState,
      beaver: {
        enabled: true,
        profile: 'sla',
        ingest: { udpEnabled: true },
        archive: { enabled: true, bucket: 'beaver-logs', objectLockEnabled: true },
      },
    };
    expect(DesiredStateSchema.safeParse(udp).success).toBe(false);
    const ok = {
      ...k3sState,
      identity: { isolation: { mode: 'none', breakGlassUsers: ['josh'] } },
      beaver: {
        enabled: true,
        profile: 'sla',
        archive: { enabled: true, bucket: 'beaver-logs', objectLockEnabled: true },
      },
    };
    expect(DesiredStateSchema.safeParse(ok).success).toBe(true);
  });

  it('requires k3s for Loki but allows rsyslog-only ingest', () => {
    expect(
      DesiredStateSchema.safeParse({ beaver: { enabled: true, profile: 'home' } }).success,
    ).toBe(false);
    expect(
      DesiredStateSchema.safeParse({
        beaver: { enabled: true, profile: 'home', loki: { enabled: false } },
      }).success,
    ).toBe(true);
  });

  it('sla beaver is a vault: central LDAP rejected', () => {
    const central = {
      ...k3sState,
      identity: { isolation: { mode: 'central', allowedGroups: ['axonwall-admins'] } },
      beaver: {
        enabled: true,
        profile: 'sla',
        archive: { enabled: true, bucket: 'beaver-logs', objectLockEnabled: true },
      },
    };
    expect(DesiredStateSchema.safeParse(central).success).toBe(false);
  });

  it('nft hook allows ingest ports only from allowedSources', () => {
    const hook = getNftPluginHook('beaver-log-ingest');
    const state = DesiredStateSchema.parse({
      ...k3sState,
      beaver: {
        enabled: true,
        profile: 'home',
        ingest: { allowedSources: ['10.11.5.0/24', 'fd00::/64'], udpEnabled: true },
      },
    });
    const rules = hook?.compileNftRules?.(state, {})?.rules ?? [];
    expect(rules).toContain(
      'ip saddr { 10.11.5.0/24 } tcp dport 6514 accept comment "beaver-ingest-tls"',
    );
    expect(rules).toContain(
      'ip6 saddr { fd00::/64 } udp dport 514 accept comment "beaver-ingest-udp"',
    );
    expect(rules.some((r) => r.startsWith('tcp dport'))).toBe(false);
  });

  it('rejects TLS port collision with plaintext ingest', () => {
    const bad = {
      ...k3sState,
      beaver: { enabled: true, ingest: { tlsPort: 514 } },
    };
    expect(DesiredStateSchema.safeParse(bad).success).toBe(false);
  });
});
