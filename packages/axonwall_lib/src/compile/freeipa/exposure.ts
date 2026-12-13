import type { DesiredState } from '../../schemas/index.js';
import { isPluginEnabled } from '../../plugins/index.js';
import type { DnsRecordDeclaration } from '../records/index.js';
import { buildUnboundLocalDataOverride } from '../k3s/helpers.js';
import { compileFreeIpa, type CompiledFreeIpa } from './index.js';

/**
 * FreeIPA exposure (capability program Phase 4, slice 4.6).
 *
 * Host consumers reach LDAPS/Kerberos by SAN-valid FQDNs: HAProxy
 * TCP fronting on the VRRP VIP for 389/636/88/464 (existing
 * precedent), SRV/TXT/CNAME record declarations through the slice
 * 1.3 collector (host BIND when FreeIPA DNS is off; the same
 * declarations render into the enterprise backend otherwise),
 * Unbound overrides pinning server FQDNs to the VIP, and the web UI
 * ingress shape (Traefik, first server FQDN).
 *
 * Dogtag internal ports (7389 LDAP-internal, 8443/9443 CA) are NEVER
 * exposed: no toggle exists, and the compiler asserts its own
 * output cannot contain them. Kerberos/kpasswd UDP (88/464) cannot
 * ride HAProxy TCP; the UDP shape is spike-gated (0A readout) and
 * flagged, never silently dropped.
 *
 * SPIKE-GATED (D18): live SAN validation / SSSD bind via FQDN is
 * unverified until the hardware spike.
 */

export const FREEIPA_EXPOSED_TCP_PORTS = {
  ldap: 389,
  ldaps: 636,
  kerberos: 88,
  kpasswd: 464,
} as const;

/** Dogtag/389-ds internal ports: never fronted, no toggle. */
export const FREEIPA_DOGTAG_INTERNAL_PORTS = [7389, 8443, 9443] as const;

export interface FreeIpaExposurePlan {
  enabled: boolean;
  /** HAProxy TCP fragment appended to /etc/haproxy/haproxy.cfg. */
  haproxyTcp: string;
  recordDeclarations: DnsRecordDeclaration[];
  /** Unbound conf.d fragment ('' when no VIP to pin FQDNs to). */
  unboundOverrides: string;
  webUi: { host: string; namespace: string; service: string; port: 443 } | null;
  exposedPorts: number[];
  warnings: string[];
}

export interface FreeIpaExposureOptions {
  /** VRRP VIP to bind frontends / pin FQDNs to; derived from state when omitted. */
  vip?: string;
  /** IPA integrated-BIND addresses for Unbound forwarding, when known. */
  ipaDnsServers?: string[];
}

function resolveVip(state: Partial<DesiredState> | null | undefined, opts?: FreeIpaExposureOptions): string {
  if (opts?.vip) return opts.vip;
  const vips = (state as { virtualIps?: Array<{ ip?: string }> } | null)?.virtualIps ?? [];
  return vips.find((v) => v.ip)?.ip ?? '';
}

export function compileFreeIpaExposure(
  state?: Partial<DesiredState> | null,
  opts?: FreeIpaExposureOptions,
  precompiled?: CompiledFreeIpa,
): FreeIpaExposurePlan {
  const compiled = precompiled ?? compileFreeIpa(state);
  const warnings: string[] = [];
  const empty: FreeIpaExposurePlan = {
    enabled: false,
    haproxyTcp: '',
    recordDeclarations: [],
    unboundOverrides: '',
    webUi: null,
    exposedPorts: [],
    warnings,
  };
  if (!compiled.enabled) return empty;

  const { config, domain, realm, servers } = compiled;
  const vip = resolveVip(state, opts);
  const bindAddr = vip || '*';
  if (!vip) {
    warnings.push(
      'No VRRP VIP configured: FreeIPA HAProxy frontends bind all addresses and server FQDNs are not pinned in Unbound; configure a virtual IP for the HA shape.',
    );
  }
  if (!isPluginEnabled('haproxy', state)) {
    warnings.push(
      'haproxy plugin is disabled: FreeIPA TCP fronting (389/636/88/464) will not be written until HAProxy is enabled.',
    );
  }
  warnings.push(
    'Kerberos/kpasswd UDP (88/464) exposure shape is spike-gated (0A readout); only TCP fronting is compiled. SRV declarations cover both transports.',
  );

  const services: Array<{ key: keyof typeof FREEIPA_EXPOSED_TCP_PORTS; on: boolean }> = [
    { key: 'ldap', on: config.exposure.ldap },
    { key: 'ldaps', on: config.exposure.ldaps },
    { key: 'kerberos', on: config.exposure.kerberos },
    { key: 'kpasswd', on: config.exposure.kpasswd },
  ];
  const exposedPorts: number[] = [];
  const haproxyLines: string[] = [
    '# FreeIPA TCP fronting (Axonwall capability program 4.6).',
    '# Dogtag internal ports 7389/8443/9443 are never exposed.',
  ];
  for (const svc of services) {
    if (!svc.on) continue;
    const port = FREEIPA_EXPOSED_TCP_PORTS[svc.key];
    exposedPorts.push(port);
    haproxyLines.push(
      '',
      `frontend freeipa_${svc.key}`,
      `    bind ${bindAddr}:${port}`,
      '    mode tcp',
      '    option tcplog',
      `    default_backend freeipa_${svc.key}_servers`,
      '',
      `backend freeipa_${svc.key}_servers`,
      '    mode tcp',
      '    balance roundrobin',
      ...servers.map(
        (s, i) => `    server ${s.releaseName} ${s.fqdn}:${port} check inter 5s fall 2 rise 2${i > 0 ? ' backup' : ''}`,
      ),
    );
  }
  const haproxyTcp = exposedPorts.length > 0 ? haproxyLines.join('\n') + '\n' : '';

  // Record declarations (owner freeipa). SRV priority 0, weight 100
  // master / 50 replicas so clients prefer the master but fail over.
  const declarations: DnsRecordDeclaration[] = [];
  const srv = (name: string, port: number) => {
    servers.forEach((s, i) => {
      declarations.push({
        zone: domain,
        name,
        type: 'SRV',
        value: `${i === 0 ? 0 : 10} ${i === 0 ? 100 : 50} ${port} ${s.fqdn}`,
        owner: 'freeipa',
      });
    });
  };
  if (config.exposure.ldap) srv('_ldap._tcp', 389);
  if (config.exposure.ldaps) srv('_ldaps._tcp', 636);
  if (config.exposure.kerberos) {
    srv('_kerberos._tcp', 88);
    srv('_kerberos._udp', 88);
    declarations.push({ zone: domain, name: '_kerberos', type: 'TXT', value: realm, owner: 'freeipa' });
  }
  if (config.exposure.kpasswd) {
    srv('_kpasswd._tcp', 464);
    srv('_kpasswd._udp', 464);
  }
  if (servers[0]) {
    declarations.push({
      zone: domain,
      name: 'ipa-ca',
      type: 'CNAME',
      value: servers[0].fqdn,
      owner: 'freeipa',
    });
  }
  if (vip) {
    for (const s of servers) {
      declarations.push({
        zone: domain,
        name: s.fqdn.slice(0, -(domain.length + 1)),
        type: 'A',
        value: vip,
        owner: 'freeipa',
      });
    }
  }

  const unboundParts: string[] = [];
  if (vip) {
    for (const s of servers) {
      unboundParts.push(
        buildUnboundLocalDataOverride(
          '# FreeIPA server FQDN pinned to the VRRP VIP (SAN-valid host access)',
          s.fqdn,
          vip,
        ),
      );
    }
  }
  if (config.dnsEnabled && opts?.ipaDnsServers && opts.ipaDnsServers.length > 0) {
    unboundParts.push(
      [
        '# Forward the identity zone to FreeIPA integrated BIND',
        'forward-zone:',
        `    name: "${domain}"`,
        ...opts.ipaDnsServers.map((ip) => `    forward-addr: ${ip}`),
        '',
      ].join('\n'),
    );
  } else if (config.dnsEnabled) {
    warnings.push(
      'FreeIPA integrated DNS is on but no IPA BIND addresses are known yet: Unbound forwarding for the identity zone is not compiled (SRV declarations still publish via the active DNS backend).',
    );
  }

  const plan: FreeIpaExposurePlan = {
    enabled: true,
    haproxyTcp,
    recordDeclarations: declarations,
    unboundOverrides: unboundParts.join('\n'),
    webUi:
      config.exposure.webUi && servers[0]
        ? { host: servers[0].fqdn, namespace: config.namespace, service: servers[0].releaseName, port: 443 }
        : null,
    exposedPorts,
    warnings,
  };

  // Construction fence: Dogtag internal ports can never appear as
  // exposed ports or HAProxy binds/backends, whatever the toggles.
  for (const port of FREEIPA_DOGTAG_INTERNAL_PORTS) {
    if (plan.exposedPorts.includes(port) || new RegExp(`:${port}\\b`).test(plan.haproxyTcp)) {
      throw new Error(`freeipa exposure compiler bug: Dogtag internal port ${port} would be exposed`);
    }
  }
  return plan;
}
