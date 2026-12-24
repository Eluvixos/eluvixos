import { describe, expect, it } from 'vitest';
import { compileGatusNtfyBundle } from './gatus-ntfy.js';
import { compileAlertStackBundle } from './alert-stack.js';
import { compileGlitchTipBundle } from './glitchtip.js';
import type { DesiredState } from '../../schemas/index.js';

describe('Monitoring & Alerting Plugins (Gatus+ntfy, AlertStack, GlitchTip)', () => {
  const baseState: Partial<DesiredState> = {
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
    ha: {
      enabled: true,
      mode: 'active-passive',
      syncInterface: 'eth2',
      vrrpInstances: [
        {
          name: 'LAN_VIP',
          interface: 'eth0',
          virtualRouterId: 51,
          priority: 200,
          virtualIps: ['10.80.0.200/24'],
        },
      ],
    },
    k3s: {
      enabled: true,
      clusterToken: 'tok',
      workloads: [
        {
          name: 'townhall',
          namespace: 'townhall',
          image: 'townhall:latest',
          replicas: 1,
          enabled: true,
          ingressHostname: 'townhall.webhosting.coop',
          port: 3000,
        },
      ],
    },
    headscale: {
      enabled: true,
      serverUrl: 'https://mesh.axonwall.com:8444',
    },
  };

  it('compiles Gatus+ntfy with auto-discovered VIP, LDAPS, Headscale, and Ingress TLS checks', () => {
    const bundle = compileGatusNtfyBundle({
      ...baseState,
      gatusNtfy: {
        enabled: true,
        namespace: 'monitoring',
        gatusHostname: 'status.axonwall.com',
        ntfyHostname: 'ntfy.axonwall.com',
        ntfyTopic: 'ops-alerts',
        certExpiryWarnHours: 336,
        endpoints: [
          {
            name: 'DeckNexus Portal',
            group: 'portals',
            url: 'https://portal.axonwall.com/login',
            interval: '60s',
            conditions: ['[STATUS] == 200', '[CERTIFICATE_EXPIRATION] > 336h'],
            clientInsecure: false,
          },
        ],
      },
    });

    expect(bundle.enabled).toBe(true);
    expect(bundle.gatusConfigYaml).toContain('http://ntfy.monitoring.svc.cluster.local/ops-alerts');
    expect(bundle.gatusConfigYaml).toContain('tcp://10.80.0.202:636');
    expect(bundle.gatusConfigYaml).toContain('icmp://10.80.0.200');
    expect(bundle.gatusConfigYaml).toContain('https://townhall.webhosting.coop');
    expect(bundle.gatusConfigYaml).toContain('[CERTIFICATE_EXPIRATION] > 336h');
    expect(bundle.gatusConfigYaml).toContain('https://portal.axonwall.com/login');
    expect(bundle.k3sManifestYaml).toContain('binwiederhier/ntfy:v2.11.0');
    expect(bundle.k3sManifestYaml).toContain('twinproduction/gatus:v5.16.0');
    expect(bundle.unboundConf).toContain('status.axonwall.com');
  });

  it('compiles Alertmanager, vmalert SLO rules, and least-privilege K8s event watcher', () => {
    const bundle = compileAlertStackBundle({
      ...baseState,
      alertStack: {
        enabled: true,
        namespace: 'monitoring',
        alertmanagerHostname: 'alerts.axonwall.com',
        discordWebhookUrl: 'https://discord.com/api/webhooks/123/abc',
      },
    });

    expect(bundle.enabled).toBe(true);
    expect(bundle.alertmanagerConfigYaml).toContain('http://ntfy.monitoring.svc.cluster.local/axonwall-alerts');
    expect(bundle.alertmanagerConfigYaml).toContain('discord_configs');
    expect(bundle.vmAlertRulesYaml).toContain('AxonwallPodCrashLooping');
    expect(bundle.vmAlertRulesYaml).toContain('AxonwallCertExpiringSoon');
    expect(bundle.k3sManifestYaml).toContain('kind: CronJob');
    expect(bundle.k3sManifestYaml).toContain('k8s-event-watcher');
    expect(bundle.k3sManifestYaml).toContain('cert-manager.io');
  });

  it('compiles GlitchTip with fail-closed registration default and Ingress TLS', () => {
    const bundle = compileGlitchTipBundle({
      ...baseState,
      glitchtip: {
        enabled: true,
        namespace: 'monitoring',
        hostname: 'errors.axonwall.com',
      },
    });

    expect(bundle.enabled).toBe(true);
    expect(bundle.config.enableRegistration).toBe(false);
    expect(bundle.k3sManifestYaml).toContain('ENABLE_USER_REGISTRATION');
    expect(bundle.k3sManifestYaml).toContain('"False"');
    expect(bundle.k3sManifestYaml).toContain('glitchtip/glitchtip:v4.2');
    expect(bundle.k3sManifestYaml).toContain('errors.axonwall.com');
    expect(bundle.unboundConf).toContain('errors.axonwall.com');
  });

  it('compiles Gatus+ntfy with Matrix alerting when homeserver, roomId, and accessToken are set', () => {
    const bundle = compileGatusNtfyBundle({
      ...baseState,
      gatusNtfy: {
        enabled: true,
        matrixHomeserverUrl: 'https://matrix.org',
        matrixRoomId: '!room123:matrix.org',
        matrixAccessToken: 'syt_test_token',
      },
    });

    expect(bundle.enabled).toBe(true);
    expect(bundle.gatusConfigYaml).toContain('matrix:');
    expect(bundle.gatusConfigYaml).toContain('server-url: "https://matrix.org"');
    expect(bundle.gatusConfigYaml).toContain('room-id: "!room123:matrix.org"');
    expect(bundle.gatusConfigYaml).toContain('- type: matrix');
  });
});
