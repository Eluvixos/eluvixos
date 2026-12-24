import { describe, expect, it } from 'vitest';
import type { DesiredState } from '@eluvixos/lib/schemas';
import {
  applyCellExposureMode,
  buildExposureMatrixCatalog,
  buildWanFailoverOrder,
  computeMatrixPosture,
  getCellExposureMode,
  matchForwardForRow,
} from '../exposure-matrix';

const sampleState = {
  version: 1,
  ha: {
    enabled: true,
    nodeRole: 'master',
    role: 'master',
    vrrpInstances: [
      {
        name: 'VI_WAN',
        vrid: 51,
        interface: 'eth1',
        priority: 150,
        independentSync: true,
        virtualIps: ['148.135.193.200/27'],
      },
      {
        name: 'VI_LAN',
        vrid: 52,
        interface: 'eth0',
        priority: 150,
        virtualIps: ['10.80.0.200/24'],
      },
    ],
  },
  system: {
    hostname: 'klaxon',
  },
  fleet: {
    enabled: true,
    listenPort: 2966,
    defaultHeartbeatIntervalSec: 30,
    watchdogTimeoutSec: 60,
    nodes: [
      {
        id: 'suzuki',
        name: 'suzuki',
        role: 'edge-ngfw',
        edgeRole: 'primary',
        wanAddress: '148.135.193.204/27',
        vrrp: {
          enabled: true,
          vrid: 51,
          interface: 'eth1',
          priority: 200,
          virtualIps: ['148.135.193.200/27'],
        },
        portForwards: [
          {
            proto: 'tcp',
            wanPort: 443,
            targetIp: '10.80.0.200',
            targetPort: 443,
            destinationIp: '148.135.193.200',
            snat: true,
            enabled: true,
          },
        ],
        arch: 'amd64',
        os: 'AxonWall Edge UKI (PID 1 Go)',
        status: 'online',
        wireguard: { connected: false },
        activePolicyVersion: 1,
      },
      {
        id: 'kabuki',
        name: 'kabuki',
        role: 'edge-ngfw',
        edgeRole: 'standby',
        wanAddress: '148.135.193.205/27',
        vrrp: {
          enabled: true,
          vrid: 51,
          interface: 'eth1',
          priority: 175,
          virtualIps: ['148.135.193.200/27'],
        },
        arch: 'amd64',
        os: 'AxonWall Edge UKI (PID 1 Go)',
        status: 'online',
        wireguard: { connected: false },
        activePolicyVersion: 1,
      },
      {
        id: 'sukiyaki',
        name: 'sukiyaki',
        role: 'edge-ngfw',
        edgeRole: 'break-glass',
        wanAddress: '148.135.193.206/27',
        vrrp: {
          enabled: false,
          vrid: 51,
          priority: 100,
          virtualIps: [],
        },
        arch: 'amd64',
        os: 'AxonWall Edge UKI (PID 1 Go)',
        status: 'online',
        wireguard: { connected: false },
        activePolicyVersion: 1,
      },
    ],
  },
} as unknown as DesiredState;

describe('exposure-matrix helpers', () => {
  it('orders WAN VRRP failover descending and excludes break-glass node from VIP chain', () => {
    const order = buildWanFailoverOrder(sampleState);
    expect(order.map((e) => e.id)).toEqual(['suzuki', 'kabuki', 'host:klaxon:VI_WAN']);
    expect(order.map((e) => e.priority)).toEqual([200, 175, 150]);
  });

  it('discovers core services targeted at Hub LAN VIP and tracks VIP vs Node WAN modes', () => {
    const catalog = buildExposureMatrixCatalog(sampleState);
    const httpsRow = catalog.find((r) => r.serviceId === 'https-ingress')!;
    expect(httpsRow).toBeDefined();
    expect(httpsRow.targetIp).toBe('10.80.0.200');

    const suzuki = sampleState.fleet!.nodes[0];
    const matched = matchForwardForRow(suzuki.portForwards, httpsRow);
    expect(getCellExposureMode(matched)).toBe('vip-only');

    const updated = applyCellExposureMode(suzuki.portForwards, httpsRow, 'node-wan', '148.135.193.200', false);
    const nextMatch = matchForwardForRow(updated, httpsRow);
    expect(getCellExposureMode(nextMatch)).toBe('node-wan');
    expect(nextMatch?.snat).toBe(false);
  });

  it('reports transitional-snat vs pure-uki-direct posture', () => {
    expect(computeMatrixPosture(sampleState.fleet!.nodes)).toBe('transitional-snat');
  });
});
