'use server';

import { getSession } from './auth';
import { assertActionPermitted } from './auth-guard';
import { callAgentApi, callAgentApiResponse } from './agent-client';
import { assertPluginEnabled } from './plugin-guard';

export interface SmartAttribute {
  id: number;
  name: string;
  flag: string;
  value: number;
  worst: number;
  thresh: number;
  attrType: string;
  updated: string;
  whenFailed: string;
  rawValue: string;
  critical: boolean;
}

export interface SmartSelfTestEntry {
  num: number;
  description: string;
  status: string;
  remaining: string;
  lifetimeHours: string;
  lbaOfFirstError: string;
}

export interface SmartDeviceReport {
  device: string;
  name: string;
  sizeBytes: number;
  rotational: boolean;
  transport: string;
  modelFamily: string;
  deviceModel: string;
  serialNumber: string;
  firmwareVersion: string;
  rotationRate: string;
  capacityText: string;
  assessment: 'PASSED' | 'FAILED' | 'UNKNOWN';
  smartPassed: boolean;
  smartUnknown: boolean;
  temperatureC?: number;
  tempMinC?: number;
  tempMaxC?: number;
  powerOnHours?: number;
  powerCycleCount?: number;
  wearRemainingPct?: number;
  reallocatedSectors: number;
  pendingSectors: number;
  uncorrectableErrors: number;
  crcErrors: number;
  attributes: SmartAttribute[];
  selfTests: SmartSelfTestEntry[];
  warnings: string[];
  rawOutput: string;
}

export interface SmartFleetSummary {
  installed: boolean;
  smartctlVersion: string;
  smartdActive: boolean;
  smartdState: string;
  collectedAt: string;
  totalDrives: number;
  passedCount: number;
  warningCount: number;
  failedCount: number;
  devices: SmartDeviceReport[];
}

export async function getSmartHealthOverview(): Promise<SmartFleetSummary> {
  const session = await getSession();
  assertActionPermitted(session);
  await assertPluginEnabled('smartmontools');

  const res = await callAgentApi<SmartFleetSummary>('/v1/smart/status', 'GET', undefined, 30_000);
  if (!res) {
    throw new Error('Daemon unavailable: could not collect S.M.A.R.T. health telemetry from axonwalld.');
  }
  return res;
}

export async function runSmartSelfTestAction(
  device: string,
  testType: 'short' | 'long' | 'conveyance' | 'abort'
): Promise<{ success: boolean; output: string; message: string }> {
  const session = await getSession();
  assertActionPermitted(session, 'admin');
  await assertPluginEnabled('smartmontools');

  if (!/^\/dev\/[a-zA-Z0-9/_-]+$/.test(device) || device.includes('..')) {
    throw new Error('Invalid block device path');
  }

  const res = await callAgentApiResponse<{ success: boolean; output?: string; error?: string }>(
    '/v1/smart/test',
    'POST',
    { device, testType },
    30_000
  );
  if (!res) {
    return {
      success: false,
      output: '',
      message: `Daemon unavailable: S.M.A.R.T. ${testType} test did not execute on '${device}'.`,
    };
  }
  return {
    success: Boolean(res.success),
    output: res.output || '',
    message: res.success
      ? `S.M.A.R.T. ${testType} command completed for ${device}.`
      : res.error || `Failed to run S.M.A.R.T. ${testType} test on ${device}.`,
  };
}
