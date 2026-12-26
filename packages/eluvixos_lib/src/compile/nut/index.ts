import type { NutUpsConfig } from '../../schemas/index.js';

export interface NutUpsCompilationOutput {
  upsConf: string;
  nutConf: string;
  upsdUsers: string;
  upsmonConf: string;
}

/**
 * Compiles Network UPS Tools (NUT) configuration files
 * (/etc/nut/ups.conf, /etc/nut/nut.conf, /etc/nut/upsd.users, /etc/nut/upsmon.conf).
 */
export function compileNutUps(config: NutUpsConfig): NutUpsCompilationOutput {
  const safeName = config.name.split(/[\r\n\]]/)[0].trim().replace(/[^a-zA-Z0-9_-]/g, '') || 'ups';
  const safeDriver = config.driver.split(/[\r\n]/)[0].trim().replace(/[^a-zA-Z0-9_.-]/g, '') || 'usbhid-ups';
  const safePort = config.port.split(/[\r\n]/)[0].trim().replace(/[\r\n\s]+/g, '') || 'auto';
  const safeShutdownBatteryPct = Math.max(1, Math.min(100, Number(config.shutdownBatteryPct) || 20));
  const safeLowBatteryRuntimeSec = Math.max(0, Math.min(86400, Number(config.lowBatteryRuntimeSec) || 300));
  const monPass =
    (config.monitorPassword && config.monitorPassword.replace(/[\r\n\s]+/g, '').trim()) ||
    generateRandomNutMonitorPassword();

  const upsLines: string[] = [];
  upsLines.push('# /etc/nut/ups.conf - Managed by EluvixOS UPS');
  upsLines.push('maxretry = 3');
  upsLines.push('');
  upsLines.push(`[${safeName}]`);
  upsLines.push(`    driver = ${safeDriver}`);
  upsLines.push(`    port = ${safePort}`);
  upsLines.push('    desc = "EluvixOS Protected Battery Backup"');
  upsLines.push(`    override.battery.charge.low = ${safeShutdownBatteryPct}`);
  upsLines.push(`    override.battery.runtime.low = ${safeLowBatteryRuntimeSec}`);
  upsLines.push('');

  const nutLines: string[] = [];
  nutLines.push('# /etc/nut/nut.conf - Managed by EluvixOS UPS');
  nutLines.push('MODE=standalone');
  nutLines.push('');

  const usersLines: string[] = [
    '# /etc/nut/upsd.users - Managed by EluvixOS UPS',
    '[upsmon]',
    `    password = ${monPass}`,
    '    upsmon master',
    '',
  ];

  const upsmonLines: string[] = [
    '# /etc/nut/upsmon.conf - Managed by EluvixOS UPS',
    `MONITOR ${safeName}@localhost 1 upsmon ${monPass} master`,
    'MINSUPPLIES 1',
    'SHUTDOWNCMD "/sbin/shutdown -h +0"',
    'POLLFREQ 5',
    'POLLFREQALERT 5',
    'HOSTSYNC 15',
    'DEADTIME 15',
    'POWERDOWNFLAG /etc/killpower',
    '',
  ];

  return {
    upsConf: upsLines.join('\n'),
    nutConf: nutLines.join('\n'),
    upsdUsers: usersLines.join('\n'),
    upsmonConf: upsmonLines.join('\n'),
  };
}

function generateRandomNutMonitorPassword(): string {
  // CSPRNG 24-hex secret (browser/Edge/Node compatible without node:crypto import).
  const bytes = new Uint8Array(12);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}
