import { z } from 'zod';
import type { DesiredState } from '../schemas/index.js';

const IFACE_RE = /^[a-zA-Z0-9_.-]{1,15}$/;
const COMMENT_RE = /^[a-zA-Z0-9 _.:/-]{0,64}$/;

export const UkiPortForwardRuleSchema = z.object({
  proto: z.enum(['tcp', 'udp']),
  wanPort: z.number().int().min(1).max(65535),
  targetIp: z.string().min(7).max(45),
  targetPort: z.number().int().min(1).max(65535),
  comment: z.string().regex(COMMENT_RE).optional(),
});
export type UkiPortForwardRule = z.infer<typeof UkiPortForwardRuleSchema>;

export const UkiFilterRuleSchema = z.object({
  action: z.enum(['accept', 'drop', 'reject']),
  inInterface: z.string().regex(IFACE_RE).optional(),
  outInterface: z.string().regex(IFACE_RE).optional(),
  proto: z.enum(['tcp', 'udp', 'icmp', 'icmpv6']).optional(),
  srcCidr: z.string().max(64).optional(),
  dstCidr: z.string().max(64).optional(),
  dstPort: z.number().int().min(1).max(65535).optional(),
  comment: z.string().regex(COMMENT_RE).optional(),
});
export type UkiFilterRule = z.infer<typeof UkiFilterRuleSchema>;

export const UkiIPv6AllowRuleSchema = z.object({
  proto: z.enum(['tcp', 'udp', 'icmpv6']),
  dstCidr: z.string().max(64).optional(),
  dstPort: z.number().int().min(1).max(65535),
  comment: z.string().regex(COMMENT_RE).optional(),
});

export const UkiDesiredConfigSchema = z.object({
  wanInterface: z.string().regex(IFACE_RE).optional(),
  lanInterface: z.string().regex(IFACE_RE).optional(),
  mgmtInterface: z.string().regex(IFACE_RE).optional(),
  interfaces: z
    .array(
      z.object({
        name: z.string(),
        device: z.string().regex(IFACE_RE),
        address: z.string().optional(),
        gateway: z.string().optional(),
        ipv6Mode: z.string().optional(),
        ipv6Address: z.string().optional(),
        mtu: z.number().int().min(576).max(9216).optional(),
        enabled: z.boolean(),
      }),
    )
    .optional(),
  routes: z
    .array(
      z.object({
        destination: z.string(),
        gateway: z.string(),
        device: z.string().optional(),
      }),
    )
    .optional(),
  firewall: z
    .object({
      defaultForwardPolicy: z.enum(['drop', 'accept']).optional(),
      masquerade: z.boolean().optional(),
      allowLanToWan: z.boolean().optional(),
      apiAllowCidrs: z.array(z.string()).optional(),
      portForwards: z.array(UkiPortForwardRuleSchema).optional(),
      rules: z.array(UkiFilterRuleSchema).optional(),
      ipv6Allow: z.array(UkiIPv6AllowRuleSchema).optional(),
    })
    .optional(),
  portForwards: z.array(UkiPortForwardRuleSchema).optional(),
  companions: z
    .object({
      enable: z.array(z.string()).optional(),
      disable: z.array(z.string()).optional(),
    })
    .optional(),
  harvester: z
    .object({
      enabled: z.boolean(),
      maxBufferedEvents: z.number().int().min(64).max(16384).optional(),
      flushIntervalSec: z.number().int().min(1).max(300).optional(),
    })
    .optional(),
  edgeVault: z
    .object({
      enabled: z.boolean(),
      maxDiskUsagePercent: z.number().int().min(10).max(98).optional(),
      maxTotalBytes: z.number().int().nonnegative().optional(),
      backupRateLimitMBps: z.number().int().min(1).max(2000).optional(),
      masterRateLimitMBps: z.number().int().min(1).max(2000).optional(),
      pauseBulkOnMaster: z.boolean().optional(),
      requireEncrypted: z.boolean().optional(),
      hubVerifyPubKeyHex: z.string().regex(/^[0-9a-fA-F]{64}$/).optional(),
      tiers: z
        .object({
          'control-plane': z.object({ enabled: z.boolean(), maxBytes: z.number().int().nonnegative().optional(), maxObjects: z.number().int().min(0).optional(), retentionHours: z.number().int().min(0).optional(), allowAutoPrune: z.boolean().optional() }).optional(),
          'audit-ledger': z.object({ enabled: z.boolean(), maxBytes: z.number().int().nonnegative().optional(), maxObjects: z.number().int().min(0).optional(), retentionHours: z.number().int().min(0).optional(), allowAutoPrune: z.boolean().optional() }).optional(),
          'golden-artifacts': z.object({ enabled: z.boolean(), maxBytes: z.number().int().nonnegative().optional(), maxObjects: z.number().int().min(0).optional(), retentionHours: z.number().int().min(0).optional(), allowAutoPrune: z.boolean().optional() }).optional(),
          'vm-deltas': z.object({ enabled: z.boolean(), maxBytes: z.number().int().nonnegative().optional(), maxObjects: z.number().int().min(0).optional(), retentionHours: z.number().int().min(0).optional(), allowAutoPrune: z.boolean().optional() }).optional(),
          'ha-witness': z.object({ enabled: z.boolean(), maxBytes: z.number().int().nonnegative().optional(), maxObjects: z.number().int().min(0).optional(), retentionHours: z.number().int().min(0).optional(), allowAutoPrune: z.boolean().optional() }).optional(),
        })
        .strict()
        .optional(),
    })
    .optional(),
  rawNftOverride: z.string().optional(),
  confirmTimeoutSec: z.number().int().min(0).max(600).optional(),
});
export type UkiDesiredConfig = z.infer<typeof UkiDesiredConfigSchema>;

export const UkiApiPathSchema = z
  .string()
  .min(1)
  .max(256)
  .refine((p) => {
    if (!(p === '/openapi.json' || p.startsWith('/api/v1/'))) return false;
    if (/[\x00-\x1f\x7f\s#\\]/.test(p)) return false;
    if (p.includes('..') || p.includes('://')) return false;
    if (/%(?:2e|2f|5c|23|20|0[0-9a-f]|1[0-9a-f]|7f)/i.test(p)) return false;
    try {
      const u = new URL(p, 'https://uki.invalid');
      return (
        u.origin === 'https://uki.invalid' &&
        u.hash === '' &&
        (u.pathname === '/openapi.json' || u.pathname.startsWith('/api/v1/'))
      );
    } catch {
      return false;
    }
  }, 'UKI API path must equal /openapi.json or start with /api/v1/ without traversal, encoded separators, control chars, or scheme');

export const UkiTunnelRequestSchema = z.object({
  satelliteId: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/).optional(),
  targetUrl: z.string().url().optional(),
  bearerToken: z.string().min(1).max(512).optional(),
  method: z.enum(['GET', 'POST', 'PUT', 'DELETE']).default('GET'),
  path: UkiApiPathSchema,
  body: z.unknown().optional(),
});
export type UkiTunnelRequest = z.infer<typeof UkiTunnelRequestSchema>;

function sanitizeComment(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const cleaned = raw.replace(/[^a-zA-Z0-9 _.:/-]/g, '').trim().slice(0, 64);
  return cleaned || undefined;
}

/**
 * Translates an Ecosystem OS DesiredState into a self-contained UkiDesiredConfig
 * understood directly by the standalone Axonwall Go binary / UKI API.
 */
export function translateDesiredStateToUkiConfig(
  state: Partial<DesiredState>,
  options: { satelliteId?: string; confirmTimeoutSec?: number } = {},
): UkiDesiredConfig {
  const hostedEdge = state.hostedEdge as any;
  const fleetNode = options.satelliteId
    ? (state.fleet?.nodes ?? []).find((n) => n.id.toLowerCase() === options.satelliteId!.toLowerCase())
    : undefined;

  const wanInterface = (fleetNode?.wanInterface || hostedEdge?.wan?.device || 'eth0') as string;
  const lanInterface = (fleetNode?.lanInterface || hostedEdge?.lan?.device || 'eth1') as string;

  const rawPfs: any[] = fleetNode?.portForwards || hostedEdge?.portForwards || [];
  const portForwards: UkiPortForwardRule[] = rawPfs
    .filter((pf: any) => pf && (pf.proto === 'tcp' || pf.proto === 'udp') && pf.wanPort && pf.targetIp && pf.targetPort)
    .map((pf: any) => ({
      proto: pf.proto,
      wanPort: Number(pf.wanPort),
      targetIp: String(pf.targetIp),
      targetPort: Number(pf.targetPort),
      ...(sanitizeComment(pf.comment) ? { comment: sanitizeComment(pf.comment) } : {}),
    }));

  const rawRules: any[] = (state.rules ?? []).filter((r: any) => r && r.enabled !== false);
  const filterRules: UkiFilterRule[] = rawRules
    .filter((r) => r.action === 'pass' || r.action === 'accept' || r.action === 'block' || r.action === 'drop' || r.action === 'reject')
    .filter((r) => !r.protocol || ['tcp', 'udp', 'icmp', 'icmpv6'].includes(String(r.protocol).toLowerCase()))
    .slice(0, 200)
    .map((r) => {
      const action: 'accept' | 'drop' | 'reject' =
        r.action === 'pass' || r.action === 'accept' ? 'accept' : r.action === 'reject' ? 'reject' : 'drop';
      const parsedPort = r.destinationPort && /^\d+$/.test(String(r.destinationPort)) ? Number(r.destinationPort) : undefined;
      return {
        action,
        ...(r.protocol ? { proto: String(r.protocol).toLowerCase() as 'tcp' | 'udp' | 'icmp' | 'icmpv6' } : {}),
        ...(parsedPort && parsedPort >= 1 && parsedPort <= 65535 ? { dstPort: parsedPort } : {}),
        ...(sanitizeComment(r.description) ? { comment: sanitizeComment(r.description) } : {}),
      };
    });

  const rawRoutes: any[] = hostedEdge?.routes || (fleetNode as any)?.routes || [];
  const routes = rawRoutes
    .filter((rt) => rt && rt.destination && rt.gateway)
    .map((rt) => ({
      destination: String(rt.destination),
      gateway: String(rt.gateway),
      ...(rt.device ? { device: String(rt.device) } : {}),
    }));

  const harvesterEnabled =
    (state as any)?.threatHarvester?.enabled === true ||
    Boolean(hostedEdge?.plugins?.includes?.('ebpf-threat-harvester'));

  const rawVault = (fleetNode as any)?.edgeVault;
  const edgeVault = rawVault
    ? {
        enabled: rawVault.enabled !== false,
        ...(rawVault.maxDiskUsagePercent ? { maxDiskUsagePercent: Number(rawVault.maxDiskUsagePercent) } : {}),
        ...(rawVault.maxTotalGB ? { maxTotalBytes: Math.round(Number(rawVault.maxTotalGB) * 1024 * 1024 * 1024) } : {}),
        ...(rawVault.backupRateLimitMBps ? { backupRateLimitMBps: Number(rawVault.backupRateLimitMBps) } : {}),
        ...(rawVault.masterRateLimitMBps ? { masterRateLimitMBps: Number(rawVault.masterRateLimitMBps) } : {}),
        pauseBulkOnMaster: rawVault.pauseBulkOnMaster !== false,
        requireEncrypted: rawVault.requireEncrypted !== false,
        ...(rawVault.hubVerifyPubKeyHex ? { hubVerifyPubKeyHex: String(rawVault.hubVerifyPubKeyHex) } : {}),
        ...(rawVault.tiers
          ? {
              tiers: Object.fromEntries(
                Object.entries(rawVault.tiers).map(([k, v]: [string, any]) => [
                  k,
                  {
                    enabled: v?.enabled !== false,
                    ...(v?.maxGB ? { maxBytes: Math.round(Number(v.maxGB) * 1024 * 1024 * 1024) } : {}),
                    ...(v?.maxObjects !== undefined ? { maxObjects: Number(v.maxObjects) } : {}),
                    ...(v?.retentionHours !== undefined ? { retentionHours: Number(v.retentionHours) } : {}),
                    allowAutoPrune: v?.allowAutoPrune !== false,
                  },
                ]),
              ),
            }
          : {}),
      }
    : undefined;

  return UkiDesiredConfigSchema.parse({
    wanInterface,
    lanInterface,
    ...(routes.length > 0 ? { routes } : {}),
    firewall: {
      defaultForwardPolicy: 'drop',
      masquerade: true,
      allowLanToWan: true,
      portForwards,
      ...(filterRules.length > 0 ? { rules: filterRules } : {}),
    },
    harvester: {
      enabled: harvesterEnabled,
      maxBufferedEvents: 4096,
    },
    ...(edgeVault ? { edgeVault } : {}),
    ...(options.confirmTimeoutSec !== undefined ? { confirmTimeoutSec: options.confirmTimeoutSec } : {}),
  });
}
