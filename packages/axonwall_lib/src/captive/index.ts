import type { CaptivePortalConfig, CaptivePortalZone } from '../schemas/index.js';
import { DEFAULT_CAPTIVE_PORTAL_SESSION_TIMEOUT_MINUTES } from '../schemas/index.js';
import { isValidCIDR, isValidIPv4, isValidIPv6, isValidMAC } from '../util/index.js';

export interface CaptiveSession {
  sessionId: string;
  zone: string;
  clientIp: string;
  clientMac: string;
  username: string;
  createdAt: number;
  expiresAt: number;
  downloadBytes: number;
  uploadBytes: number;
}

export interface CompiledCaptivePortal {
  nftRules: string[];
  warnings: string[];
}

/**
 * Compiles Captive Portal zone settings into nftables redirection rules.
 * Redirects unauthenticated HTTP and HTTPS requests to the local captive portal portal web service.
 */
export function compileCaptivePortal(config?: CaptivePortalConfig): CompiledCaptivePortal {
  if (!config || !config.enabled || !config.zones || config.zones.length === 0) {
    return { nftRules: [], warnings: [] };
  }

  const SAFE_IFACE = /^[a-zA-Z0-9_.:-]+$/;
  const nftRules: string[] = [];
  const warnings: string[] = [
    // Hunt #2 S5-16: compiled rules only intercept HTTP in the NAT
    // prerouting chain. They do not by themselves block unauthenticated
    // forwarded traffic or admit authenticated sessions -- that
    // enforcement must exist downstream (dynamic session sets), or the
    // portal is advisory only.
    'Captive portal compilation emits HTTP interception only; unauthenticated-traffic blocking and authenticated-session admission require downstream dynamic enforcement.',
  ];

  for (const zone of config.zones) {
    if (!zone.enabled) continue;
    const iface = String(zone.interface || '').trim();
    if (!SAFE_IFACE.test(iface)) {
      throw new Error(`Invalid captive portal interface: ${zone.interface}`);
    }
    const safeZoneName = String(zone.name || 'portal').replace(/[^a-zA-Z0-9_-]/g, '_');
    const port = Math.max(1, Math.min(65535, Math.trunc(Number(zone.listenPort) || 8999)));

    // Audit 2026-12-14 L-34: passthrough entries bypass captive
    // authentication entirely, so they are logged when compiled —
    // an operator-added MAC/IP that is never reviewed is a silent
    // hole. (Expiry of passthrough entries is not modelled in the
    // schema; review them in the compiled log output.)
    for (const rawMac of zone.passThroughMacs) {
      const mac = String(rawMac).trim();
      if (!isValidMAC(mac)) continue;
      const normMac = mac.replace(/-/g, ':').toLowerCase();
      console.warn(`[captive] Zone "${zone.name}": passthrough MAC ${normMac} bypasses captive authentication`);
      nftRules.push(`iifname "${iface}" ether saddr ${normMac} accept comment "captive-passthrough-mac"`);
    }

    // Skip passthrough IPs
    for (const rawIp of zone.passThroughIps) {
      const ip = String(rawIp).trim();
      if (!(isValidIPv4(ip) || isValidIPv6(ip) || isValidCIDR(ip))) continue;
      console.warn(`[captive] Zone "${zone.name}": passthrough IP ${ip} bypasses captive authentication`);
      const family = ip.includes(':') ? 'ip6' : 'ip';
      nftRules.push(`iifname "${iface}" ${family} saddr ${ip} accept comment "captive-passthrough-ip"`);
    }

    // HTTP redirection to captive portal. Hunt #2 S5-16: HTTPS is NOT
    // redirected to the plain-HTTP portal port -- that breaks TLS with
    // a certificate error and trains users to click through warnings.
    // OS captive-portal probes are HTTP; that is the interception point.
    nftRules.push(
      `iifname "${iface}" tcp dport 80 redirect to :${port} comment "captive-${safeZoneName}-http"`
    );
  }

  return { nftRules, warnings };
}

/**
 * In-memory / transactional session manager for captive portal guests.
 */
export class CaptiveSessionManager {
  private sessions: Map<string, CaptiveSession> = new Map();

  createSession(
    zone: CaptivePortalZone,
    clientIp: string,
    clientMac: string,
    username: string
  ): CaptiveSession {
    const sessionId = `sess_${Date.now()}_${crypto.randomUUID().replace(/-/g, '').slice(0, 12)}`;
    const now = Date.now();
    // Audit 2026-12-14 L-34: default session length is 2 hours
    // (shared default, see schemas); the fallback only covers zones
    // compiled without schema parsing.
    const durationMs =
      (zone.sessionTimeoutMinutes || DEFAULT_CAPTIVE_PORTAL_SESSION_TIMEOUT_MINUTES) * 60 * 1000;

    const session: CaptiveSession = {
      sessionId,
      zone: zone.name,
      clientIp,
      clientMac,
      username,
      createdAt: now,
      expiresAt: now + durationMs,
      downloadBytes: 0,
      uploadBytes: 0,
    };

    this.sessions.set(sessionId, session);
    return session;
  }

  private pruneExpired(now: number): void {
    for (const [id, s] of this.sessions.entries()) {
      if (s.expiresAt <= now) {
        this.sessions.delete(id);
      }
    }
  }

  isClientAuthenticated(clientIp: string, clientMac?: string): boolean {
    const now = Date.now();
    this.pruneExpired(now);
    const normIp = clientIp.trim();
    const normMac = clientMac?.trim().toLowerCase() || '';
    for (const s of this.sessions.values()) {
      if (s.clientIp !== normIp) continue;
      const sessionMac = s.clientMac?.trim().toLowerCase() || '';
      // Audit 2026-12-14 L-34: a session created with a MAC is
      // MAC-bound — an IP-only match must not authenticate it, or a
      // later DHCP reassignment inherits the previous owner's
      // session. Only sessions recorded without a MAC at all may
      // match by IP alone.
      if (sessionMac) {
        if (normMac && normMac === sessionMac) return true;
      } else {
        return true;
      }
    }
    return false;
  }

  terminateSession(sessionId: string): boolean {
    return this.sessions.delete(sessionId);
  }

  getActiveSessions(): CaptiveSession[] {
    const now = Date.now();
    this.pruneExpired(now);
    return Array.from(this.sessions.values());
  }
}
