export function isXmlFlagSet(val: unknown): boolean {
  return val === '' || val === '1' || val === 1 || val === true || val === 'true' || val === 'yes';
}

export function toXmlArray<T>(val: T | T[] | undefined | null): T[] {
  if (val === undefined || val === null) return [];
  return Array.isArray(val) ? val : [val];
}

export function normalizeXmlPort(raw: unknown, aliasMap: Map<string, string>): string {
  const s = String(raw ?? '').trim();
  if (!s) return '';
  const alias = aliasMap.get(s);
  if (alias) return `$${alias}`;
  const lower = s.toLowerCase();
  const named: Record<string, string> = {
    http: '80',
    https: '443',
    ssh: '22',
    telnet: '23',
    smtp: '25',
    domain: '53',
    dns: '53',
    bootps: '67',
    bootpc: '68',
    tftp: '69',
    ntp: '123',
    snmp: '161',
    ldap: '389',
    ldaps: '636',
    rdp: '3389',
    'ms-wbt-server': '3389',
  };
  if (named[lower]) return named[lower];
  return s.replace(/:/g, '-');
}

export function parseXmlEndpoint(
  endpoint: any,
  aliasMap: Map<string, string>,
  defaultAddr: string,
  mapWanIp = false,
): { addr: string; port: string; negated: boolean } {
  let addr = defaultAddr;
  let port = '';
  let negated = false;

  if (typeof endpoint === 'string') {
    const rawAddr = endpoint.trim();
    if (rawAddr) {
      const aliasMatch = aliasMap.get(rawAddr);
      addr = aliasMatch ? `$${aliasMatch}` : rawAddr;
    }
    return { addr, port, negated };
  }

  if (endpoint && typeof endpoint === 'object') {
    if (endpoint.any !== undefined) {
      addr = defaultAddr;
    } else if (endpoint.network) {
      const rawNet = String(endpoint.network).trim();
      if (rawNet === '(self)') {
        addr = 'self';
      } else if (mapWanIp && (rawNet.toLowerCase() === 'wanip' || rawNet.toLowerCase() === 'wan_ip')) {
        addr = 'wan_ip';
      } else {
        addr = `$${rawNet.replace(/[^a-zA-Z0-9_]/g, '_')}`;
      }
    } else if (endpoint.address) {
      const rawAddr = String(endpoint.address).trim();
      const aliasMatch = aliasMap.get(rawAddr);
      addr = aliasMatch ? `$${aliasMatch}` : rawAddr;
    }
    if (endpoint.not !== undefined && addr !== 'any' && addr !== 'wan_ip') {
      negated = true;
    }
    if (endpoint.port) {
      port = normalizeXmlPort(endpoint.port, aliasMap);
    }
  }

  return { addr, port, negated };
}
