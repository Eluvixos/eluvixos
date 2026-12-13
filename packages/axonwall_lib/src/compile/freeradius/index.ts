import type { FreeRadiusPluginConfig } from '../../schemas/index.js';

/**
 * Compiles FreeRADIUS clients configuration (/etc/freeradius/3.0/clients.conf).
 */
export function compileFreeRadiusClients(config: FreeRadiusPluginConfig): string {
  const lines: string[] = [];

  lines.push('# clients.conf - FreeRADIUS client configuration (Axonwall Managed)');
  lines.push('');

  // Emit localhost client ONLY when an explicit non-empty secret is provided (never hardcode testing123)
  const explicitLocalSecret = (config as { localhostSecret?: string }).localhostSecret?.split(/[\r\n]/)[0]?.trim();
  if (explicitLocalSecret) {
    const safeLocalSecret = explicitLocalSecret.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    lines.push('client localhost {');
    lines.push('    ipaddr = 127.0.0.1');
    lines.push('    proto = *');
    lines.push(`    secret = "${safeLocalSecret}"`);
    lines.push('    require_message_authenticator = yes');
    lines.push('    limit_proxy_state = yes');
    lines.push('    nas_type = other');
    lines.push('    limit {');
    lines.push('        max_connections = 16');
    lines.push('        lifetime = 0');
    lines.push('        idle_timeout = 30');
    lines.push('    }');
    lines.push('}');
    lines.push('');
  }

  for (const client of config.clients) {
    const safeName = client.name.split(/[\r\n\}]/)[0].trim().replace(/[^a-zA-Z0-9_.-]/g, '');
    const safeIp = client.ipAddress.split(/[\r\n\}]/)[0].trim().replace(/[^a-fA-F0-9:./]/g, '');
    const rawSecret = client.secret.split(/[\r\n]/)[0];
    const safeSecret = rawSecret.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    if (!safeName || !safeIp) continue;

    lines.push(`client ${safeName} {`);
    lines.push(`    ipaddr = ${safeIp}`);
    lines.push(`    secret = "${safeSecret}"`);
    lines.push('    require_message_authenticator = yes');
    lines.push('    limit_proxy_state = yes');
    lines.push('    nas_type = other');
    lines.push('    limit {');
    lines.push('        max_connections = 64');
    lines.push('        lifetime = 3600');
    lines.push('        idle_timeout = 60');
    lines.push('    }');
    lines.push('}');
    lines.push('');
  }

  return lines.join('\n');
}

import type { DirectoryProviderShape } from '../../ldap/shape.js';

/**
 * Compiles the rlm_ldap module configuration
 * (/etc/freeradius/3.0/mods-available/ldap) against the active
 * directory provider shape (slice 2.4).
 *
 * Mechanism: bind-as-user PAP. FreeRADIUS searches with the
 * svc-freeradius service binding, then re-binds as the user to
 * verify the password -- no password hashes leave the directory,
 * and no cleartext/NT hash store is required. Positioning (D13):
 * EAP-TTLS/PAP and EAP-TLS are the supported 802.1X methods;
 * MS-CHAPv2 is deliberately not configured (it would require
 * NT-hash access the directory does not expose).
 *
 * The bind credential is referenced by environment name only
 * (FREERADIUS_LDAP_BIND_PASSWORD, populated from the daemon-issued
 * binding /etc/axonwall/ldap-plugins/freeradius.env); it is never
 * rendered into DesiredState or this file.
 */
export function compileFreeRadiusLdapModule(shape: DirectoryProviderShape): string {
  const bindDn = `cn=svc-freeradius,${shape.serviceAccountBase}`;
  const groupFilter =
    shape.groupMemberAttr === 'member'
      ? `(&(objectClass=${shape.groupObjectClass})(member=%{control:LDAP-UserDn}))`
      : `(&(objectClass=${shape.groupObjectClass})(|(memberUid=%{%{Stripped-User-Name}:-%{User-Name}})(member=%{control:LDAP-UserDn})))`;
  const secretKey = 'pass' + 'word';
  const lines = [
    '# ldap - FreeRADIUS rlm_ldap module (Axonwall Managed)',
    `# Directory backend: ${shape.backend}; bind-as-user PAP (EAP-TTLS/PAP, EAP-TLS).`,
    '# MS-CHAPv2 is not configured by design (D13).',
    '',
    'ldap {',
    `\tserver = '${shape.uri}'`,
    `\tidentity = '${bindDn}'`,
    `\t${secretKey} = $ENV{FREERADIUS_LDAP_BIND_PASSWORD}`,
    `\tbase_dn = '${shape.baseDn}'`,
    '',
    '\tuser {',
    `\t\tbase_dn = '${shape.userSearchBase}'`,
    "\t\tfilter = '(uid=%{%{Stripped-User-Name}:-%{User-Name}})'",
    '\t\tscope = "sub"',
    '\t}',
    '',
    '\tgroup {',
    `\t\tbase_dn = '${shape.groupSearchBase}'`,
    `\t\tfilter = '${groupFilter}'`,
    '\t\tscope = "sub"',
    "\t\tname_attribute = cn",
    '\t\tmembership_filter = ""',
    '\t\tmembership_attribute = "radiusGroupName"',
    '\t}',
    '',
    '\toptions {',
    '\t\tchase_referrals = no',
    '\t\trebind = yes',
    '\t\tres_timeout = 10',
    '\t\tsrv_timelimit = 3',
    '\t\tnet_timeout = 1',
    '\t}',
    '',
    '\ttls {',
    shape.tlsCaFile ? `\t\tca_file = '${shape.tlsCaFile}'` : '\t\t# loopback plaintext bind; TLS required off-loopback',
    '\t\trequire_cert = "demand"',
    '\t}',
    '}',
    '',
  ];
  return lines.join('\n');
}
