import type { HaProxyPluginConfig } from '../../schemas/index.js';

/**
 * Compiles HAProxy configuration (/etc/haproxy/haproxy.cfg).
 */
function sanitizeHaProxySrcCidr(raw: string): string {
  const clean = raw.trim();
  if (!clean || /[\s"'`;{}()\\]/.test(clean)) return '';
  const parts = clean.split('/');
  if (parts.length > 2) return '';
  const ip = parts[0];
  const isV4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(ip) && ip.split('.').every((o) => Number(o) >= 0 && Number(o) <= 255);
  const isV6 = ip.includes(':') && /^[0-9a-fA-F:]+$/.test(ip);
  if (!isV4 && !isV6) return '';
  if (parts.length === 2) {
    if (!/^\d{1,3}$/.test(parts[1])) return '';
    const prefix = Number(parts[1]);
    const max = isV4 ? 32 : 128;
    if (prefix < 0 || prefix > max) return '';
  }
  return clean;
}

function safeIdentifier(str: string): string {
  return str.replace(/[^a-zA-Z0-9_-]/g, '_');
}

export function sanitizeHaProxyHostname(raw?: string): string {
  if (!raw) return '';
  let trimmed = raw.trim().replace(/[\r\n\x00]/g, '');
  trimmed = trimmed.replace(/^https?:\/\//i, '');
  const slashIdx = trimmed.indexOf('/');
  if (slashIdx >= 0) trimmed = trimmed.slice(0, slashIdx);
  const colonIdx = trimmed.indexOf(':');
  if (colonIdx >= 0) trimmed = trimmed.slice(0, colonIdx);
  return trimmed.replace(/[^a-zA-Z0-9.-]/g, '').toLowerCase();
}

function safeHaProxyPath(raw: string): string {
  const clean = raw.trim().replace(/[\r\n\x00\s"';$]/g, '');
  if (!clean.startsWith('/') || clean.includes('..')) return '';
  return clean;
}

function validateHaProxyUsername(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 128) return '';
  return /^[a-zA-Z0-9._@+-]+$/.test(trimmed) ? trimmed : '';
}

function escapeHaProxyPassword(raw: string): string {
  const clean = raw.replace(/[\r\n\x00]+/g, '');
  if (!clean.trim()) return '';
  const escaped = clean
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/'/g, "\\'")
    .replace(/#/g, '\\#')
    .replace(/\$/g, '\\$');
  return `"${escaped}"`;
}

function getValidBasicAuthUsers(be: HaProxyPluginConfig['backends'][number]): Array<{ username: string; password: string }> {
  if (be.mode !== 'http' || !be.basicAuthUsers || be.basicAuthUsers.length === 0) {
    return [];
  }
  return be.basicAuthUsers
    .map((u) => ({
      username: validateHaProxyUsername(u.username),
      password: escapeHaProxyPassword(u.password),
    }))
    .filter((u) => Boolean(u.username && u.password));
}

export function compileHaProxy(config: HaProxyPluginConfig): string {
  const lines: string[] = [];

  const safeConfigMode = safeIdentifier(config.mode);

  lines.push('# /etc/haproxy/haproxy.cfg - Managed by EluvixOS HAProxy Plugin');
  lines.push('');
  lines.push('global');
  lines.push('    log /dev/log local0');
  lines.push('    log /dev/log local1 notice');
  lines.push('    chroot /var/lib/haproxy');
  lines.push('    user haproxy');
  lines.push('    group haproxy');
  lines.push('    daemon');
  lines.push('    stats socket /run/haproxy/admin.sock mode 660 level admin');
  lines.push('    stats timeout 30s');
  lines.push('    maxconn 4096');
  lines.push('    ssl-default-bind-ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384');
  lines.push('    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets');
  lines.push('');

  lines.push('defaults');
  lines.push('    log global');
  lines.push(`    mode ${safeConfigMode}`);
  lines.push(`    option ${safeConfigMode === 'tcp' ? 'tcplog' : 'httplog'}`);
  lines.push('    option dontlognull');
  lines.push('    timeout connect 5000ms');
  lines.push(`    timeout client  ${config.clientTimeoutMs ?? 50000}ms`);
  lines.push(`    timeout server  ${config.serverTimeoutMs ?? 50000}ms`);
  lines.push(`    timeout tunnel ${config.tunnelTimeoutMs !== undefined ? `${config.tunnelTimeoutMs}ms` : '3600s'}`);
  lines.push('');

  for (const be of config.backends) {
    const validUsers = getValidBasicAuthUsers(be);
    if (validUsers.length === 0) continue;
    const safeBeName = safeIdentifier(be.name);
    lines.push(`userlist auth_${safeBeName}`);
    for (const u of validUsers) {
      lines.push(`    user ${u.username} insecure-password ${u.password}`);
    }
    lines.push('');
  }

  const backendModeByName = new Map(config.backends.map((b) => [safeIdentifier(b.name), safeIdentifier(b.mode)]));

  for (const fe of config.frontends) {
    const safeFeName = safeIdentifier(fe.name);
    const backendMode = backendModeByName.get(safeIdentifier(fe.defaultBackend));
    const feMode = backendMode === 'tcp' || backendMode === 'http' ? backendMode : safeConfigMode;
    lines.push(`frontend ${safeFeName}`);
    let bindLine = `    bind *:${fe.bindPort}`;
    if (fe.acceptProxy === true) {
      bindLine += ' accept-proxy';
    }
    const allCerts: string[] = [];
    const seenCerts = new Set<string>();
    for (const c of [fe.certName, ...(fe.certNames ?? [])]) {
      if (!c) continue;
      const safeCert = safeIdentifier(c);
      if (!safeCert || seenCerts.has(safeCert)) continue;
      seenCerts.add(safeCert);
      allCerts.push(`/etc/eluvixos/certs/${safeCert}.pem`);
    }
    if (fe.ssl && allCerts.length === 0) {
      allCerts.push('/etc/eluvixos/certs/haproxy-default.pem');
    }
    if (fe.ssl && allCerts.length > 0) {
      bindLine += ` ssl crt ${allCerts.join(' crt ')}`;
      if (fe.alpnH2 === true) {
        bindLine += ' alpn h2,http/1.1';
      }
    }
    lines.push(bindLine);
    lines.push(`    mode ${feMode}`);
    if (feMode === 'tcp' && safeConfigMode === 'http') {
      lines.push('    option tcplog');
    }
    if (feMode === 'http') {
      if (fe.hsts && fe.ssl) {
        lines.push('    http-response set-header Strict-Transport-Security "max-age=15768000; includeSubDomains; preload"');
      }
      const safeStrictHost = sanitizeHaProxyHostname(fe.strictHost);
      if (safeStrictHost) {
        if (fe.ssl) {
          lines.push(`    acl valid_sni ssl_fc_sni -i ${safeStrictHost}`);
          lines.push(`    acl valid_host req.hdr(host),field(1,:) -i ${safeStrictHost}`);
          lines.push('    http-request silent-drop unless valid_sni valid_host');
        } else {
          lines.push(`    acl valid_host req.hdr(host),field(1,:) -i ${safeStrictHost}`);
          lines.push('    http-request silent-drop unless valid_host');
        }
      }

      const pathRules = fe.pathRules ?? [];
      if (pathRules.length > 0) {
        lines.push('    acl bad_traversal path_sub ..');
        lines.push('    acl bad_encoded_dot path_sub -i %2e');
        lines.push('    acl bad_encoded_slash path_sub -i %2f');
        lines.push('    http-request silent-drop if bad_traversal or bad_encoded_dot or bad_encoded_slash');
      }

      if (fe.sanitizeProxyHeaders) {
        lines.push('    http-request del-header X-Forwarded-For');
        lines.push('    http-request del-header X-Real-IP');
        lines.push('    http-request del-header X-Forwarded-Host');
        lines.push('    http-request del-header X-Forwarded-Proto');
        lines.push('    option forwardfor');
        lines.push('    http-request set-header X-Real-IP %[src]');
        lines.push(`    http-request set-header X-Forwarded-Proto ${fe.ssl ? 'https' : 'http'}`);
      } else {
        lines.push('    option forwardfor');
        lines.push('    http-request set-header X-Forwarded-Proto https if { ssl_fc }');
      }

      const compiledPathRules: Array<{ cond: string; backend: string }> = [];
      pathRules.forEach((rule, idx) => {
        const cleanPath = safeHaProxyPath(rule.path);
        if (!cleanPath) return;
        const matcher = rule.matchType === 'exact' ? 'path' : 'path_beg';
        const pathAcl = `allow_path_${idx}`;
        lines.push(`    acl ${pathAcl} ${matcher} ${cleanPath}`);
        let cond = pathAcl;
        const validMethods = (rule.methods ?? []).filter((m) =>
          ['GET', 'POST', 'HEAD', 'OPTIONS'].includes(m),
        );
        if (validMethods.length > 0) {
          const methodAcl = `allow_method_${idx}`;
          lines.push(`    acl ${methodAcl} method ${validMethods.join(' ')}`);
          cond = `${pathAcl} ${methodAcl}`;
        }
        lines.push(`    http-request set-var(txn.path_allowed) int(1) if ${cond}`);
        compiledPathRules.push({ cond, backend: safeIdentifier(rule.backend) });
      });

      const compiledHostRules: Array<{ aclId: string; backend: string }> = [];
      (fe.hostRules ?? []).forEach((hr, idx) => {
        const cleanHost = sanitizeHaProxyHostname(hr.hostname).replace(/\$/g, '');
        if (!cleanHost) return;
        const aclId = `host_rule_${idx}`;
        lines.push(`    acl ${aclId} req.hdr(host),field(1,:) -i ${cleanHost}`);
        if (fe.silentDropUnmatched) {
          lines.push(`    http-request set-var(txn.path_allowed) int(1) if ${aclId}`);
        }
        compiledHostRules.push({ aclId, backend: safeIdentifier(hr.backend) });
      });

      if (fe.silentDropUnmatched) {
        if (compiledPathRules.length > 0 || compiledHostRules.length > 0) {
          lines.push('    http-request silent-drop unless { var(txn.path_allowed) -m int eq 1 }');
        } else {
          lines.push('    http-request silent-drop');
        }
      }

      (fe.restrictedHostSubdomains ?? []).forEach((item, idx) => {
        const stripped = item.domainSuffix.trim().replace(/^\*\./, '').replace(/^\./, '');
        const cleanHost = sanitizeHaProxyHostname(stripped);
        const validCidrs = item.allowedSrcCidrs.map(sanitizeHaProxySrcCidr).filter(Boolean);
        if (!cleanHost || validCidrs.length === 0) return;
        lines.push(`    acl restricted_dom_${idx} req.hdr(host),field(1,:) -i ${cleanHost}`);
        lines.push(`    acl restricted_dom_${idx} req.hdr(host),field(1,:) -m end -i .${cleanHost}`);
        lines.push(`    acl restricted_src_${idx} src ${validCidrs.join(' ')}`);
        lines.push(`    http-request deny deny_status 403 if restricted_dom_${idx} !restricted_src_${idx}`);
      });

      if (fe.acmeChallengeBackend) {
        lines.push(`    use_backend ${safeIdentifier(fe.acmeChallengeBackend)} if { path_beg /.well-known/acme-challenge/ }`);
      }

      if (fe.redirectHttpToHttps && !fe.ssl) {
        lines.push('    http-request set-var(txn.redirect_bypass) int(1) if { path_beg /.well-known/acme-challenge/ }');
        lines.push('    http-request redirect scheme https code 301 if !{ ssl_fc } !{ var(txn.redirect_bypass) -m int eq 1 }');
      }

      for (const hr of compiledHostRules) {
        lines.push(`    use_backend ${hr.backend} if ${hr.aclId}`);
      }

      for (const pr of compiledPathRules) {
        lines.push(`    use_backend ${pr.backend} if ${pr.cond}`);
      }

      (fe.aclGroups ?? []).forEach((grp, gIdx) => {
        const terms: string[] = [];
        grp.acls.forEach((cond, cIdx) => {
          const aclId = `acl_grp_${gIdx}_${cIdx}`;
          if (cond.expression === 'hdr' || cond.expression === 'hdr_sub') {
            const cleanHost = sanitizeHaProxyHostname(cond.value);
            if (!cleanHost) return;
            const matcher = cond.expression === 'hdr_sub' ? 'req.hdr(host),field(1,:) -m sub -i' : 'req.hdr(host),field(1,:) -i';
            lines.push(`    acl ${aclId} ${matcher} ${cleanHost}`);
            terms.push(cond.negate ? `!${aclId}` : aclId);
          } else {
            const cleanPath = safeHaProxyPath(cond.value);
            if (!cleanPath) return;
            const matcher = cond.expression === 'path' ? 'path' : 'path_beg';
            lines.push(`    acl ${aclId} ${matcher} ${cleanPath}`);
            terms.push(cond.negate ? `!${aclId}` : aclId);
          }
        });
        if (terms.length > 0) {
          const expr = grp.operator === 'and' ? terms.join(' ') : terms.join(' or ');
          lines.push(`    use_backend ${safeIdentifier(grp.backend)} if ${expr}`);
        }
      });
    } else if (feMode === 'tcp') {
      const compiledHostRules: Array<{ aclId: string; backend: string; host: string }> = [];
      (fe.hostRules ?? []).forEach((hr, idx) => {
        const cleanHost = sanitizeHaProxyHostname(hr.hostname);
        if (!cleanHost) return;
        compiledHostRules.push({
          aclId: `sni_rule_${idx}`,
          backend: safeIdentifier(hr.backend),
          host: cleanHost,
        });
      });
      if (compiledHostRules.length > 0) {
        if (fe.ssl) {
          for (const hr of compiledHostRules) {
            lines.push(`    acl ${hr.aclId} ssl_fc_sni -i ${hr.host}`);
          }
        } else {
          lines.push('    tcp-request inspect-delay 5s');
          lines.push('    tcp-request content accept if { req.ssl_hello_type 1 }');
          for (const hr of compiledHostRules) {
            lines.push(`    acl ${hr.aclId} req.ssl_sni -i ${hr.host}`);
          }
          if (fe.silentDropUnmatched) {
            lines.push(`    tcp-request content reject if ${compiledHostRules.map((hr) => `!${hr.aclId}`).join(' ')}`);
          }
        }
        for (const hr of compiledHostRules) {
          lines.push(`    use_backend ${hr.backend} if ${hr.aclId}`);
        }
      } else if (fe.silentDropUnmatched && !fe.ssl) {
        lines.push('    tcp-request content reject');
      }
    }
    if (!fe.silentDropUnmatched) {
      lines.push(`    default_backend ${safeIdentifier(fe.defaultBackend)}`);
    }
    lines.push('');
  }

  for (const be of config.backends) {
    const safeBeName = safeIdentifier(be.name);
    lines.push(`backend ${safeBeName}`);
    lines.push(`    mode ${safeIdentifier(be.mode)}`);
    lines.push(`    balance ${safeIdentifier(be.balance)}`);
    if (be.serverTimeoutMs !== undefined) {
      lines.push(`    timeout server ${be.serverTimeoutMs}ms`);
    }
    if (be.tunnelTimeoutMs !== undefined) {
      lines.push(`    timeout tunnel ${be.tunnelTimeoutMs}ms`);
    }
    if (be.mode === 'http') {
      const checkPath = be.healthCheckPath ? safeHaProxyPath(be.healthCheckPath) || '/' : '/';
      lines.push(`    option httpchk GET ${checkPath}`);
    }
    const hasBasicAuth = getValidBasicAuthUsers(be).length > 0;
    if (hasBasicAuth) {
      lines.push(`    acl auth_ok http_auth(auth_${safeBeName})`);
      lines.push('    http-request auth if !auth_ok');
    }
    for (const srv of be.servers) {
      const safeSrvName = safeIdentifier(srv.name);
      const safeAddr = srv.address.replace(/[\r\n\s]+/g, '');
      const formattedAddr = safeAddr.includes(':') && !safeAddr.startsWith('[') ? `[${safeAddr}]` : safeAddr;
      let srvLine = `    server ${safeSrvName} ${formattedAddr}:${srv.port}`;
      if (srv.ssl) {
        srvLine += ' ssl';
        if (srv.sslVerify === 'none') {
          srvLine += ' verify none';
        } else {
          srvLine += ' verify required ca-file /etc/ssl/certs/ca-certificates.crt';
        }
      }
      if (srv.sendProxyV2 === true) {
        srvLine += ' send-proxy-v2';
      }
      if (srv.check) {
        srvLine += ' check';
      }
      lines.push(srvLine);
    }
    lines.push('');
  }

  return lines.join('\n');
}
