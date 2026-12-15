import { describe, expect, it } from 'vitest';
import {
  buildKeycloakPasswordPolicyExpression,
  compilePasswordPolicyBundle,
  validatePasswordAgainstPolicy,
} from './index.js';
import { PasswordPolicySchema } from '../../schemas/index.js';

describe('Unified Password Policy Compiler & Validator', () => {
  it('defaults forceResetOnAdminChange to true and enforces complexity rules', () => {
    const parsed = PasswordPolicySchema.parse({});
    expect(parsed.forceResetOnAdminChange).toBe(true);
    expect(parsed.minLength).toBe(12);
    expect(parsed.resetLinkTtlMinutes).toBe(30);

    expect(validatePasswordAgainstPolicy('short', parsed).valid).toBe(false);
    expect(validatePasswordAgainstPolicy('alllowercase1234', parsed).valid).toBe(false);
    expect(validatePasswordAgainstPolicy('ValidPassword123', parsed).valid).toBe(true);
    expect(
      validatePasswordAgainstPolicy('ValidPassword123', { ...parsed, requireSymbol: true }).valid,
    ).toBe(false);
    expect(
      validatePasswordAgainstPolicy('ValidPassword123!', { ...parsed, requireSymbol: true }).valid,
    ).toBe(true);
  });

  it('compiles OpenLDAP, FreeIPA, Keycloak, Authelia, PAM, and DeckNexus configs consistently', () => {
    const bundle = compilePasswordPolicyBundle({
      system: { domain: 'corp.example.org' },
      identity: {
        backend: 'openldap',
        domain: 'corp.example.org',
        passwordPolicy: {
          minLength: 14,
          maxFailures: 4,
          lockoutDurationSeconds: 1200,
          historyCount: 6,
          maxAgeDays: 90,
          minAgeHours: 24,
          requireUppercase: true,
          requireLowercase: true,
          requireDigit: true,
          requireSymbol: true,
          forceResetOnAdminChange: true,
          resetLinkTtlMinutes: 45,
          decknexusResetLinksEnabled: true,
          syncKeycloakPolicy: true,
          syncAutheliaPolicy: true,
          syncPamPwquality: true,
        },
      },
      decknexus: {
        enabled: true,
        domain: 'portal.corp.example.org',
        exposeWanHttps: true,
        portKnock: {
          enabled: true,
          sequence: [
            { port: 12345, proto: 'tcp' },
            { port: 23456, proto: 'udp' },
          ],
          stageTimeoutSeconds: 10,
          openDurationSeconds: 1800,
          allowCidrsBypass: ['198.51.100.10/32'],
        },
      },
    });

    expect(bundle.openldapPpolicyLdif).toContain('pwdMinLength: 14');
    expect(bundle.openldapPpolicyLdif).toContain('pwdMustChange: TRUE');
    expect(bundle.openldapPpolicyLdif).toContain('pwdMinAge: 86400');

    expect(bundle.freeipaPwpolicyLdif).toContain('krbPwdMinLength: 14');
    expect(bundle.freeipaPwpolicyLdif).toContain('krbPwdMinDiffChars: 4');
    expect(bundle.freeipaCliArgs).toContain('--minclasses=4');

    const kcExpr = buildKeycloakPasswordPolicyExpression(bundle.policy);
    expect(kcExpr).toContain('length(14)');
    expect(kcExpr).toContain('specialChars(1)');
    expect(kcExpr).toContain('passwordHistory(6)');
    expect(kcExpr).toContain('forceExpiredPasswordChange(90)');
    expect(bundle.keycloakRealmPolicy.adminResetRequiredAction).toBe('UPDATE_PASSWORD');

    expect(bundle.autheliaConfigYaml).toContain('min_length: 14');
    expect(bundle.autheliaConfigYaml).toContain('require_special: true');
    expect(bundle.autheliaConfigYaml).toContain('jwt_lifespan: 45m');

    expect(bundle.pamPwqualityConf).toContain('minlen = 14');
    expect(bundle.pamPwqualityConf).toContain('ocredit = -1');
    expect(bundle.pamFaillockConf).toContain('deny = 4');

    expect(bundle.decknexusSummary.portKnockEnabled).toBe(true);
    expect(bundle.decknexusSummary.resetUrlTemplate).toBe(
      'https://portal.corp.example.org/reset-password?token=<one-time-token>',
    );
  });
});
