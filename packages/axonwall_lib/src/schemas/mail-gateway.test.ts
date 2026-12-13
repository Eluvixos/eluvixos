import { describe, expect, it } from 'vitest';
import { DesiredStateSchema, MailGatewayConfigSchema } from './index.js';

// Phase 3 mailGateway extension fields: contract defaults and
// cross-field fencing (DKIM needs Rspamd, listener ports distinct,
// relay auth needs a secret ref name -- never a value).

describe('mailGateway extension schema', () => {
  it('legacy document parses with contract defaults', () => {
    const cfg = MailGatewayConfigSchema.parse({ enabled: true });
    expect(cfg.backend).toBe('mail-gateway');
    expect(cfg.submissionEnabled).toBe(false);
    expect(cfg.submissionPort).toBe(587);
    expect(cfg.smtpsPort).toBe(465);
    expect(cfg.dkimSelector).toBe('axonwall');
    expect(cfg.relayhost).toBe('');
    expect(cfg.relaySecretRef).toBe('');
    expect(cfg.spfValue).toBe('v=spf1 mx -all');
    expect(cfg.dmarcPolicy).toBe('none');
    expect(cfg.senderLogins).toEqual([]);
  });

  it('negative control: DKIM without Rspamd is rejected', () => {
    const result = DesiredStateSchema.safeParse({
      mailGateway: { enabled: true, dkimEnabled: true, rspamdEnabled: false },
    });
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(JSON.stringify(result.error.issues)).toContain('dkimEnabled');
    }
  });

  it('negative control: submission port colliding with smtpPort is rejected', () => {
    const result = DesiredStateSchema.safeParse({
      mailGateway: { enabled: true, smtpPort: 587, submissionEnabled: true, submissionPort: 587 },
    });
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(JSON.stringify(result.error.issues)).toContain('collides');
    }
  });

  it('negative control: relay auth without secret ref is rejected', () => {
    const result = DesiredStateSchema.safeParse({
      mailGateway: {
        enabled: true,
        relayhost: 'smtp.provider.example',
        relayUsername: 'relay-user',
      },
    });
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(JSON.stringify(result.error.issues)).toContain('relaySecretRef');
    }
  });

  it('full submission/DKIM/relay config parses', () => {
    const result = DesiredStateSchema.safeParse({
      mailGateway: {
        enabled: true,
        submissionEnabled: true,
        smtpsEnabled: true,
        senderLogins: [{ login: 'alice', addresses: ['alice@example.org'] }],
        dkimEnabled: true,
        dkimSelector: 'mail2026',
        relayhost: 'smtp.provider.example',
        relayUsername: 'relay-user',
        relaySecretRef: 'provider-relay',
      },
    });
    expect(result.success).toBe(true);
  });
});
