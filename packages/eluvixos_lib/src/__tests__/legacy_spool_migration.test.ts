import { describe, expect, it } from 'vitest';
import {
  BeaverIngestConfigSchema,
  ObservabilityOffloadSchema,
  ThreatHarvesterConfigSchema,
  rewriteLegacyAxonwallVarLibPath,
} from '../schemas/index.js';

// Pre-rename configs carry spool dirs under /var/lib/axonwall/,
// which the daemon rejects at startup. Schema parse must rewrite
// the legacy root so stored config converges on /var/lib/eluvixos.
describe('legacy /var/lib/axonwall spool migration', () => {
  it('rewrites harvester spoolDir', () => {
    const cfg = ThreatHarvesterConfigSchema.parse({ spoolDir: '/var/lib/axonwall/threat-corpus' });
    expect(cfg.spoolDir).toBe('/var/lib/eluvixos/threat-corpus');
  });

  it('rewrites telemetry diskSpoolDir', () => {
    const cfg = ObservabilityOffloadSchema.parse({
      buffer: { diskSpoolDir: '/var/lib/axonwall/telemetry-spool' },
    });
    expect(cfg.buffer.diskSpoolDir).toBe('/var/lib/eluvixos/telemetry-spool');
  });

  it('rewrites beaver spoolDir', () => {
    const cfg = BeaverIngestConfigSchema.parse({ spoolDir: '/var/lib/axonwall/beaver/spool' });
    expect(cfg.spoolDir).toBe('/var/lib/eluvixos/beaver/spool');
  });

  it('preserves custom roots and defaults', () => {
    expect(ThreatHarvesterConfigSchema.parse({ spoolDir: '/mnt/fast/threat-corpus' }).spoolDir).toBe(
      '/mnt/fast/threat-corpus',
    );
    expect(ThreatHarvesterConfigSchema.parse({}).spoolDir).toBe('/var/lib/eluvixos/threat-corpus');
    expect(ObservabilityOffloadSchema.parse({}).buffer.diskSpoolDir).toBe(
      '/var/lib/eluvixos/telemetry-spool',
    );
    // Lookalike roots are not the legacy root.
    expect(rewriteLegacyAxonwallVarLibPath('/var/lib/axonwall-evil/spool')).toBe(
      '/var/lib/axonwall-evil/spool',
    );
    expect(rewriteLegacyAxonwallVarLibPath('/var/lib/axonwall')).toBe('/var/lib/eluvixos');
  });
});
