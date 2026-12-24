'use client';

import { useEffect, useState } from 'react';
import { PluginDisabledGate } from '@/components/PluginDisabledGate';
import { LookingGlassWorkbench } from '@/components/LookingGlassWorkbench';

interface ConsoleLookingGlassMeta {
  config?: {
    siteName?: string;
    asn?: number | null;
    peeringDbUrl?: string | null;
    publicEnabled?: boolean;
    publicDomain?: string | null;
    allowProbes?: boolean;
  };
}

function LookingGlassConsoleContent() {
  const [meta, setMeta] = useState<ConsoleLookingGlassMeta['config'] | null>(null);

  useEffect(() => {
    fetch('/api/v1/routing/looking-glass')
      .then((r) => (r.ok ? r.json() : null))
      .then((data: ConsoleLookingGlassMeta | null) => {
        if (data?.config) setMeta(data.config);
      })
      .catch(() => undefined);
  }, []);

  return (
    <LookingGlassWorkbench
      mode="console"
      apiEndpoint="/api/v1/routing/looking-glass"
      allowProbes={meta?.allowProbes !== false}
      siteName={meta?.siteName}
      asn={meta?.asn}
      peeringDbUrl={meta?.peeringDbUrl}
      publicDomain={meta?.publicEnabled ? meta?.publicDomain : null}
    />
  );
}

export default function LookingGlassPage() {
  return (
    <PluginDisabledGate pluginId="bgp-looking-glass">
      <LookingGlassConsoleContent />
    </PluginDisabledGate>
  );
}
