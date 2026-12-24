'use client';

import { useEffect, useState } from 'react';
import { Globe, ShieldAlert } from 'lucide-react';
import { LookingGlassWorkbench } from '@/components/LookingGlassWorkbench';

interface PublicLookingGlassMeta {
  siteName: string;
  asn: number | null;
  peeringDbUrl: string | null;
  probesEnabled: boolean;
  rateLimitPerMinute: number;
}

export default function PublicLookingGlassPage() {
  const [meta, setMeta] = useState<PublicLookingGlassMeta | null>(null);
  const [loading, setLoading] = useState(true);
  const [disabledMessage, setDisabledMessage] = useState<string | null>(null);

  useEffect(() => {
    fetch('/api/v1/public/looking-glass')
      .then(async (res) => {
        const body = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(body?.error || 'Public BGP Looking Glass is not enabled.');
        }
        setMeta(body as PublicLookingGlassMeta);
      })
      .catch((err: unknown) => {
        setDisabledMessage(
          err instanceof Error ? err.message : 'Public BGP Looking Glass is not enabled.',
        );
      })
      .finally(() => setLoading(false));
  }, []);

  return (
    <main className="min-h-screen bg-slate-950 text-slate-100">
      <div className="max-w-5xl mx-auto px-4 sm:px-6 py-8">
        {loading ? (
          <div className="rounded-xl bg-slate-900/70 border border-slate-800 p-6 text-sm font-mono text-slate-400">
            Loading Public BGP Looking Glass...
          </div>
        ) : disabledMessage || !meta ? (
          <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-8 text-center space-y-3 max-w-xl mx-auto mt-12">
            <ShieldAlert className="h-8 w-8 text-amber-400 mx-auto" />
            <h1 className="text-lg font-bold text-slate-100">Looking Glass Unavailable</h1>
            <p className="text-sm text-slate-400">
              {disabledMessage || 'The public BGP Looking Glass endpoint is disabled on this Axonwall appliance.'}
            </p>
            <div className="pt-2 inline-flex items-center gap-1.5 text-xs font-mono text-slate-500">
              <Globe className="h-3.5 w-3.5" />
              <span>Enable `bgp-looking-glass` and `lookingGlass.publicEnabled` in Axonwall to publish this portal.</span>
            </div>
          </div>
        ) : (
          <LookingGlassWorkbench
            mode="public"
            apiEndpoint="/api/v1/public/looking-glass"
            allowProbes={meta.probesEnabled}
            siteName={meta.siteName}
            asn={meta.asn}
            peeringDbUrl={meta.peeringDbUrl}
          />
        )}
      </div>
    </main>
  );
}
