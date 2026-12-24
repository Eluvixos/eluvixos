'use client';

import React, { useMemo, useState } from 'react';
import {
  Activity,
  Check,
  Copy,
  ExternalLink,
  Globe,
  Play,
  RefreshCw,
  Search,
  ShieldCheck,
  Terminal,
} from 'lucide-react';

export type LookingGlassQueryId =
  | 'bgp_summary'
  | 'bgp_prefix'
  | 'bgp_as_path'
  | 'bgp_community'
  | 'bgp_neighbor'
  | 'rpki_status'
  | 'ping'
  | 'traceroute'
  | 'mtr';

export interface LookingGlassWorkbenchProps {
  mode: 'console' | 'public';
  apiEndpoint: string;
  allowProbes: boolean;
  siteName?: string;
  asn?: number | null;
  peeringDbUrl?: string | null;
  publicDomain?: string | null;
}

interface QueryOption {
  id: LookingGlassQueryId;
  label: string;
  description: string;
  needsTarget: boolean;
  targetLabel?: string;
  placeholder?: string;
  supportsJson?: boolean;
  isProbe?: boolean;
}

const ALL_QUERY_OPTIONS: QueryOption[] = [
  {
    id: 'bgp_summary',
    label: 'BGP Summary',
    description: 'Overview of active BGP peers, state, and received prefixes',
    needsTarget: false,
    supportsJson: true,
  },
  {
    id: 'bgp_prefix',
    label: 'Prefix Lookup',
    description: 'Inspect BGP paths, bestpath selection, and communities for a prefix or IP',
    needsTarget: true,
    targetLabel: 'Prefix or IP Address',
    placeholder: '1.1.1.0/24',
    supportsJson: true,
  },
  {
    id: 'bgp_as_path',
    label: 'AS-Path Regex',
    description: 'Filter routes matching an FRR BGP AS-path regular expression',
    needsTarget: true,
    targetLabel: 'AS-Path Regexp',
    placeholder: '_64512_',
  },
  {
    id: 'bgp_community',
    label: 'Community Filter',
    description: 'Search routes tagged with a standard or well-known BGP community',
    needsTarget: true,
    targetLabel: 'BGP Community',
    placeholder: '64512:100 or no-export',
  },
  {
    id: 'bgp_neighbor',
    label: 'Neighbor Routes',
    description: 'Inspect routes, advertised routes, or received routes for a BGP peer',
    needsTarget: true,
    targetLabel: 'Neighbor IP Address',
    placeholder: '198.51.100.1',
  },
  {
    id: 'rpki_status',
    label: 'RPKI / ROA Status',
    description: 'Check RPKI RTR cache connections and validated ROA prefix table',
    needsTarget: false,
  },
  {
    id: 'ping',
    label: 'Ping Probe',
    description: 'Send 4 ICMP echo probes from the router',
    needsTarget: true,
    targetLabel: 'IP or Hostname',
    placeholder: '1.1.1.1 or one.one.one.one',
    isProbe: true,
  },
  {
    id: 'traceroute',
    label: 'Traceroute',
    description: 'Trace hop-by-hop path from the router (max 20 hops)',
    needsTarget: true,
    targetLabel: 'IP or Hostname',
    placeholder: '8.8.8.8',
    isProbe: true,
  },
  {
    id: 'mtr',
    label: 'MTR Report',
    description: 'Run 5-cycle combined ping/traceroute loss and latency report',
    needsTarget: true,
    targetLabel: 'IP or Hostname',
    placeholder: '8.8.8.8',
    isProbe: true,
  },
];

interface QueryResult {
  ok: boolean;
  query: string;
  family: string;
  target?: string;
  output: string;
  durationMs: number;
  error?: string;
}

function safeHttpUrl(raw?: string | null): string | null {
  if (!raw) return null;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:' ? parsed.toString() : null;
  } catch {
    return null;
  }
}

export function LookingGlassWorkbench({
  mode,
  apiEndpoint,
  allowProbes,
  siteName,
  asn,
  peeringDbUrl,
  publicDomain,
}: LookingGlassWorkbenchProps) {
  const queryOptions = useMemo(
    () => ALL_QUERY_OPTIONS.filter((q) => allowProbes || !q.isProbe),
    [allowProbes],
  );

  const [query, setQuery] = useState<LookingGlassQueryId>('bgp_summary');
  const [family, setFamily] = useState<'ipv4' | 'ipv6'>('ipv4');
  const [target, setTarget] = useState('');
  const [neighborView, setNeighborView] = useState<'routes' | 'advertised-routes' | 'received-routes'>('routes');
  const [jsonOutput, setJsonOutput] = useState(false);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<QueryResult | null>(null);
  const [requestError, setRequestError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const selectedOption = useMemo(
    () => queryOptions.find((q) => q.id === query) ?? queryOptions[0]!,
    [queryOptions, query],
  );

  const safePeeringDb = safeHttpUrl(peeringDbUrl);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (selectedOption.needsTarget && !target.trim()) {
      setRequestError(`Please enter a ${selectedOption.targetLabel?.toLowerCase() || 'target'}.`);
      return;
    }

    setRunning(true);
    setRequestError(null);
    setCopied(false);

    try {
      const res = await fetch(apiEndpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          query: selectedOption.id,
          family,
          target: selectedOption.needsTarget ? target.trim() : '',
          neighborView: selectedOption.id === 'bgp_neighbor' ? neighborView : undefined,
          jsonOutput: selectedOption.supportsJson ? jsonOutput : false,
        }),
      });
      const data = (await res.json().catch(() => null)) as QueryResult | null;
      if (!res.ok) {
        setRequestError(data?.error || `Looking Glass query failed (HTTP ${res.status})`);
        if (data && typeof data.output === 'string') {
          setResult(data);
        }
        return;
      }
      if (data) {
        setResult(data);
      }
    } catch {
      setRequestError('Network error while executing Looking Glass query.');
    } finally {
      setRunning(false);
    }
  }

  async function onCopyOutput() {
    if (!result?.output) return;
    try {
      await navigator.clipboard.writeText(result.output);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard unavailable in insecure contexts; ignore silently.
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="flex items-center gap-2.5 flex-wrap">
            <Search className="h-5 w-5 text-cyan-400" />
            <h1 className="text-2xl font-bold tracking-tight text-slate-100">
              {siteName || 'BGP Looking Glass'}
            </h1>
            {typeof asn === 'number' && asn > 0 && (
              <span className="px-2.5 py-0.5 rounded-full bg-cyan-500/15 border border-cyan-500/30 text-cyan-300 font-mono text-xs font-semibold">
                AS{asn}
              </span>
            )}
            <span className="px-2 py-0.5 rounded-full bg-slate-800 border border-slate-700 text-slate-300 font-mono text-[11px] uppercase">
              {mode === 'public' ? 'Public Read-Only' : 'Operator Console'}
            </span>
          </div>
          <p className="mt-1 text-sm text-slate-400">
            Read-only FRRouting BGP table inspection, RPKI validation status, and live network diagnostics.
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          {publicDomain && mode === 'console' && (
            <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-xs font-mono">
              <Globe className="h-3.5 w-3.5" />
              Public LG: {publicDomain}
            </span>
          )}
          {safePeeringDb && (
            <a
              href={safePeeringDb}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-mono transition-colors"
            >
              PeeringDB
              <ExternalLink className="h-3.5 w-3.5 text-slate-400" />
            </a>
          )}
        </div>
      </div>

      <form
        onSubmit={onSubmit}
        className="rounded-xl bg-slate-900/80 border border-slate-800 p-5 space-y-4"
      >
        <div className="grid grid-cols-1 md:grid-cols-12 gap-4">
          <div className="md:col-span-5">
            <label className="block text-xs font-mono text-slate-400 mb-1.5">Query Type</label>
            <select
              value={selectedOption.id}
              onChange={(e) => {
                setQuery(e.target.value as LookingGlassQueryId);
                setRequestError(null);
              }}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-slate-100 focus:outline-none focus:border-cyan-500"
            >
              {queryOptions.map((opt) => (
                <option key={opt.id} value={opt.id}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div className="md:col-span-2">
            <label className="block text-xs font-mono text-slate-400 mb-1.5">Address Family</label>
            <div className="grid grid-cols-2 rounded-lg bg-slate-950 border border-slate-700 p-0.5">
              {(['ipv4', 'ipv6'] as const).map((fam) => (
                <button
                  key={fam}
                  type="button"
                  onClick={() => setFamily(fam)}
                  className={`py-1.5 text-xs font-mono rounded-md transition-colors cursor-pointer ${
                    family === fam
                      ? 'bg-cyan-500 text-slate-950 font-bold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {fam.toUpperCase()}
                </button>
              ))}
            </div>
          </div>

          {selectedOption.needsTarget && (
            <div className={selectedOption.id === 'bgp_neighbor' ? 'md:col-span-3' : 'md:col-span-5'}>
              <label className="block text-xs font-mono text-slate-400 mb-1.5">
                {selectedOption.targetLabel}
              </label>
              <input
                type="text"
                value={target}
                onChange={(e) => setTarget(e.target.value)}
                placeholder={selectedOption.placeholder}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm font-mono text-slate-100 placeholder:text-slate-600 focus:outline-none focus:border-cyan-500"
              />
            </div>
          )}

          {selectedOption.id === 'bgp_neighbor' && (
            <div className="md:col-span-2">
              <label className="block text-xs font-mono text-slate-400 mb-1.5">Neighbor View</label>
              <select
                value={neighborView}
                onChange={(e) =>
                  setNeighborView(
                    e.target.value as 'routes' | 'advertised-routes' | 'received-routes',
                  )
                }
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
              >
                <option value="routes">routes</option>
                <option value="advertised-routes">advertised-routes</option>
                <option value="received-routes">received-routes</option>
              </select>
            </div>
          )}
        </div>

        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between pt-1">
          <div className="flex items-center gap-4 flex-wrap">
            <span className="text-xs text-slate-400">{selectedOption.description}</span>
            {selectedOption.supportsJson && (
              <label className="inline-flex items-center gap-2 text-xs font-mono text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={jsonOutput}
                  onChange={(e) => setJsonOutput(e.target.checked)}
                  className="rounded border-slate-600 bg-slate-950 text-cyan-500"
                />
                JSON output
              </label>
            )}
          </div>

          <button
            type="submit"
            disabled={running}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-60 text-slate-950 font-mono text-xs font-bold transition-colors cursor-pointer shrink-0"
          >
            {running ? (
              <>
                <RefreshCw className="h-3.5 w-3.5 animate-spin" />
                Running Query...
              </>
            ) : (
              <>
                <Play className="h-3.5 w-3.5" />
                Run Query
              </>
            )}
          </button>
        </div>

        {requestError && (
          <div className="rounded-lg bg-rose-500/10 border border-rose-500/40 px-3.5 py-2.5 text-xs font-mono text-rose-200">
            {requestError}
          </div>
        )}
      </form>

      <section className="rounded-xl bg-slate-950 border border-slate-800 overflow-hidden">
        <div className="flex items-center justify-between gap-3 px-4 py-2.5 bg-slate-900/90 border-b border-slate-800">
          <div className="flex items-center gap-2 text-xs font-mono text-slate-300">
            <Terminal className="h-4 w-4 text-cyan-400" />
            <span>Router Output</span>
            {result && (
              <>
                <span
                  className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                    result.ok
                      ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                      : 'bg-rose-500/15 text-rose-300 border border-rose-500/30'
                  }`}
                >
                  {result.ok ? 'OK' : 'ERROR'}
                </span>
                <span className="inline-flex items-center gap-1 text-slate-400">
                  <Activity className="h-3 w-3" />
                  {result.durationMs} ms
                </span>
              </>
            )}
          </div>

          <button
            type="button"
            disabled={!result?.output}
            onClick={onCopyOutput}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200 text-xs font-mono transition-colors cursor-pointer"
          >
            {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? 'Copied' : 'Copy'}
          </button>
        </div>

        <pre className="p-4 text-xs font-mono text-slate-200 overflow-x-auto whitespace-pre leading-relaxed min-h-[260px]">
          {result
            ? result.output || result.error || '(no output returned)'
            : 'Select a Looking Glass query above and click "Run Query" to inspect live FRR BGP state or run a router diagnostic probe.'}
        </pre>
      </section>

      <div className="flex items-center gap-2 text-[11px] font-mono text-slate-500">
        <ShieldCheck className="h-3.5 w-3.5 text-cyan-500/70" />
        <span>
          Strict read-only command allowlist enforced by axonwalld (no shell interpolation, 15s execution timeout).
        </span>
      </div>
    </div>
  );
}
