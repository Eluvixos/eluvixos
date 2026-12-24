import { useCallback, useEffect, useRef, useState } from 'react';
import {
  getFabricTopologyAction,
  getLocalTopologyProbeAction,
  type TopologyFabricSnapshot,
  type TopologyLocalProbeSnapshot,
} from '@/server/agent';

/**
 * Adaptive polling hook: fast local/K3s probe at `localIntervalSec` (default 5s)
 * and full multi-host + LibreNMS/NetBox fabric probe at `peerIntervalSec` (default 10s),
 * automatically pausing when the browser tab is hidden.
 */
export interface NicRateSample {
  ts: number;
  rxBps: number;
  txBps: number;
}

const MAX_HISTORY_SAMPLES = 60;

export function useFabricTelemetry(options: {
  localIntervalSec?: number;
  peerIntervalSec?: number;
  pauseWhenHidden?: boolean;
}) {
  const localMs = Math.max(2000, (options.localIntervalSec ?? 5) * 1000);
  const peerMs = Math.max(5000, (options.peerIntervalSec ?? 10) * 1000);
  const pauseHidden = options.pauseWhenHidden !== false;

  const [fabric, setFabric] = useState<TopologyFabricSnapshot | null>(null);
  const [nicHistory, setNicHistory] = useState<Record<string, NicRateSample[]>>({});
  const [probing, setProbing] = useState(false);
  const [paused, setPaused] = useState(false);
  const [lastUpdated, setLastUpdated] = useState<string>('');
  const [probeError, setProbeError] = useState<string | null>(null);
  const inFlightRef = useRef(false);
  const nicSamplesRef = useRef<Map<string, { rxBytes: number; txBytes: number; rxBps: number; txBps: number; at: number }>>(new Map());

  const recordNicHistory = useCallback((nics: TopologyLocalProbeSnapshot['nics']) => {
    if (nics.length === 0) return;
    const ts = Date.now();
    setNicHistory((prev) => {
      let next: Record<string, NicRateSample[]> | null = null;
      for (const nic of nics) {
        const rx = nic.rxBps ?? 0;
        const tx = nic.txBps ?? 0;
        if (rx <= 0 && tx <= 0 && !prev[`${nic.hostId}:${nic.device}`]) continue;
        const key = `${nic.hostId}:${nic.device}`;
        if (!next) next = { ...prev };
        const arr = prev[key] ? prev[key]!.slice(-(MAX_HISTORY_SAMPLES - 1)) : [];
        arr.push({ ts, rxBps: rx, txBps: tx });
        next[key] = arr;
      }
      return next ?? prev;
    });
  }, []);

  const enrichNicRates = useCallback((nics: TopologyLocalProbeSnapshot['nics']) => {
    const now = Date.now();
    return nics.map((nic) => {
      if ((nic.rxBps ?? 0) > 0 || (nic.txBps ?? 0) > 0) return nic;
      if (nic.rxBytes === undefined && nic.txBytes === undefined) return nic;
      const key = `${nic.hostId}:${nic.device}`;
      const rx = nic.rxBytes ?? 0;
      const tx = nic.txBytes ?? 0;
      const prev = nicSamplesRef.current.get(key);
      if (!prev) {
        nicSamplesRef.current.set(key, { rxBytes: rx, txBytes: tx, rxBps: 0, txBps: 0, at: now });
        return nic;
      }
      const dtSec = (now - prev.at) / 1000;
      if (dtSec < 0.5) {
        return { ...nic, rxBps: prev.rxBps || undefined, txBps: prev.txBps || undefined };
      }
      const rxBps = rx >= prev.rxBytes ? Math.round(((rx - prev.rxBytes) * 8) / dtSec) : 0;
      const txBps = tx >= prev.txBytes ? Math.round(((tx - prev.txBytes) * 8) / dtSec) : 0;
      nicSamplesRef.current.set(key, { rxBytes: rx, txBytes: tx, rxBps, txBps, at: now });
      return { ...nic, rxBps: rxBps || undefined, txBps: txBps || undefined };
    });
  }, []);

  const probeFullFabric = useCallback(async () => {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    setProbing(true);
    try {
      const snap = await getFabricTopologyAction();
      const localNics = snap.local ? enrichNicRates(snap.local.nics ?? []) : [];
      const peerEntries = (snap.peers ?? []).map((p) => ({
        ...p,
        nics: enrichNicRates(p.nics ?? []),
      }));
      const enriched: TopologyFabricSnapshot = {
        ...snap,
        local: snap.local
          ? {
              ...snap.local,
              nics: localNics,
            }
          : null,
        peers: peerEntries,
      };
      recordNicHistory([...localNics, ...peerEntries.flatMap((p) => p.nics)]);
      setFabric(enriched);
      setLastUpdated(enriched.timestamp || new Date().toISOString());
      setProbeError(enriched.daemonDown ? enriched.error || 'Daemon unreachable' : null);
    } catch (err) {
      setProbeError(err instanceof Error ? err.message : 'Fabric probe failed');
    } finally {
      inFlightRef.current = false;
      setProbing(false);
    }
  }, [enrichNicRates, recordNicHistory]);

  const probeLocalFast = useCallback(async () => {
    if (inFlightRef.current) return;
    try {
      const localSnap = await getLocalTopologyProbeAction();
      // R5-E-L2: a daemon-down local probe must not overwrite the last
      // good local snapshot with an empty one, nor advance lastUpdated —
      // the node is unknown, not empty. Surface the error; the next full
      // fabric probe clears it when the daemon answers again.
      if (localSnap.daemonDown) {
        setProbeError(localSnap.error || 'Daemon unreachable');
        return;
      }
      const enrichedLocal = { ...localSnap, nics: enrichNicRates(localSnap.nics ?? []) };
      recordNicHistory(enrichedLocal.nics);
      setFabric((prev) =>
        prev
          ? { ...prev, timestamp: enrichedLocal.timestamp, local: enrichedLocal }
          : { timestamp: enrichedLocal.timestamp, local: enrichedLocal, peers: [] },
      );
      setLastUpdated(enrichedLocal.timestamp || new Date().toISOString());
    } catch {}
  }, [enrichNicRates, recordNicHistory]);

  useEffect(() => {
    void probeFullFabric();
  }, [probeFullFabric]);

  useEffect(() => {
    if (paused) return;
    const checkHidden = () => pauseHidden && typeof document !== 'undefined' && document.visibilityState === 'hidden';

    const localTimer = setInterval(() => {
      if (!checkHidden()) void probeLocalFast();
    }, localMs);

    const peerTimer = setInterval(() => {
      if (!checkHidden()) void probeFullFabric();
    }, peerMs);

    const onVisChange = () => {
      if (!checkHidden()) {
        void probeFullFabric();
      }
    };
    if (typeof document !== 'undefined') {
      document.addEventListener('visibilitychange', onVisChange);
    }
    return () => {
      clearInterval(localTimer);
      clearInterval(peerTimer);
      if (typeof document !== 'undefined') {
        document.removeEventListener('visibilitychange', onVisChange);
      }
    };
  }, [paused, pauseHidden, localMs, peerMs, probeLocalFast, probeFullFabric]);

  return {
    fabric,
    nicHistory,
    probing,
    paused,
    setPaused,
    lastUpdated,
    probeError,
    probeNow: probeFullFabric,
  };
}
