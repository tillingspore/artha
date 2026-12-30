import { useCallback, useEffect, useRef, useState } from 'react';
import type {
  ActiveConnection,
  DashboardEvent,
  DeviceInfo,
  HubStats,
  LanSubnetMap,
  LiveConnectionEvent,
  SecurityAlert,
} from '../types';

const EMPTY_STATS: HubStats = {
  devices_online: 0,
  total_devices: 0,
  active_connections: 0,
  external_connections: 0,
  game_connections: 0,
  peer_candidates: 0,
  listening_ports: 0,
  active_alerts: 0,
  critical_alerts: 0,
  high_alerts: 0,
};

const MAX_RECENT_EVENTS = 300;
const TOKEN_KEY = 'artha_token';

function readInitialToken(): string {
  try {
    const params = new URLSearchParams(window.location.search);
    const fromQuery = params.get('token');
    if (fromQuery) {
      sessionStorage.setItem(TOKEN_KEY, fromQuery);
      params.delete('token');
      const qs = params.toString();
      const newUrl = `${window.location.pathname}${qs ? `?${qs}` : ''}${window.location.hash}`;
      window.history.replaceState({}, '', newUrl);
      return fromQuery;
    }
    return sessionStorage.getItem(TOKEN_KEY) ?? '';
  } catch {
    return '';
  }
}

export type StreamStatus = 'connecting' | 'live' | 'reconnecting';

export function useArthaStream() {
  const [status, setStatus] = useState<StreamStatus>('connecting');
  const [devices, setDevices] = useState<DeviceInfo[]>([]);
  const [lanMap, setLanMap] = useState<LanSubnetMap[]>([]);
  const [connectionsByDevice, setConnectionsByDevice] = useState<Record<string, ActiveConnection[]>>({});
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [stats, setStats] = useState<HubStats>(EMPTY_STATS);
  const [recentEvents, setRecentEvents] = useState<LiveConnectionEvent[]>([]);
  const [token, setTokenState] = useState<string>(readInitialToken);
  const [authRequired, setAuthRequired] = useState(false);
  const [authFailed, setAuthFailed] = useState(false);

  const retryRef = useRef(1000);
  const timerRef = useRef<number | null>(null);
  const closedByUserRef = useRef(false);

  useEffect(() => {
    closedByUserRef.current = false;
    retryRef.current = 1000;
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    let cancelled = false;
    let socket: WebSocket | null = null;

    const connect = () => {
      if (cancelled) return;
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const tokenQuery = token ? `?token=${encodeURIComponent(token)}` : '';
      const url = `${proto}//${window.location.host}/ws/dashboard${tokenQuery}`;
      const ws = new WebSocket(url);
      socket = ws;
      let gotSnapshot = false;

      ws.onopen = () => {
        retryRef.current = 1000;
        setStatus('live');
      };

      ws.onmessage = (evt) => {
        try {
          const event = JSON.parse(evt.data as string) as DashboardEvent;
          if (event.type === 'snapshot') {
            gotSnapshot = true;
            setAuthFailed(false);
          }
          switch (event.type) {
            case 'snapshot': {
              setDevices(event.data.devices);
              setLanMap(event.data.lan_map ?? []);
              const grouped: Record<string, ActiveConnection[]> = {};
              for (const c of event.data.connections) {
                (grouped[c.device_id] ??= []).push(c);
              }
              setConnectionsByDevice(grouped);
              setAlerts(event.data.alerts);
              setStats(event.data.stats);
              break;
            }
            case 'connections_update': {
              const { device_id, connections, opened, closed } = event.data;
              setConnectionsByDevice((prev) => ({ ...prev, [device_id]: connections }));
              const added: LiveConnectionEvent[] = [];
              for (const c of opened) {
                if (c.remote_ip === '0.0.0.0' || c.remote_ip === '::') continue;
                added.push({
                  key: `o:${c.id}:${c.first_seen}`,
                  type: 'opened',
                  connection: c,
                  timestamp: c.first_seen,
                });
              }
              for (const c of closed) {
                if (c.remote_ip === '0.0.0.0' || c.remote_ip === '::') continue;
                added.push({
                  key: `c:${c.id}:${c.last_seen}`,
                  type: 'closed',
                  connection: c,
                  timestamp: c.last_seen,
                });
              }
              if (added.length > 0) {
                setRecentEvents((prev) => [...added, ...prev].slice(0, MAX_RECENT_EVENTS));
              }
              break;
            }
            case 'alert_upsert': {
              const incoming = event.data;
              setAlerts((prev) => {
                const idx = prev.findIndex((a) => a.id === incoming.id);
                const next = [...prev];
                if (idx >= 0) {
                  next[idx] = incoming;
                } else {
                  next.unshift(incoming);
                }
                next.sort((a, b) => {
                  if (a.acknowledged !== b.acknowledged) return a.acknowledged ? 1 : -1;
                  return Date.parse(b.last_seen) - Date.parse(a.last_seen);
                });
                return next;
              });
              break;
            }
            case 'device_update': {
              const dev = event.data;
              setDevices((prev) => {
                const idx = prev.findIndex((d) => d.id === dev.id);
                const next = [...prev];
                if (idx >= 0) {
                  next[idx] = dev;
                } else {
                  next.unshift(dev);
                }
                return next;
              });
              break;
            }
            case 'stats_update': {
              setStats(event.data);
              break;
            }
            case 'lan_map_update':
              setLanMap(event.data);
              break;
          }
        } catch {
          // Ignore malformed event payloads.
        }
      };

      ws.onclose = () => {
        if (closedByUserRef.current || cancelled) return;
        if (!gotSnapshot) {
          setAuthFailed(true);
        }
        setStatus('reconnecting');
        const delay = retryRef.current;
        retryRef.current = Math.min(retryRef.current * 2, 10000);
        timerRef.current = window.setTimeout(connect, delay);
      };

      ws.onerror = () => {
        ws.close();
      };
    };

    (async () => {
      let required = false;
      try {
        const res = await fetch('/api/health');
        if (res.ok) {
          const health = (await res.json()) as { auth_required?: boolean };
          required = health.auth_required === true;
        }
      } catch {
        // Keep old behavior if the health check fails.
      }
      if (cancelled) return;
      setAuthRequired(required);
      if (required && !token) {
        setStatus('connecting');
        return;
      }
      setAuthFailed(false);
      connect();
    })();

    return () => {
      cancelled = true;
      closedByUserRef.current = true;
      if (timerRef.current !== null) {
        window.clearTimeout(timerRef.current);
        timerRef.current = null;
      }
      if (socket) {
        socket.close();
      }
    };
  }, [token]);

  const connections = Object.values(connectionsByDevice).flat();

  const ackAlert = useCallback(
    async (id: string) => {
      try {
        const headers: Record<string, string> = {};
        if (token) {
          headers.Authorization = `Bearer ${token}`;
        }
        const res = await fetch(`/api/alerts/${encodeURIComponent(id)}/ack`, {
          method: 'POST',
          headers,
        });
        if (res.ok) {
          const updated = (await res.json()) as SecurityAlert;
          setAlerts((prev) => prev.map((a) => (a.id === updated.id ? updated : a)));
        }
      } catch {
        // Network error will self-heal on next snapshot.
      }
    },
    [token],
  );

  const setToken = useCallback((value: string) => {
    const trimmed = value.trim();
    setAuthFailed(false);
    try {
      if (trimmed) {
        sessionStorage.setItem(TOKEN_KEY, trimmed);
      } else {
        sessionStorage.removeItem(TOKEN_KEY);
      }
    } catch {
      // Ignore storage failures.
    }
    setTokenState(trimmed);
  }, []);

  const clearToken = useCallback(() => {
    setToken('');
  }, [setToken]);

  return {
    status,
    devices,
    lanMap,
    connections,
    alerts,
    stats,
    recentEvents,
    ackAlert,
    authRequired,
    authFailed,
    token,
    setToken,
    clearToken,
  };
}
