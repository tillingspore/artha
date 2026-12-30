import { useMemo, useState } from 'react';
import { Layers, List, Search, ArrowUpRight, ArrowDownLeft, Radio } from 'lucide-react';
import type { ActiveConnection, PeerHint } from '../types';
import {
  categoryLabel,
  directionLabel,
  formatBytes,
  formatDuration,
  peerHintLabel,
  processGroupKey,
  processLabel,
} from '../utils/format';

export type QuickFilter =
  | 'all'
  | 'games'
  | 'external'
  | 'inbound'
  | 'udp'
  | 'listening'
  | 'local_overlay';

interface ConnectionsTableProps {
  connections: ActiveConnection[];
  selectedProcessKey: string | null;
  onSelectProcess: (key: string) => void;
  nowMs: number;
}

export function ConnectionsTable({
  connections,
  selectedProcessKey,
  onSelectProcess,
  nowMs,
}: ConnectionsTableProps) {
  const [filter, setFilter] = useState<QuickFilter>('all');
  const [search, setSearch] = useState('');
  const [viewMode, setViewMode] = useState<'grouped' | 'flat'>('grouped');

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return connections.filter((c) => {
      if (filter === 'games' && c.category !== 'game') return false;
      if (filter === 'external' && c.ip_scope !== 'public') return false;
      if (filter === 'inbound' && c.direction !== 'inbound') return false;
      if (filter === 'udp' && c.protocol !== 'udp') return false;
      if (filter === 'listening' && c.direction !== 'listening') return false;
      if (filter === 'local_overlay' && c.ip_scope !== 'lan' && c.ip_scope !== 'overlay_vpn')
        return false;

      if (q) {
        const haystack = [
          c.display_name || '',
          c.process_name || '',
          c.cmdline || '',
          c.remote_ip,
          String(c.remote_port),
          c.local_ip,
          String(c.local_port),
          c.remote_rdns || '',
          c.remote_domain || '',
          c.exe_path || '',
          c.device_name,
        ]
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(q)) return false;
      }
      return true;
    });
  }, [connections, filter, search]);

  const grouped = useMemo(() => {
    const map = new Map<
      string,
      {
        key: string;
        label: string;
        deviceName: string;
        category: ActiveConnection['category'];
        conns: ActiveConnection[];
        externalCount: number;
        peerCount: number;
        bytesTx: number;
        bytesRx: number;
      }
    >();
    for (const c of filtered) {
      const key = processGroupKey(c);
      let grp = map.get(key);
      if (!grp) {
        grp = {
          key,
          label: processLabel(c),
          deviceName: c.device_name,
          category: c.category,
          conns: [],
          externalCount: 0,
          peerCount: 0,
          bytesTx: 0,
          bytesRx: 0,
        };
        map.set(key, grp);
      }
      grp.conns.push(c);
      if (c.ip_scope === 'public') grp.externalCount += 1;
      if (c.peer_hint === 'direct_peer_candidate') grp.peerCount += 1;
      grp.bytesTx += c.bytes_tx;
      grp.bytesRx += c.bytes_rx;
    }
    return Array.from(map.values()).sort((a, b) => {
      if (a.peerCount !== b.peerCount) return b.peerCount - a.peerCount;
      if (a.category === 'game' && b.category !== 'game') return -1;
      if (b.category === 'game' && a.category !== 'game') return 1;
      if (a.externalCount !== b.externalCount) return b.externalCount - a.externalCount;
      return b.conns.length - a.conns.length;
    });
  }, [filtered]);

  const chips: { id: QuickFilter; label: string }[] = [
    { id: 'all', label: 'Todas' },
    { id: 'games', label: 'Jogos' },
    { id: 'external', label: 'Peers / Externas' },
    { id: 'inbound', label: 'Entrada' },
    { id: 'udp', label: 'UDP' },
    { id: 'listening', label: 'Escuta' },
    { id: 'local_overlay', label: 'LAN / Tailscale' },
  ];

  return (
    <div className="panel connections-panel">
      <div className="panel-toolbar">
        <div className="chip-row">
          {chips.map((ch) => (
            <button
              key={ch.id}
              className={`chip ${filter === ch.id ? 'active' : ''}`}
              onClick={() => setFilter(ch.id)}
            >
              {ch.label}
            </button>
          ))}
        </div>

        <div className="toolbar-controls">
          <div className="search-box">
            <Search size={14} />
            <input
              type="text"
              placeholder="Buscar processo, .exe, IP, rDNS ou porta..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>

          <div className="segmented">
            <button
              className={viewMode === 'grouped' ? 'active' : ''}
              onClick={() => setViewMode('grouped')}
              title="Agrupar por processo"
            >
              <Layers size={14} />
              <span>Por Processo</span>
            </button>
            <button
              className={viewMode === 'flat' ? 'active' : ''}
              onClick={() => setViewMode('flat')}
              title="Tabela plana"
            >
              <List size={14} />
              <span>Plana</span>
            </button>
          </div>
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="empty-state">
          Nenhuma conexão encontrada para o filtro atual.
        </div>
      ) : viewMode === 'grouped' ? (
        <div className="group-list">
          {grouped.map((g) => (
            <div
              key={g.key}
              className={`group-card ${selectedProcessKey === g.key ? 'selected' : ''}`}
              onClick={() => onSelectProcess(g.key)}
            >
              <div className="group-header">
                <div className="group-title-wrap">
                  <span className="group-name">{g.label}</span>
                  <span className={`cat-badge cat-${g.category}`}>{categoryLabel(g.category)}</span>
                  <span className="muted mono small">{g.deviceName}</span>
                </div>
                <div className="group-stats">
                  {g.peerCount > 0 && (
                    <span className="hint-badge hint-direct_peer_candidate">
                      {g.peerCount} peer{g.peerCount > 1 ? 's' : ''} provável
                    </span>
                  )}
                  <span className="muted small">{g.conns.length} conexões</span>
                  <span className="mono small">
                    ↑{formatBytes(g.bytesTx)} ↓{formatBytes(g.bytesRx)}
                  </span>
                </div>
              </div>

              <div className="group-preview">
                {g.conns.slice(0, 6).map((c) => (
                  <div key={c.id} className="mini-row">
                    <span className={`proto-badge proto-${c.protocol}`}>{c.protocol.toUpperCase()}</span>
                    <DirectionIcon direction={c.direction} />
                    <span className="mono small">
                      :{c.local_port} →{' '}
                      {c.remote_ip === '0.0.0.0' || c.remote_ip === '::'
                        ? '*:*'
                        : `${c.remote_ip}:${c.remote_port}`}
                    </span>
                    {c.remote_rdns && <span className="muted small truncate">{c.remote_rdns}</span>}
                    {c.remote_domain && <span className="domain-highlight">{c.remote_domain}</span>}
                    {c.threat_match && <span className="ioc-badge">IOC</span>}
                    {c.exe_deleted && <span className="ioc-badge">BINÁRIO APAGADO</span>}
                    <PeerBadge hint={c.peer_hint} />
                    <span
                      className={`src-badge ${c.source === 'flow_correlated' ? 'src-flow' : 'src-sock'}`}
                    >
                      {c.source === 'flow_correlated' ? 'Fluxo UDP' : 'Socket'}
                    </span>
                  </div>
                ))}
                {g.conns.length > 6 && (
                  <div className="muted small">
                    + {g.conns.length - 6} conexões (clique para abrir o inspetor)
                  </div>
                )}
              </div>
            </div>
          ))}
        </div>
      ) : (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Processo</th>
                <th>Dir / Proto</th>
                <th>Local → Remoto</th>
                <th>Classificação</th>
                <th>Estado / Origem</th>
                <th>Tráfego</th>
                <th>Duração</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((c) => {
                const gk = processGroupKey(c);
                return (
                  <tr
                    key={c.id}
                    className={selectedProcessKey === gk ? 'selected-row' : ''}
                    onClick={() => onSelectProcess(gk)}
                  >
                    <td>
                      <div className="cell-proc">
                        <span className="proc-name">{processLabel(c)}</span>
                        <div className="cell-sub">
                          <span className={`cat-badge cat-${c.category}`}>
                            {categoryLabel(c.category)}
                          </span>
                          {c.pid && <span className="mono muted">PID {c.pid}</span>}
                        </div>
                      </div>
                    </td>
                    <td>
                      <div className="dir-cell">
                        <DirectionIcon direction={c.direction} />
                        <span className={`proto-badge proto-${c.protocol}`}>
                          {c.protocol.toUpperCase()}
                        </span>
                        <span className="muted small">{directionLabel(c.direction)}</span>
                      </div>
                    </td>
                    <td className="mono">
                      <div>
                        {c.local_ip}:{c.local_port} →{' '}
                        {c.remote_ip === '0.0.0.0' || c.remote_ip === '::'
                          ? '*:*'
                          : `${c.remote_ip}:${c.remote_port}`}
                      </div>
                      {c.remote_rdns && <div className="rdns-line">{c.remote_rdns}</div>}
                      {c.remote_domain && <div className="domain-highlight">{c.remote_domain}</div>}
                      {c.threat_match && <span className="ioc-badge">IOC</span>}
                      {c.exe_deleted && <span className="ioc-badge">BINÁRIO APAGADO</span>}
                    </td>
                    <td>
                      <PeerBadge hint={c.peer_hint} />
                    </td>
                    <td>
                      <div className="state-cell">
                        <span className="mono small">{c.state}</span>
                        <span
                          className={`src-badge ${c.source === 'flow_correlated' ? 'src-flow' : 'src-sock'}`}
                        >
                          {c.source === 'flow_correlated' ? 'Fluxo UDP' : 'Socket'}
                        </span>
                      </div>
                    </td>
                    <td className="mono small">
                      <div>↑ {formatBytes(c.bytes_tx)}</div>
                      <div className="muted">↓ {formatBytes(c.bytes_rx)}</div>
                    </td>
                    <td className="mono small">{formatDuration(c.first_seen, nowMs)}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function DirectionIcon({ direction }: { direction: ActiveConnection['direction'] }) {
  if (direction === 'inbound') return <ArrowDownLeft size={13} className="accent-amber" />;
  if (direction === 'listening') return <Radio size={13} className="accent-blue" />;
  return <ArrowUpRight size={13} className="accent-cyan" />;
}

export function PeerBadge({ hint }: { hint: PeerHint }) {
  return <span className={`hint-badge hint-${hint}`}>{peerHintLabel(hint)}</span>;
}
