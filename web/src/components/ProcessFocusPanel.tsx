import { X, Info, ArrowUpRight, ArrowDownLeft } from 'lucide-react';
import type { ActiveConnection, LiveConnectionEvent } from '../types';
import {
  categoryLabel,
  formatBytes,
  formatDuration,
  formatTime,
  processGroupKey,
  processLabel,
} from '../utils/format';
import { PeerBadge } from './ConnectionsTable';

interface ProcessFocusPanelProps {
  processKey: string;
  connections: ActiveConnection[];
  recentEvents: LiveConnectionEvent[];
  deepPacketEnabled: boolean;
  onClose: () => void;
  nowMs: number;
}

export function ProcessFocusPanel({
  processKey,
  connections,
  recentEvents,
  deepPacketEnabled,
  onClose,
  nowMs,
}: ProcessFocusPanelProps) {
  const procConns = connections.filter((c) => processGroupKey(c) === processKey);
  const procEvents = recentEvents
    .filter((e) => processGroupKey(e.connection) === processKey)
    .slice(0, 40);

  const sample = procConns[0] || procEvents[0]?.connection;
  const label = sample ? processLabel(sample) : processKey.split('::')[1] || processKey;
  const totalTx = procConns.reduce((acc, c) => acc + c.bytes_tx, 0);
  const totalRx = procConns.reduce((acc, c) => acc + c.bytes_rx, 0);
  const peerCount = procConns.filter((c) => c.peer_hint === 'direct_peer_candidate').length;
  const uniqueRemoteIps = new Set(
    procConns
      .filter((c) => c.remote_ip !== '0.0.0.0' && c.remote_ip !== '::')
      .map((c) => c.remote_ip),
  ).size;

  return (
    <aside className="focus-panel">
      <div className="focus-head">
        <div>
          <div className="focus-title">{label}</div>
          <div className="focus-sub">
            {sample && (
              <span className={`cat-badge cat-${sample.category}`}>
                {categoryLabel(sample.category)}
              </span>
            )}
            {sample?.pid && <span className="mono muted small">PID {sample.pid}</span>}
            {sample?.device_name && <span className="mono muted small">{sample.device_name}</span>}
          </div>
        </div>
        <button className="icon-btn" onClick={onClose} title="Fechar inspetor">
          <X size={18} />
        </button>
      </div>

      {sample?.cmdline && (
        <div className="focus-cmdline mono" title={sample.cmdline}>
          {sample.cmdline}
        </div>
      )}
      {sample?.exe_path && <div className="focus-cmdline mono" title={sample.exe_path}>{sample.exe_path}{sample.exe_deleted && <span className="ioc-badge"> BINÁRIO APAGADO</span>}</div>}

      <div className="focus-kpis">
        <div>
          <span className="muted small">IPs remotos</span>
          <strong>{uniqueRemoteIps}</strong>
        </div>
        <div>
          <span className="muted small">Peers diretos</span>
          <strong className="accent-purple">{peerCount}</strong>
        </div>
        <div>
          <span className="muted small">Enviado</span>
          <strong className="mono">{formatBytes(totalTx)}</strong>
        </div>
        <div>
          <span className="muted small">Recebido</span>
          <strong className="mono">{formatBytes(totalRx)}</strong>
        </div>
      </div>

      <div className="transparency-note">
        <Info size={16} />
        <div>
          <strong>Como funciona a visibilidade de jogos/apps:</strong>
          <p>
            Em conexões <b>P2P / UDP direto</b>, o IP de cada jogador/peer conectado aparece aqui
            em tempo real
            {deepPacketEnabled
              ? ' (Modo Profundo ativo: fluxos UDP não-conectados correlacionados ao processo).'
              : ' (ative o Modo Profundo com ./scripts/grant-caps.sh para capturar fluxos UDP não-conectados).'}
          </p>
          <p>
            Em jogos com <b>servidor dedicado ou relay</b>, apenas a conexão ativa com o servidor é
            visível na sua máquina, porque os demais jogadores trocam pacotes através desse servidor.
          </p>
        </div>
      </div>

      <div className="focus-section">
        <h4>Conexões e Peers Ativos ({procConns.length})</h4>
        {procConns.length === 0 ? (
          <div className="muted small">Nenhuma conexão ativa neste instante.</div>
        ) : (
          <div className="peer-list">
            {procConns.map((c) => (
              <div key={c.id} className="peer-card">
                <div className="peer-top">
                  <span className={`proto-badge proto-${c.protocol}`}>
                    {c.protocol.toUpperCase()}
                  </span>
                  <span className="mono peer-addr">
                    {c.remote_ip === '0.0.0.0' || c.remote_ip === '::'
                      ? `Escuta *:${c.local_port}`
                      : `${c.remote_ip}:${c.remote_port}`}
                  </span>
                  <span className="mono muted small">{formatDuration(c.first_seen, nowMs)}</span>
                </div>
                {c.remote_rdns && <div className="rdns-line">{c.remote_rdns}</div>}
                {c.remote_domain && <div className="domain-highlight">{c.remote_domain}</div>}
                {c.threat_match && <span className="ioc-badge">IOC: {c.threat_match}</span>}
                <div className="peer-meta">
                  <PeerBadge hint={c.peer_hint} />
                  <span
                    className={`src-badge ${c.source === 'flow_correlated' ? 'src-flow' : 'src-sock'}`}
                  >
                    {c.source === 'flow_correlated' ? 'Fluxo UDP' : 'Socket'}
                  </span>
                  <span className="mono muted small">
                    ↑{formatBytes(c.bytes_tx)} ↓{formatBytes(c.bytes_rx)}
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="focus-section">
        <h4>Histórico ao Vivo (entradas / saídas)</h4>
        {procEvents.length === 0 ? (
          <div className="muted small">Aguardando novas aberturas ou encerramentos...</div>
        ) : (
          <div className="event-feed">
            {procEvents.map((ev) => (
              <div key={ev.key} className="event-row">
                {ev.type === 'opened' ? (
                  <ArrowUpRight size={13} className="accent-green" />
                ) : (
                  <ArrowDownLeft size={13} className="accent-red" />
                )}
                <span className="mono muted small">{formatTime(ev.timestamp)}</span>
                <span className={ev.type === 'opened' ? 'evt-open' : 'evt-close'}>
                  {ev.type === 'opened' ? 'abriu' : 'fechou'}
                </span>
                <span className="mono small truncate">
                  {ev.connection.protocol.toUpperCase()} {ev.connection.remote_ip}:
                  {ev.connection.remote_port}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </aside>
  );
}
