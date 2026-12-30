import { Activity, AlertTriangle, Gamepad2, MonitorCheck, RadioTower } from 'lucide-react';
import type { HubStats } from '../types';

interface MetricsBarProps {
  stats: HubStats;
  onQuickTab: (tab: 'connections' | 'alerts' | 'devices') => void;
}

export function MetricsBar({ stats, onQuickTab }: MetricsBarProps) {
  return (
    <section className="metrics-grid">
      <button className="metric-card" onClick={() => onQuickTab('connections')}>
        <div className="metric-head">
          <span>Conexões Ativas</span>
          <Activity size={16} className="accent-cyan" />
        </div>
        <div className="metric-val">{stats.active_connections}</div>
        <div className="metric-sub">{stats.external_connections} externas (IP público)</div>
      </button>

      <button className="metric-card" onClick={() => onQuickTab('connections')}>
        <div className="metric-head">
          <span>Jogos &amp; Peers</span>
          <Gamepad2 size={16} className="accent-purple" />
        </div>
        <div className="metric-val">{stats.game_connections}</div>
        <div className="metric-sub">{stats.peer_candidates} possíveis peers diretos</div>
      </button>

      <button className="metric-card" onClick={() => onQuickTab('connections')}>
        <div className="metric-head">
          <span>Portas em Escuta</span>
          <RadioTower size={16} className="accent-blue" />
        </div>
        <div className="metric-val">{stats.listening_ports}</div>
        <div className="metric-sub">TCP LISTEN &amp; UDP abertas</div>
      </button>

      <button
        className={`metric-card ${stats.critical_alerts > 0 ? 'metric-danger' : stats.active_alerts > 0 ? 'metric-warn' : ''}`}
        onClick={() => onQuickTab('alerts')}
      >
        <div className="metric-head">
          <span>Alertas Ativos</span>
          <AlertTriangle
            size={16}
            className={stats.critical_alerts > 0 ? 'accent-red' : stats.active_alerts > 0 ? 'accent-amber' : 'accent-green'}
          />
        </div>
        <div className="metric-val">{stats.active_alerts}</div>
        <div className="metric-sub">
          {stats.critical_alerts} críticos · {stats.high_alerts} altos
        </div>
      </button>

      <button className="metric-card" onClick={() => onQuickTab('devices')}>
        <div className="metric-head">
          <span>Dispositivos</span>
          <MonitorCheck size={16} className="accent-green" />
        </div>
        <div className="metric-val">
          {stats.devices_online}
          <span className="metric-denom">/{stats.total_devices}</span>
        </div>
        <div className="metric-sub">agentes online no Hub</div>
      </button>
    </section>
  );
}
