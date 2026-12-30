import { useMemo, useState } from 'react';
import { CheckCircle2, ShieldAlert } from 'lucide-react';
import type { AlertSeverity, SecurityAlert } from '../types';
import { alertKindLabel, formatRelative, formatTime, severityLabel } from '../utils/format';

interface AlertsPanelProps {
  alerts: SecurityAlert[];
  onAck: (id: string) => void;
  nowMs: number;
}

export function AlertsPanel({ alerts, onAck, nowMs }: AlertsPanelProps) {
  const [severityFilter, setSeverityFilter] = useState<'all' | AlertSeverity>('all');
  const [hideAcked, setHideAcked] = useState(false);

  const filtered = useMemo(() => {
    return alerts.filter((a) => {
      if (hideAcked && a.acknowledged) return false;
      if (severityFilter !== 'all' && a.severity !== severityFilter) return false;
      return true;
    });
  }, [alerts, hideAcked, severityFilter]);

  return (
    <div className="panel">
      <div className="panel-toolbar">
        <div className="chip-row">
          {(['all', 'critical', 'high', 'medium', 'low'] as const).map((sev) => (
            <button
              key={sev}
              className={`chip ${severityFilter === sev ? 'active' : ''}`}
              onClick={() => setSeverityFilter(sev)}
            >
              {sev === 'all' ? 'Todas severidades' : severityLabel(sev)}
            </button>
          ))}
        </div>

        <label className="toggle-label">
          <input
            type="checkbox"
            checked={hideAcked}
            onChange={(e) => setHideAcked(e.target.checked)}
          />
          <span>Ocultar reconhecidos</span>
        </label>
      </div>

      {filtered.length === 0 ? (
        <div className="empty-state">
          <ShieldAlert size={28} className="accent-green" />
          <div>Nenhum alerta de ataque registrado para este filtro.</div>
        </div>
      ) : (
        <div className="alert-list">
          {filtered.map((a) => (
            <article
              key={a.id}
              className={`alert-card sev-border-${a.severity} ${a.acknowledged ? 'acked' : ''}`}
            >
              <div className="alert-top">
                <div className="alert-badges">
                  <span className={`sev-badge sev-${a.severity}`}>{severityLabel(a.severity)}</span>
                  <span className="kind-badge">{alertKindLabel(a.kind)}</span>
                  <span className="mono muted small">{a.device_name}</span>
                  <span className="count-badge">{a.event_count}x</span>
                </div>

                <div className="alert-actions">
                  <span className="mono muted small" title={a.last_seen}>
                    {formatTime(a.last_seen)} ({formatRelative(a.last_seen, nowMs)})
                  </span>
                  {!a.acknowledged ? (
                    <button className="btn-ack" onClick={() => onAck(a.id)}>
                      <CheckCircle2 size={14} />
                      Reconhecer
                    </button>
                  ) : (
                    <span className="acked-tag">Reconhecido</span>
                  )}
                </div>
              </div>

              <h3 className="alert-title">{a.title}</h3>
              <p className="alert-desc">{a.description}</p>

              <div className="alert-meta mono small">
                {a.source_ip && (
                  <span>
                    <b>Origem:</b> {a.source_ip}
                    {a.source_rdns ? ` (${a.source_rdns})` : ''}
                  </span>
                )}
                {a.process_name && (
                  <span>
                    <b>Processo:</b> {a.process_name}
                  </span>
                )}
                <span>
                  <b>Primeira vez:</b> {formatTime(a.first_seen)}
                </span>
              </div>

              {a.evidence && Object.keys(a.evidence).length > 0 && (
                <pre className="evidence-box mono">{JSON.stringify(a.evidence, null, 2)}</pre>
              )}
            </article>
          ))}
        </div>
      )}
    </div>
  );
}
