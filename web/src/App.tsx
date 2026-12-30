import { useEffect, useMemo, useState } from 'react';
import { Network, ShieldAlert, Server } from 'lucide-react';
import { useArthaStream } from './hooks/useArthaStream';
import { Header } from './components/Header';
import { MetricsBar } from './components/MetricsBar';
import { ConnectionsTable } from './components/ConnectionsTable';
import { ProcessFocusPanel } from './components/ProcessFocusPanel';
import { AlertsPanel } from './components/AlertsPanel';
import { DevicesPanel } from './components/DevicesPanel';

type Tab = 'connections' | 'alerts' | 'devices';

export function App() {
  const {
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
  } = useArthaStream();
  const [selectedDeviceId, setSelectedDeviceId] = useState<string>('all');
  const [activeTab, setActiveTab] = useState<Tab>('connections');
  const [selectedProcessKey, setSelectedProcessKey] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [tokenInput, setTokenInput] = useState('');

  useEffect(() => {
    const t = window.setInterval(() => setNowMs(Date.now()), 2000);
    return () => window.clearInterval(t);
  }, []);

  const scopedConnections = useMemo(() => {
    if (selectedDeviceId === 'all') return connections;
    return connections.filter((c) => c.device_id === selectedDeviceId);
  }, [connections, selectedDeviceId]);

  const scopedAlerts = useMemo(() => {
    if (selectedDeviceId === 'all') return alerts;
    return alerts.filter((a) => a.device_id === selectedDeviceId);
  }, [alerts, selectedDeviceId]);

  const deepPacketEnabled = useMemo(() => {
    if (selectedDeviceId === 'all') return devices.some((d) => d.capabilities.deep_packet);
    return devices.find((d) => d.id === selectedDeviceId)?.capabilities.deep_packet ?? false;
  }, [devices, selectedDeviceId]);

  if (authRequired && (!token || authFailed)) {
    return (
      <div className="auth-screen">
        <div className="panel auth-card">
          <ShieldAlert size={28} className="accent-amber" />
          <h1>Autenticação necessária</h1>
          <p className="auth-text">
            Este Artha Hub está protegido por token. Informe o valor de{' '}
            <code>ARTHA_TOKEN</code> configurado no Hub para acessar o painel.
          </p>
          {authFailed && token && (
            <p className="auth-error">
              O token informado foi rejeitado ou a conexão foi encerrada. Tente novamente.
            </p>
          )}
          <form
            className="auth-form"
            onSubmit={(e) => {
              e.preventDefault();
              setToken(tokenInput);
              setTokenInput('');
            }}
          >
            <input
              type="password"
              className="auth-input"
              placeholder="ARTHA_TOKEN"
              aria-label="ARTHA_TOKEN"
              value={tokenInput}
              onChange={(e) => setTokenInput(e.target.value)}
              autoFocus
            />
            <div className="auth-actions">
              <button type="submit" className="auth-btn auth-btn-primary">
                Conectar
              </button>
              <button
                type="button"
                className="auth-btn"
                onClick={() => {
                  clearToken();
                  setTokenInput('');
                }}
              >
                Sair
              </button>
            </div>
          </form>
        </div>
      </div>
    );
  }

  return (
    <div className="app-shell">
      <Header
        status={status}
        devices={devices}
        selectedDeviceId={selectedDeviceId}
        onSelectDevice={setSelectedDeviceId}
      />

      <main className="main-content">
        <MetricsBar stats={stats} onQuickTab={setActiveTab} />

        <nav className="tab-bar">
          <button
            className={`tab-btn ${activeTab === 'connections' ? 'active' : ''}`}
            onClick={() => setActiveTab('connections')}
          >
            <Network size={15} />
            <span>Conexões &amp; Peers ao Vivo</span>
            <span className="tab-count">{scopedConnections.length}</span>
          </button>

          <button
            className={`tab-btn ${activeTab === 'alerts' ? 'active' : ''}`}
            onClick={() => setActiveTab('alerts')}
          >
            <ShieldAlert size={15} />
            <span>Alertas de Segurança</span>
            <span className={`tab-count ${stats.active_alerts > 0 ? 'count-danger' : ''}`}>
              {scopedAlerts.filter((a) => !a.acknowledged).length}
            </span>
          </button>

          <button
            className={`tab-btn ${activeTab === 'devices' ? 'active' : ''}`}
            onClick={() => setActiveTab('devices')}
          >
            <Server size={15} />
            <span>Dispositivos &amp; Sensores</span>
            <span className="tab-count">{devices.length}</span>
          </button>
        </nav>

        {activeTab === 'connections' && (
          <div className={`workspace-grid ${selectedProcessKey ? 'with-focus' : ''}`}>
            <ConnectionsTable
              connections={scopedConnections}
              selectedProcessKey={selectedProcessKey}
              onSelectProcess={setSelectedProcessKey}
              nowMs={nowMs}
            />
            {selectedProcessKey && (
              <ProcessFocusPanel
                processKey={selectedProcessKey}
                connections={scopedConnections}
                recentEvents={recentEvents}
                deepPacketEnabled={deepPacketEnabled}
                onClose={() => setSelectedProcessKey(null)}
                nowMs={nowMs}
              />
            )}
          </div>
        )}

        {activeTab === 'alerts' && (
          <AlertsPanel alerts={scopedAlerts} onAck={ackAlert} nowMs={nowMs} />
        )}

        {activeTab === 'devices' && <DevicesPanel devices={devices} lanMap={lanMap} nowMs={nowMs} />}
      </main>
    </div>
  );
}
export default App;
