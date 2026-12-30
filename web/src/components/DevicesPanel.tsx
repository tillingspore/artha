import { useState } from 'react';
import { Copy, Check, Monitor, Shield } from 'lucide-react';
import type { DeviceInfo, LanSubnetMap } from '../types';
import { formatRelative } from '../utils/format';

interface DevicesPanelProps {
  devices: DeviceInfo[];
  lanMap: LanSubnetMap[];
  nowMs: number;
}

const EXPOSURE_LABELS = {
  auto: 'Exposição automática',
  public: 'IP Público / VPS',
  private: 'Rede Privada / LAN',
  overlay: 'Overlay / Tailscale',
};

const ENFORCEMENT_LABELS = { passive: 'Passivo', manual: 'Manual', auto: 'Automático' };

export function DevicesPanel({ devices, lanMap, nowMs }: DevicesPanelProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const secure = window.location.protocol === 'https:';
  const hubHost = secure ? window.location.host : 'artha.exemplo.com';
  const pcapCmd = './scripts/grant-caps.sh';
  const joinCmd = `ARTHA_TOKEN=SEU_TOKEN ./target/release/artha-agent --config artha.toml --hub-url wss://${hubHost}/ws/agent`;
  const names = new Map(devices.map((device) => [device.id, device.hostname]));
  const nodeNames = (ids: string[]) => ids.map((id) => names.get(id) ?? id).join(', ');

  const copy = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 2000);
    } catch {
      // Ignore clipboard failures.
    }
  };

  return (
    <div className="devices-layout">
      <div className="devices-grid">
        {devices.length === 0 ? (
          <div className="panel empty-state">
            Nenhum dispositivo conectado ainda. Inicie o <code>artha-agent</code> para começar.
          </div>
        ) : (
          devices.map((d) => (
            <div key={d.id} className="panel device-card">
              <div className="device-head">
                <div className="device-title">
                  <Monitor size={18} className={d.online ? 'accent-green' : 'muted'} />
                  <div>
                    <div className="device-hostname">{d.hostname}</div>
                    <div className="mono muted small">
                      {d.os} / {d.arch} · agente v{d.agent_version}
                    </div>
                  </div>
                </div>
                <span className={`status-dot-pill ${d.online ? 'online' : 'offline'}`}>
                  {d.online ? 'Online' : 'Offline'}
                </span>
              </div>

              <div className="device-ips mono small">
                {d.local_ips.length > 0 ? d.local_ips.join(' · ') : 'Sem IPs reportados'}
              </div>
              <div className="lan-badges">
                <span className="lan-badge">{EXPOSURE_LABELS[d.exposure ?? 'auto']}</span>
                <span className="lan-badge">{ENFORCEMENT_LABELS[d.enforcement ?? 'passive']}</span>
                {[...new Set(d.tags ?? [])].map((tag) => <span key={tag} className="lan-badge">{tag}</span>)}
              </div>
              {Boolean(d.subnets?.length || d.gateway_ip) && (
                <div className="device-network mono small">
                  {!!d.subnets?.length && <div>Sub-redes · {d.subnets.join(' · ')}</div>}
                  {d.gateway_ip && <div>Gateway · {d.gateway_ip}{d.gateway_mac && ` · ${d.gateway_mac}`}</div>}
                </div>
              )}

              <div className="sensor-grid">
                <SensorRow name="Sockets (/proc/net)" on={d.capabilities.proc_sockets} />
                <SensorRow name="Pacotes / UDP P2P (AF_PACKET)" on={d.capabilities.deep_packet} />
                <SensorRow name="Tabela ARP (/proc/net/arp)" on={d.capabilities.arp_monitor} />
                <SensorRow name="Logs de Auth (journalctl)" on={d.capabilities.auth_logs} />
              </div>

              <div className="muted small">
                Última telemetria: {formatRelative(d.last_seen, nowMs)}
              </div>
            </div>
          ))
        )}
      </div>

      <section className="panel lan-panel">
        <h3>Mapa Conjunto da Rede Local (LAN)</h3>
        {lanMap.length === 0 && <p className="muted small">Nenhuma sub-rede LAN reportada.</p>}
        {lanMap.map((map) => (
          <article className="lan-subnet" key={map.subnet}>
            <div className="lan-subnet-head">
              <h4 className="mono">{map.subnet}</h4>
              <span className="muted small">{map.hosts.length} hosts</span>
              {map.conflict_count > 0 && <span className="lan-badge lan-conflict">{map.conflict_count} conflito(s)</span>}
            </div>
            <p className="muted small">Nós Artha · {nodeNames(map.nodes)}</p>
            {map.gateway_ip && <p className="muted mono small">Gateway · {map.gateway_ip}</p>}
            <ul className="lan-hosts">
              {map.hosts.map((host) => (
                <li key={host.ip} className="lan-host">
                  <div className="lan-badges">
                    <strong className="mono">{host.ip}</strong>
                    {host.node_hostname && <span>{host.node_hostname}</span>}
                    {host.is_gateway && <span className="lan-badge">Gateway</span>}
                    {host.is_artha_node && <span className="lan-badge">Nó Artha</span>}
                    {host.mac_conflict && <span className="lan-badge lan-conflict">CONFLITO MAC</span>}
                  </div>
                  {host.macs.length > 0 && <div className="mono small">{host.macs.join(' · ')}</div>}
                  <div className="muted small">Visto por {nodeNames(host.seen_by)} · {formatRelative(host.last_seen, nowMs)}</div>
                </li>
              ))}
            </ul>
          </article>
        ))}
      </section>

      <div className="panel guide-panel">
        <div className="guide-head">
          <Shield size={18} className="accent-cyan" />
          <h3>Expandir Cobertura dos Sensores</h3>
        </div>

        <div className="cmd-block">
          <div className="cmd-label">
            1. Ativar captura profunda neste PC (fluxos UDP P2P, Port Scan SYN/Stealth e Flood):
          </div>
          <div className="cmd-row">
            <code className="mono">{pcapCmd}</code>
            <button className="btn-copy" onClick={() => copy('pcap', pcapCmd)}>
              {copiedId === 'pcap' ? <Check size={14} /> : <Copy size={14} />}
              {copiedId === 'pcap' ? 'Copiado' : 'Copiar'}
            </button>
          </div>
        </div>

        <div className="cmd-block">
          <div className="cmd-label">
            2. Conectar outro PC Linux pelo Cloudflare Tunnel com o mesmo token do Hub.
            {!secure && <> Troque <code>{hubHost}</code> pelo domínio do túnel.</>}
          </div>
          <div className="cmd-row">
            <code className="mono">{joinCmd}</code>
            <button className="btn-copy" onClick={() => copy('join', joinCmd)}>
              {copiedId === 'join' ? <Check size={14} /> : <Copy size={14} />}
              {copiedId === 'join' ? 'Copiado' : 'Copiar'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

function SensorRow({ name, on }: { name: string; on: boolean }) {
  return (
    <div className="sensor-row">
      <span>{name}</span>
      <span className={on ? 'sensor-on-text' : 'sensor-off-text'}>
        {on ? 'Ativo' : 'Desativado'}
      </span>
    </div>
  );
}
