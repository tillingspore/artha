import { ShieldCheck, Wifi, WifiOff, Cpu, Network, Radio, FileLock2 } from 'lucide-react';
import type { DeviceInfo } from '../types';
import type { StreamStatus } from '../hooks/useArthaStream';

interface HeaderProps {
  status: StreamStatus;
  devices: DeviceInfo[];
  selectedDeviceId: string;
  onSelectDevice: (id: string) => void;
}

export function Header({ status, devices, selectedDeviceId, onSelectDevice }: HeaderProps) {
  const activeDevice =
    selectedDeviceId === 'all'
      ? devices.find((d) => d.online) || devices[0]
      : devices.find((d) => d.id === selectedDeviceId);

  const caps = activeDevice?.capabilities;

  return (
    <header className="topbar">
      <div className="topbar-left">
        <div className="brand">
          <div className="brand-icon">
            <ShieldCheck size={20} />
          </div>
          <div>
            <div className="brand-name">ARTHA</div>
            <div className="brand-sub">Monitor de Rede e Segurança</div>
          </div>
        </div>

        <span className={`live-pill ${status === 'live' ? 'live' : 'offline'}`}>
          {status === 'live' ? <Wifi size={13} /> : <WifiOff size={13} />}
          {status === 'live' ? 'AO VIVO' : status === 'connecting' ? 'CONECTANDO' : 'RECONECTANDO'}
        </span>

        <span className="mode-pill">MODO PASSIVO</span>
      </div>

      <div className="topbar-right">
        <div className="device-select-wrap">
          <label htmlFor="device-select" className="sr-only">
            Dispositivo
          </label>
          <select
            id="device-select"
            className="device-select"
            value={selectedDeviceId}
            onChange={(e) => onSelectDevice(e.target.value)}
          >
            <option value="all">Todos os dispositivos ({devices.length})</option>
            {devices.map((d) => (
              <option key={d.id} value={d.id}>
                {d.online ? '●' : '○'} {d.hostname} ({d.os})
              </option>
            ))}
          </select>
        </div>

        {caps && (
          <div className="cap-row" title="Sensores ativos no dispositivo">
            <SensorBadge label="Sockets" icon={<Network size={12} />} active={caps.proc_sockets} />
            <SensorBadge label="Pacotes/UDP" icon={<Radio size={12} />} active={caps.deep_packet} />
            <SensorBadge label="ARP" icon={<Cpu size={12} />} active={caps.arp_monitor} />
            <SensorBadge label="Auth" icon={<FileLock2 size={12} />} active={caps.auth_logs} />
          </div>
        )}
      </div>
    </header>
  );
}

function SensorBadge({
  label,
  icon,
  active,
}: {
  label: string;
  icon: React.ReactNode;
  active: boolean;
}) {
  return (
    <span className={`sensor-badge ${active ? 'on' : 'off'}`} title={`${label}: ${active ? 'ativo' : 'inativo'}`}>
      {icon}
      <span>{label}</span>
    </span>
  );
}
