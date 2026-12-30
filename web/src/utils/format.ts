import type {
  ActiveConnection,
  AlertKind,
  AlertSeverity,
  FlowDirection,
  PeerHint,
  ProcessCategory,
} from '../types';

export function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val < 10 && idx > 0 ? val.toFixed(1) : Math.round(val)} ${units[idx]}`;
}

export function formatDuration(isoStart: string, nowMs = Date.now()): string {
  const start = Date.parse(isoStart);
  if (Number.isNaN(start)) return '—';
  const secs = Math.max(0, Math.floor((nowMs - start) / 1000));
  if (secs < 60) return `${secs}s`;
  const mins = Math.floor(secs / 60);
  if (mins < 60) return `${mins}m ${secs % 60}s`;
  const hrs = Math.floor(mins / 60);
  return `${hrs}h ${mins % 60}m`;
}

export function formatTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleTimeString('pt-BR', { hour12: false });
}

export function formatRelative(iso: string, nowMs = Date.now()): string {
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return '—';
  const secs = Math.max(0, Math.floor((nowMs - ts) / 1000));
  if (secs < 5) return 'agora';
  if (secs < 60) return `há ${secs}s`;
  const mins = Math.floor(secs / 60);
  if (mins < 60) return `há ${mins}m`;
  const hrs = Math.floor(mins / 60);
  return `há ${hrs}h`;
}

export function processLabel(conn: ActiveConnection): string {
  return conn.display_name || conn.process_name || 'Sistema / Kernel';
}

export function processGroupKey(conn: ActiveConnection): string {
  return `${conn.device_id}::${processLabel(conn)}`;
}

export function categoryLabel(cat: ProcessCategory): string {
  switch (cat) {
    case 'game':
      return 'Jogo';
    case 'browser':
      return 'Navegador';
    case 'system':
      return 'Sistema';
    case 'dev_tool':
      return 'Dev';
    case 'container':
      return 'Container';
    case 'network_app':
      return 'Rede/Chat';
    default:
      return 'Outro';
  }
}

export function directionLabel(dir: FlowDirection): string {
  switch (dir) {
    case 'outbound':
      return 'Saída';
    case 'inbound':
      return 'Entrada';
    case 'listening':
      return 'Escuta';
    default:
      return 'Desc.';
  }
}

export function peerHintLabel(hint: PeerHint): string {
  switch (hint) {
    case 'direct_peer_candidate':
      return 'Possível Peer / Residencial';
    case 'cloud_or_relay':
      return 'Servidor / Cloud';
    case 'local_network':
      return 'LAN';
    case 'overlay_peer':
      return 'Tailscale / Overlay';
    case 'localhost':
      return 'Localhost';
    default:
      return 'Externo';
  }
}

export function severityLabel(sev: AlertSeverity): string {
  switch (sev) {
    case 'critical':
      return 'Crítico';
    case 'high':
      return 'Alto';
    case 'medium':
      return 'Médio';
    case 'low':
      return 'Baixo';
  }
}

export function alertKindLabel(kind: AlertKind): string {
  switch (kind) {
    case 'port_scan':
      return 'Port Scan';
    case 'stealth_scan':
      return 'Varredura Furtiva';
    case 'syn_flood':
      return 'SYN Flood';
    case 'traffic_flood':
      return 'Flood UDP/ICMP';
    case 'arp_spoofing':
      return 'ARP Spoofing';
    case 'auth_brute_force':
      return 'Força Bruta Auth';
    case 'unexpected_inbound':
      return 'Entrada Sensível';
    case 'new_listener':
      return 'Nova Escuta';
    case 'suspicious_outbound':
      return 'Saída Suspeita';
    case 'threat_intel_match': return 'Indicador de ameaça';
    case 'dns_anomaly': return 'Anomalia DNS';
    case 'suspicious_tls': return 'TLS suspeito';
    case 'suspicious_process_network': return 'Processo e rede suspeitos';
    case 'anomalous_exfiltration': return 'Exfiltração anômala';
  }
}
