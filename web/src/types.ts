export interface DeviceCapabilities {
  proc_sockets: boolean;
  deep_packet: boolean;
  arp_monitor: boolean;
  auth_logs: boolean;
}

export interface DeviceInfo {
  id: string;
  hostname: string;
  os: string;
  arch: string;
  local_ips: string[];
  capabilities: DeviceCapabilities;
  agent_version: string;
  connected_at: string;
  last_seen: string;
  online: boolean;
  exposure?: 'auto' | 'public' | 'private' | 'overlay';
  enforcement?: 'passive' | 'manual' | 'auto';
  tags?: string[];
  subnets?: string[];
  gateway_ip?: string | null;
  gateway_mac?: string | null;
}

export interface LanHostEntry {
  ip: string;
  macs: string[];
  mac_conflict: boolean;
  is_gateway: boolean;
  is_artha_node: boolean;
  node_hostname: string | null;
  seen_by: string[];
  last_seen: string;
}

export interface LanSubnetMap {
  subnet: string;
  gateway_ip: string | null;
  nodes: string[];
  hosts: LanHostEntry[];
  conflict_count: number;
}

export type Protocol = 'tcp' | 'udp' | 'icmp';
export type FlowDirection = 'outbound' | 'inbound' | 'listening' | 'unknown';
export type IpScope = 'loopback' | 'lan' | 'overlay_vpn' | 'multicast' | 'public' | 'unspecified';
export type ProcessCategory = 'game' | 'browser' | 'system' | 'dev_tool' | 'container' | 'network_app' | 'other';
export type PeerHint =
  | 'direct_peer_candidate'
  | 'cloud_or_relay'
  | 'local_network'
  | 'overlay_peer'
  | 'localhost'
  | 'unknown';
export type ConnectionSource = 'proc_socket' | 'flow_correlated';

export interface ActiveConnection {
  id: string;
  device_id: string;
  device_name: string;
  protocol: Protocol;
  local_ip: string;
  local_port: number;
  remote_ip: string;
  remote_port: number;
  state: string;
  direction: FlowDirection;
  source: ConnectionSource;
  pid: number | null;
  process_name: string | null;
  display_name: string | null;
  cmdline: string | null;
  category: ProcessCategory;
  ip_scope: IpScope;
  peer_hint: PeerHint;
  remote_rdns: string | null;
  bytes_tx: number;
  bytes_rx: number;
  packets_tx: number;
  packets_rx: number;
  first_seen: string;
  last_seen: string;
  active: boolean;
  remote_domain: string | null;
  exe_path: string | null;
  exe_deleted: boolean;
  threat_match: string | null;
}

export type AlertSeverity = 'low' | 'medium' | 'high' | 'critical';
export type AlertKind =
  | 'port_scan'
  | 'stealth_scan'
  | 'syn_flood'
  | 'traffic_flood'
  | 'arp_spoofing'
  | 'auth_brute_force'
  | 'unexpected_inbound'
  | 'new_listener'
  | 'suspicious_outbound'
  | 'threat_intel_match'
  | 'dns_anomaly'
  | 'suspicious_tls'
  | 'suspicious_process_network'
  | 'anomalous_exfiltration';

export interface SecurityAlert {
  id: string;
  device_id: string;
  device_name: string;
  kind: AlertKind;
  severity: AlertSeverity;
  title: string;
  description: string;
  source_ip: string | null;
  source_rdns: string | null;
  process_name: string | null;
  evidence: Record<string, unknown>;
  event_count: number;
  first_seen: string;
  last_seen: string;
  acknowledged: boolean;
}

export interface HubStats {
  devices_online: number;
  total_devices: number;
  active_connections: number;
  external_connections: number;
  game_connections: number;
  peer_candidates: number;
  listening_ports: number;
  active_alerts: number;
  critical_alerts: number;
  high_alerts: number;
}

export type DashboardEvent =
  | {
      type: 'snapshot';
      data: {
        devices: DeviceInfo[];
        connections: ActiveConnection[];
        alerts: SecurityAlert[];
        stats: HubStats;
        lan_map?: LanSubnetMap[];
      };
    }
  | {
      type: 'connections_update';
      data: {
        device_id: string;
        connections: ActiveConnection[];
        opened: ActiveConnection[];
        closed: ActiveConnection[];
      };
    }
  | { type: 'alert_upsert'; data: SecurityAlert }
  | { type: 'device_update'; data: DeviceInfo }
  | { type: 'stats_update'; data: HubStats }
  | { type: 'lan_map_update'; data: LanSubnetMap[] };

export interface LiveConnectionEvent {
  key: string;
  type: 'opened' | 'closed';
  connection: ActiveConnection;
  timestamp: string;
}
