import { describe, expect, it } from 'vitest';
import type { ActiveConnection } from '../types';
import {
  alertKindLabel,
  categoryLabel,
  directionLabel,
  formatBytes,
  formatDuration,
  formatRelative,
  peerHintLabel,
  processGroupKey,
  processLabel,
  severityLabel,
} from './format';

function connection(overrides: Partial<ActiveConnection> = {}): ActiveConnection {
  const now = '2026-01-01T00:00:00.000Z';
  return {
    id: 'conn-1',
    device_id: 'dev-1',
    device_name: 'pc',
    protocol: 'tcp',
    local_ip: '192.168.1.10',
    local_port: 51000,
    remote_ip: '203.0.113.10',
    remote_port: 443,
    state: 'ESTABLISHED',
    direction: 'outbound',
    source: 'proc_socket',
    pid: 1234,
    process_name: 'curl',
    display_name: null,
    cmdline: null,
    category: 'network_app',
    ip_scope: 'public',
    peer_hint: 'cloud_or_relay',
    remote_rdns: null,
    bytes_tx: 0,
    bytes_rx: 0,
    packets_tx: 0,
    packets_rx: 0,
    first_seen: now,
    last_seen: now,
    active: true,
    remote_domain: null,
    exe_path: null,
    exe_deleted: false,
    threat_match: null,
    ...overrides,
  };
}

describe('formatBytes', () => {
  it('formats zero and bytes', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(512)).toBe('512 B');
  });

  it('formats KB, MB and GB with one decimal below 10', () => {
    expect(formatBytes(1024)).toBe('1.0 KB');
    expect(formatBytes(1536)).toBe('1.5 KB');
    expect(formatBytes(10 * 1024)).toBe('10 KB');
    expect(formatBytes(1024 * 1024)).toBe('1.0 MB');
    expect(formatBytes(2.5 * 1024 * 1024)).toBe('2.5 MB');
    expect(formatBytes(1024 * 1024 * 1024)).toBe('1.0 GB');
  });
});

describe('formatDuration', () => {
  const start = '2026-01-01T00:00:00.000Z';
  const base = Date.parse(start);

  it('formats seconds, minutes and hours', () => {
    expect(formatDuration(start, base + 30_000)).toBe('30s');
    expect(formatDuration(start, base + 90_000)).toBe('1m 30s');
    expect(formatDuration(start, base + 3_660_000)).toBe('1h 1m');
  });

  it('clamps future timestamps and handles invalid dates', () => {
    expect(formatDuration(start, base - 5_000)).toBe('0s');
    expect(formatDuration('not-a-date', base)).toBe('—');
  });
});

describe('formatRelative', () => {
  const now = Date.parse('2026-01-01T01:00:00.000Z');
  const ago = (seconds: number) =>
    new Date(now - seconds * 1000).toISOString();

  it('formats relative time buckets', () => {
    expect(formatRelative(ago(2), now)).toBe('agora');
    expect(formatRelative(ago(30), now)).toBe('há 30s');
    expect(formatRelative(ago(120), now)).toBe('há 2m');
    expect(formatRelative(ago(7_200), now)).toBe('há 2h');
  });

  it('handles invalid dates', () => {
    expect(formatRelative('invalid', now)).toBe('—');
  });
});

describe('process helpers', () => {
  it('prefers display_name, falls back to process_name and default', () => {
    expect(processLabel(connection({ display_name: 'Elden Ring', process_name: 'wine' }))).toBe(
      'Elden Ring',
    );
    expect(processLabel(connection({ display_name: null, process_name: 'curl' }))).toBe('curl');
    expect(processLabel(connection({ display_name: null, process_name: null }))).toBe(
      'Sistema / Kernel',
    );
  });

  it('builds process group key from device and label', () => {
    expect(
      processGroupKey(connection({ device_id: 'dev-9', display_name: 'Steam', process_name: 'steam' })),
    ).toBe('dev-9::Steam');
    expect(processGroupKey(connection({ device_id: 'dev-1', display_name: null, process_name: null }))).toBe(
      'dev-1::Sistema / Kernel',
    );
  });
});

describe('label maps', () => {
  it('maps categories', () => {
    expect(categoryLabel('game')).toBe('Jogo');
    expect(categoryLabel('browser')).toBe('Navegador');
    expect(categoryLabel('system')).toBe('Sistema');
    expect(categoryLabel('dev_tool')).toBe('Dev');
    expect(categoryLabel('container')).toBe('Container');
    expect(categoryLabel('network_app')).toBe('Rede/Chat');
    expect(categoryLabel('other')).toBe('Outro');
  });

  it('maps directions', () => {
    expect(directionLabel('outbound')).toBe('Saída');
    expect(directionLabel('inbound')).toBe('Entrada');
    expect(directionLabel('listening')).toBe('Escuta');
    expect(directionLabel('unknown')).toBe('Desc.');
  });

  it('maps peer hints', () => {
    expect(peerHintLabel('direct_peer_candidate')).toBe('Possível Peer / Residencial');
    expect(peerHintLabel('cloud_or_relay')).toBe('Servidor / Cloud');
    expect(peerHintLabel('local_network')).toBe('LAN');
    expect(peerHintLabel('overlay_peer')).toBe('Tailscale / Overlay');
    expect(peerHintLabel('localhost')).toBe('Localhost');
    expect(peerHintLabel('unknown')).toBe('Externo');
  });

  it('maps severities', () => {
    expect(severityLabel('critical')).toBe('Crítico');
    expect(severityLabel('high')).toBe('Alto');
    expect(severityLabel('medium')).toBe('Médio');
    expect(severityLabel('low')).toBe('Baixo');
  });

  it('maps all 14 alert kinds', () => {
    expect(alertKindLabel('port_scan')).toBe('Port Scan');
    expect(alertKindLabel('stealth_scan')).toBe('Varredura Furtiva');
    expect(alertKindLabel('syn_flood')).toBe('SYN Flood');
    expect(alertKindLabel('traffic_flood')).toBe('Flood UDP/ICMP');
    expect(alertKindLabel('arp_spoofing')).toBe('ARP Spoofing');
    expect(alertKindLabel('auth_brute_force')).toBe('Força Bruta Auth');
    expect(alertKindLabel('unexpected_inbound')).toBe('Entrada Sensível');
    expect(alertKindLabel('new_listener')).toBe('Nova Escuta');
    expect(alertKindLabel('suspicious_outbound')).toBe('Saída Suspeita');
    expect(alertKindLabel('threat_intel_match')).toBe('Indicador de ameaça');
    expect(alertKindLabel('dns_anomaly')).toBe('Anomalia DNS');
    expect(alertKindLabel('suspicious_tls')).toBe('TLS suspeito');
    expect(alertKindLabel('suspicious_process_network')).toBe('Processo e rede suspeitos');
    expect(alertKindLabel('anomalous_exfiltration')).toBe('Exfiltração anômala');
  });
});
