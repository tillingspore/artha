# Artha

**Artha** é um sistema de monitoramento de segurança e conexões em tempo real para seus dispositivos, construído com arquitetura **Hub + Agente em Rust** e **Dashboard Web local (React + TypeScript + Vite)**.

O Artha usa **`enforcement = "passive"` como padrão absoluto**: ele observa conexões, processos, fluxos e possíveis tentativas de ataque em tempo real e emite alertas sem bloquear tráfego. Os modos opt-in `manual` e `auto` habilitam a aplicação de bans em uma tabela nftables isolada (`table inet artha`), com allowlist obrigatória anti-lockout.

---

## Arquitetura

```text
┌───────────────────────────┐        WebSocket (/ws/agent)        ┌──────────────────────────┐
│  artha-agent (Linux)      │ ──────────────────────────────────► │  artha-hub               │
│  • /proc/net/{tcp,udp}6   │                                     │  • Motor de detecção IDS │
│  • /proc/<pid>/{fd,cmd}   │                                     │  • Correlação UDP P2P    │
│  • /proc/net/arp          │                                     │  • Reverse DNS local PTR │
│  • journalctl (SSH/PAM)   │                                     │  • SQLite (WAL)          │
│  • AF_PACKET (opcional*)  │                                     │  • API REST + WebSocket  │
└───────────────────────────┘                                     └────────────┬─────────────┘
                                                                               │
                                                                   HTTP + WS (/ws/dashboard)
                                                                               ▼
                                                                  ┌──────────────────────────┐
                                                                  │  Dashboard Web (React)   │
                                                                  │  http://127.0.0.1:8787   │
                                                                  └──────────────────────────┘
```

- **`crates/artha-common`**: modelos compartilhados, protocolo WebSocket, classificador de IPs/processos/jogos/peers e motor determinístico de correlação e detecção (`DeviceEngine`).
- **`crates/artha-agent`**: agente Linux leve que coleta telemetria em tempo real e degrada graciosamente quando não tem privilégios raw socket.
- **`crates/artha-hub`**: servidor central, histórico em SQLite WAL, reverse-DNS assíncrono local (`libc::getnameinfo`, sem APIs externas) e entrega do dashboard compilado.
- **`web/`**: interface escura estilo SOC com foco em conexões por processo/jogo, inspetor de peers, feed de alertas e gerenciamento de dispositivos.

---

## Como rodar localmente

### 1. Compilar o Dashboard Web e os binários Rust

```bash
cd web && npm install && npm run build
cd ..
cargo build --release
```

### 2. Iniciar Hub + Agente

```bash
./scripts/start.sh --demo-intel --open
```

*(O script `./scripts/run-local.sh` também funciona e delega para `start.sh`.)*

Opções úteis de `./scripts/start.sh`:
- `--demo-intel`: carrega `./config/threat-intel.example.txt` (indicadores seguros de teste RFC 5737 / RFC 2606)
- `--threat-intel <ARQ>`: carrega sua própria lista local de IPs/CIDRs/domínios
- `--open`: abre o Dashboard Web automaticamente no navegador padrão
- `--bind <IP:PORTA>` / `--token <TOKEN>`: expor na LAN/Tailscale com autenticação
- `--no-notify`: desativa popups desktop (`notify-send`)
- `--rebuild`: força recompilação dos binários Rust release e de `web/dist`

Acesse o painel em: **http://127.0.0.1:8787**

> **Sem root / sem `setcap`**, o Artha já funciona imediatamente lendo `/proc/net/{tcp,tcp6,udp,udp6}`, atribuindo processos (incluindo o nome real do `.exe` de jogos via Wine/Proton/Steam), monitorando `/proc/net/arp` e acompanhando falhas de autenticação via `journalctl` (quando disponível para o usuário).

### 3. Ativar Modo Profundo (`CAP_NET_RAW`, recomendado)

Para enxergar **fluxos UDP não-conectados** (essencial para jogos P2P) e detectar **Port Scan SYN/Stealth**, **SYN Flood** e **Flood UDP/ICMP** em nível de pacote sem rodar o agente inteiro como root:

```bash
./scripts/grant-caps.sh
```

Por padrão esse script concede apenas `cap_net_raw=ep`. Para optar pela
aplicação de bans, use `./scripts/grant-caps.sh --enforce`; isso concede
`cap_net_raw,cap_net_admin=ep` e exige configurar `enforcement = "manual"` ou
`"auto"` no agente. O agente eleva apenas `CAP_NET_ADMIN` como ambient
capability para o processo filho `nft` (não usa `cap_setpcap` nem altera
`/usr/bin/nft`). Em uso via `systemd`, você pode conceder as capacidades pela
unit do serviço com `AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN`.
Nenhum comando `nft` é executado no modo `passive`.

Depois reinicie `./scripts/start.sh --demo-intel`.

### Limpeza da tabela nftables

O agente remove a tabela `inet artha` ao sair por `SIGINT` ou `SIGTERM`. Se o
processo terminar por crash ou `SIGKILL`, limpe manualmente:

```bash
./target/release/artha-agent --flush-firewall
# ou
sudo nft delete table inet artha
```

---

## O que é detectado em cada modo

| Recurso / Detecção | Modo padrão (sem privilégios) | Modo profundo (`CAP_NET_RAW`) |
| --- | :---: | :---: |
| Conexões TCP/UDP ativas e portas em escuta por processo | Sim | Sim |
| Extração do nome real do jogo/executável (Wine/Proton/Steam) | Sim | Sim |
| Fluxos UDP P2P não-conectados correlacionados ao jogo | — | **Sim** |
| Contadores reais de bytes/pacotes TX e RX | — | **Sim** |
| Port Scan TCP (muitas conexões `SYN_RECV`) | Parcial | **Sim** (SYN + UDP) |
| Varredura furtiva TCP (NULL / FIN / XMAS) | — | **Sim** |
| SYN Flood | Parcial (`SYN_RECV`) | **Sim** (pacotes/s) |
| UDP / ICMP Flood | — | **Sim** |
| ARP Spoofing (mudança de MAC na LAN; ignora Docker `br-*`/`veth*`) | Sim (`/proc/net/arp`) | **Sim** (ao vivo) |
| Força bruta de autenticação (`sshd`/PAM via `journalctl`) | Sim (se legível) | Sim (se legível) |
| Entrada em porta sensível (SSH, RDP, SMB, Postgres, Redis, etc.) | Sim | Sim |
| Nova porta aberta fora de loopback | Sim | Sim |
| Saída para porta suspeita ou surto de IPs públicos | Sim | Sim |
| DNS anômalo / TLS sem SNI | — | Sim |
| Processo × rede e exfiltração anômala | Sim | Sim |
| Threat intelligence local (IP/CIDR/domínio) | Sim | Sim |

O hub aceita `--threat-intel <PATH>` (ou `ARTHA_THREAT_INTEL`) para carregar
indicadores locais em texto ou JSON. Veja `config/threat-intel.example.txt`;
as fontes Abuse.ch Feodo Tracker, Spamhaus DROP e URLhaus podem ser importadas
manualmente conforme seus formatos publicados. Notificações desktop `notify-send`
para alertas High/Critical podem ser desativadas com `--no-notify`.

---

## Visibilidade de conexões em jogos (P2P vs Servidor Dedicado)

- **Jogos P2P / UDP direto**: quando o jogo abre um socket UDP e troca pacotes diretamente com outros jogadores, o Artha (especialmente no **Modo Profundo**) captura os pacotes `AF_PACKET`, correlaciona a porta local com o processo do jogo e exibe o **IP de cada peer ativo**, reverse-DNS e classificação (`Possível Peer / Residencial` vs `Servidor / Cloud`).
- **Jogos com servidor dedicado ou relay (ex.: Valve SDR, servidores oficiais)**: o tráfego de todos os jogadores passa encapsulado pelo servidor do jogo; portanto, apenas a conexão ativa com o servidor/relay é visível na sua placa de rede.

---

## Conectar outros dispositivos ao Hub

Para aceitar agentes de outros PCs Linux na sua rede local ou Tailscale, **sempre defina um token**:

No servidor (Hub):

```bash
ARTHA_TOKEN="troque-por-um-token-forte" \
  ./target/release/artha-hub --bind 0.0.0.0:8787
```

Em cada dispositivo Linux adicional:

```bash
./target/release/artha-agent \
  --hub-url ws://IP_DO_HUB:8787/ws/agent \
  --token "troque-por-um-token-forte" \
  --device-name "notebook-linux"
```

---

## Configuração, Cloudflare Tunnel e mapa LAN

Use [config/artha.example.toml](config/artha.example.toml) como base para o
`artha.toml` do Hub e de cada agente. O arquivo é buscado no diretório atual
ou indicado por `--config <arquivo>` ou `ARTHA_CONFIG`. As opções explícitas da
linha de comando prevalecem sobre variáveis de ambiente, que prevalecem sobre
o arquivo e os padrões. O script aceita `./scripts/start.sh --config artha.toml`
e passa o caminho aos dois binários.

### Publicar o Hub pelo Cloudflare Tunnel

Mantenha `bind = "127.0.0.1:8787"` e ative `cloudflare_only = true` em `[hub]`.
No túnel, configure o hostname público (por exemplo, `artha.exemplo.com`) com
destino `http://127.0.0.1:8787` e execute o conector `cloudflared` na máquina do
Hub. Navegadores e agentes usam TLS no hostname público. Defina
`hub_url = "wss://artha.exemplo.com/ws/agent"` em `[agent]` e use o mesmo
`ARTHA_TOKEN` no Hub e agentes. [Configuração do Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/get-started/)

O Hub exige `CF-Connecting-IP` e `CF-Ray` de conexões vindas de
`trusted_proxies`. Use somente os IPs ou CIDRs dos conectores sob seu controle.
`cloudflare_bypass_localhost = true` permite acesso direto por loopback.
Para filtrar o domínio de e-mail, proteja o painel e a API com Cloudflare Access,
ative a validação do JWT no `cloudflared` para essas rotas e configure
`cloudflare_access_email_domain`. Mantenha `/ws/agent` acessível ao agente com o
token do Artha, fora da política de login do painel. [Validação do Access no conector](https://developers.cloudflare.com/tunnel/reference/origin-parameters/#access)

### Exposição dos nós e mapa da rede local

O perfil `auto` prioriza IP público, depois LAN, depois overlay Tailscale/CGNAT.
Nos demais casos usa `private`. Use `public` para uma VPS pública, `private`
para um PC doméstico ou `overlay` para um nó acessível por overlay. A coleta e
os alertas desta fase operam em modo passivo.

Na aba **Dispositivos**, o **Mapa Conjunto da Rede Local (LAN)** agrupa hosts por
CIDR reportado pelos agentes, identifica gateways e nós Artha e mostra quem
observou cada IP. MACs divergentes para o mesmo IP, reportados por dois ou mais
nós na mesma sub-rede em até 120 segundos, geram um alerta crítico
`ArpSpoofing` por conflito ativo. A API autenticada `GET /api/lan-map` retorna o
mesmo mapa. O hub combina observações por CIDR, então redes distintas com
endereçamento idêntico aparecem no mesmo grupo.

## Scripts e Testes

| Script | Função |
| --- | --- |
| `./scripts/start.sh` | Inicia `artha-hub` e `artha-agent` (compila se necessário, aguarda `/api/health`, mostra modo `CAP_NET_RAW` ou padrão). |
| `./scripts/run-local.sh` | Atalho retrocompatível que delega para `scripts/start.sh`. |
| `./scripts/grant-caps.sh` | Por padrão aplica `cap_net_raw=ep`. Com `--enforce`, aplica `cap_net_raw,cap_net_admin=ep` para opt-in de nftables; o agente eleva apenas `CAP_NET_ADMIN` como ambient capability para o filho `nft`. Via systemd use `AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN`. O modo passive continua sendo o padrão. |
| `./scripts/test.sh` | Roda os testes oficiais (`cargo test --workspace` + Vitest em `web/`). Aceita `--build`, `--live` e `--all`. |
| `./scripts/test-live.sh` | Dispara cenários seguros de ataque em tempo real (`NewListener`, `SuspiciousProcessNetwork`, `ThreatIntelMatch` e `SuspiciousTls` com `CAP_NET_RAW`). |

Exemplos:

```bash
# Suíte completa automatizada (Rust + Vitest)
./scripts/test.sh

# Testes automatizados + teste de detecção em tempo real isolado
./scripts/test.sh --live

# Tudo (testes + builds release/web + teste ao vivo isolado)
./scripts/test.sh --all

# Testar alertas ao vivo contra um Artha já aberto no navegador
./scripts/test-live.sh --url http://127.0.0.1:8787
```

---

## Contribuição e Segurança

- Guia de contribuição e política de PRs/IA: [CONTRIBUTING.md](CONTRIBUTING.md)
- Política de segurança e divulgação responsável: [SECURITY.md](SECURITY.md)
- Licença: [LICENSE](LICENSE) (MIT)
