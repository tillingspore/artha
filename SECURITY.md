# Política de Segurança

## Reportando vulnerabilidades

Não abra issues públicas para vulnerabilidades de segurança, bypass de autenticação ou falhas que permitam acesso indevido ao Hub ou aos agentes.

Reporte de forma privada por meio de **GitHub Security Advisories** neste repositório (`Security` -> `Report a vulnerability`), incluindo:

- Versão ou commit afetado.
- Passos ou prova de conceito mínima para reproduzir o problema.
- Impacto esperado e, se houver, sugestão de mitigação.

## Versões suportadas

| Versão | Suporte a correções de segurança |
| --- | --- |
| `0.1.x` / `main` | Sim |

## Modelo de segurança e endurecimento recomendado

O Artha é **passivo por padrão** (`enforcement = "passive"`): ele coleta telemetria e gera alertas sem alterar regras de firewall automaticamente.

Ao implantar fora de loopback:

- **Sempre defina `ARTHA_TOKEN`** (via variável de ambiente, nunca comitado no repositório) no Hub e em todos os agentes.
- Mantenha o Hub escutando em `bind = "127.0.0.1:8787"` atrás do **Cloudflare Tunnel** com `cloudflare_only = true` e `trusted_proxies` restrito aos conectores sob seu controle.
- Valide **Cloudflare Access** no painel e na API (`cloudflare_access_email_domain`) antes de expor o serviço pela internet, mantendo `/ws/agent` protegido pelo `ARTHA_TOKEN`.
- No agente Linux, use `./scripts/grant-caps.sh` para aplicar apenas `cap_net_raw=ep` quando precisar de captura `AF_PACKET`. Não execute o agente como root e não conceda `cap_net_admin` sem necessidade explícita.
- Não exponha arquivos `artha.toml`, bancos SQLite (`*.db`) ou logs com endereços internos em repositórios públicos.
