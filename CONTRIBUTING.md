# Contribuindo com o Artha

Obrigado por contribuir. Um bom Pull Request permite responder "sim" rapidamente a três perguntas:

1. **Isso acontece de verdade?** (caso de uso ou bug reproduzível)
2. **Queremos resolver assim?** (escopo alinhado antes de codar)
3. **Dá para confiar?** (mudança pequena, testada e explicada)

## Antes de abrir código

- Para qualquer mudança não trivial, abra ou vincule uma **issue** descrevendo o caso de uso real e a abordagem em poucas linhas.
- Procure issues e PRs (abertos e fechados) para evitar duplicatas.
- Mantenha cada PR pequeno e focado em um único assunto. Evite refatorações paralelas, formatação em massa ou novas dependências sem alinhamento prévio.
- Não inclua arquivos de rascunho, planos locais, segredos, bancos `.db`, `artha.toml` ou dados pessoais (IPs/hostnames/caminhos da sua máquina). Em testes, use endereços reservados (RFC 5737 / RFC 2606).

## Testes e verificações obrigatórias

Toda correção ou funcionalidade deve vir com testes que **falham sem a mudança e passam com ela**, exercitando a lógica real sem simular a própria unidade alterada.

Execute localmente antes de abrir o PR:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
./scripts/test.sh --build
bash -n scripts/*.sh
```

Para alterações de detecção em tempo real, execute também `./scripts/test-live.sh --standalone` quando o ambiente permitir. Nunca afirme que um teste passou sem tê-lo executado.

## Descrição do PR e commits

- Preencha o template `.github/pull_request_template.md` sem remover seções:
  - `## Problem`: o que falha ou falta, em qual cenário, e `Closes #<issue>`.
  - `## Fix`: o que mudou e por que está nesse ponto da arquitetura.
  - `## Testing`: comandos executados, resultados reais e o que não foi executado.
- Use commits claros e objetivos com seu próprio nome e e-mail.
- Mantenha a branch atualizada com `main` e acompanhe os checks do CI após enviar.

## Uso de IA

Ferramentas de IA podem ser usadas como apoio, mas a autoria e a responsabilidade técnica são integralmente de quem abre o PR:

- Revise o `git diff` inteiro antes de enviar e saiba explicar cada linha alterada.
- Não envie texto ou código sem revisão e nunca invente saídas de teste.
- Não adicione trailers `Co-Authored-By` ou linhas `"Generated with"` de IA nos commits ou na descrição do PR.
