# ClockTrust Guard

**Auditoria offline de confiança temporal, NTP/NTS e regressões de sincronização para infraestrutura crítica.**

[![CI](https://github.com/felipewatter/clocktrust-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/felipewatter/clocktrust-guard/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/felipewatter/clocktrust-guard)](https://github.com/felipewatter/clocktrust-guard/releases)
[![Python](https://img.shields.io/badge/Python-3.11%2B-blue)](pyproject.toml)
[![MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

[English](README.en.md) · [Arquitetura](docs/ARCHITECTURE.md) · [Contrato JSON](docs/SCHEMA.md) · [Regras](docs/RULES.md) · [Modelo de ameaças](docs/THREAT_MODEL.md) · [Runbook](docs/OPERATIONS.md)

Autor: [Felipe Silva](https://github.com/felipewatter) · Versão 1.0.0

## 1. O problema

Um desvio de relógio pode prejudicar Kerberos, TLS, JWT, logs, auditoria forense e ordenação de eventos distribuídos. Verificar apenas se o daemon NTP está ativo não demonstra que suas fontes são independentes, autenticadas, atuais e coerentes. ClockTrust Guard transforma um inventário de observações normalizadas e um contrato independente de segurança em evidência operacional reproduzível.

**Limite essencial:** é um analisador offline de evidência declarativa. Não captura tráfego, não fala NTP/NTS, não verifica MACs ou certificados, não ajusta o relógio, não executa chronyc e não certifica UTC. A autenticação indicada no snapshot é uma alegação do coletor, não uma prova criptográfica. Um resultado sem achados significa apenas conformidade com os dados e política fornecidos.

## 2. Funcionalidades

| Controle | Implementação |
|---|---|
| NTS e autenticação | Contrato por host; modo alternativo admite autenticação simétrica, nunca fontes sem autenticação |
| Inventário | Hosts obrigatórios, fontes permitidas e identificação de fonte selecionada inesperada |
| Limite de erro | `abs(system_offset_us) + ceil(root_delay_us/2) + root_dispersion_us` |
| Frescor | Tempo de avaliação explícito; idade do snapshot, amostras e holdover |
| Quorum | Intervalos fechados em microssegundos, um voto por domínio de falha; domínios conflitantes excluídos |
| Topologia | Ciclos de dependência selecionada e propagação de riscos a consumidores |
| Drift | Achados novos, persistentes e resolvidos, com identidade estável |
| DevSecOps | 22 regras, JSON/SARIF 2.1.0, códigos de saída, matriz CI e release condicionado aos testes |
| Superfície reduzida | Sem dependências de runtime, sem rede, sem subprocessos no analisador, entrada JSON limitada e estrita |

## 3. Instalação

Python 3.11 ou superior. Em um ambiente virtual:

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# PowerShell: .venv\Scripts\Activate.ps1
python -m pip install .
clocktrust --version
```

Alternativamente use `PYTHONPATH=src python -m clocktrust` em Linux/macOS, ou configure `$env:PYTHONPATH='src'` no PowerShell. Nenhuma dependência externa é necessária para executar a CLI; a instalação por código-fonte requer o backend setuptools.

## 4. Demonstração reproduzível

Os exemplos são sintéticos e não devem ser confundidos com dados de produção. Use o tempo explícito fornecido no exemplo, não o relógio atual.

```bash
clocktrust audit --policy examples/policy.json --snapshot examples/healthy.json --as-of 2026-01-01T12:00:00Z
clocktrust audit --policy examples/policy.json --snapshot examples/regression.json --as-of 2026-01-01T12:01:00Z --format sarif --output report.sarif
clocktrust compare --policy examples/policy.json --baseline examples/healthy.json --baseline-as-of 2026-01-01T12:00:00Z --snapshot examples/regression.json --as-of 2026-01-01T12:01:00Z --new-only
```

O primeiro comando retorna 0 e uma lista vazia de achados; os outros dois retornam 1 com o limiar padrão. O cenário adverso perde autenticação NTS na fonte selecionada, introduz divergência entre fontes e amplia a estimativa de erro. O risco se propaga ao consumidor do servidor interno. `--output` cria um arquivo novo, sem sobrescrever um arquivo existente. Sem essa opção, o relatório vai para stdout.

## 5. Como funciona

```mermaid
flowchart LR
 P[Contrato controlado pela segurança] --> V[Validação estrita]
 S[Snapshot normalizado] --> V
 T[Tempo de avaliação confiável] --> V
 V --> H[Saúde, frescor e autenticação]
 H --> Q[Quorum de intervalos por domínio]
 H --> G[Grafo de dependências selecionadas]
 Q --> R[Achados e métricas]
 G --> R
 R --> D[Comparação com baseline]
 D --> C[Gate CI / JSON]
 R --> A[SARIF]
```

Para cada fonte elegível, calculamos `u = ceil(delay_us/2) + dispersion_us` e `[offset_us-u, offset_us+u]`. Fontes do mesmo domínio precisam ter interseção; seu domínio vota uma única vez. O algoritmo testa extremos e segmentos entre extremos, sem aritmética de ponto flutuante para os intervalos. Quorum ausente, incompatível ou ambíguo gera achados distintos. Uma região de consenso é uma evidência de coerência, não uma garantia de exatidão do UTC. O grafo considera apenas as dependências de fontes selecionadas modeladas no contrato.

## 6. CLI e automação

| Opção | Semântica |
|---|---|
| `audit` | Avalia snapshot corrente |
| `compare` | Avalia baseline e corrente com a mesma política |
| `--as-of` | UTC explícito no formato `YYYY-MM-DDTHH:MM:SSZ` |
| `--baseline-as-of` | Tempo histórico explícito; baseline precisa ser fresco |
| `--new-only` | Gate somente para achados novos; frescor corrente continua no gate |
| `--fail-on` | `info`, `low`, `medium`, `high` (padrão), `critical` ou `none` |
| `--format` | JSON; SARIF para audit |
| `--output` | Arquivo novo; se já existir, erro |

Códigos de saída: **0** sem achados no limiar (ou `none`); **1** gate reprovado; **2** entrada inválida, uso incorreto ou falha de I/O. Use `--fail-on high` em produção, não `none`. O modo `--new-only` não substitui uma auditoria completa periódica. SARIF usa localizações lógicas; integrações que exigem caminhos físicos podem não aceitar esse relatório.

## 7. Segurança e governança

- Política e snapshots devem ter proveniência confiável, ser sanitizados e ficar separados. Restrinja alteração da política com revisão independente; não aceite o contrato do autor da mudança sem controle.
- Colete de forma autorizada, normalize unidades e convenção de sinal, confira autenticação efetiva e relógio de avaliação independente. Ver [runbook](docs/OPERATIONS.md).
- Domínios de falha são declarados pelo administrador; IPs distintos não garantem independência. O modelo não detecta dependências externas desconhecidas ou falhas comuns não declaradas.
- Evidências contêm IDs operacionais. Não publique nomes de hosts reais. Não há assinatura, anti-replay persistente nem coleta automática; use controles externos para autenticidade e retenção.
- Não é ferramenta de exploração ou teste de penetração. Não substitui o daemon, monitoramento de rede nem validação real da configuração.

## 8. Testes e CI/CD

```bash
python -m pip install .
python -m unittest discover -s tests -v
python -m compileall -q src tests scripts
python scripts/package.py --out dist
```

A CI executa testes unitários, casos negativos, CLI em subprocesso, cenários sintéticos, propriedades matemáticas com semente fixa e grafos exaustivos de três nós em Linux, Windows e macOS, Python 3.11–3.13. Também testa o wheel instalado. O job de release tem `contents: write` apenas nele, depende da matriz inteira e roda em push para `main`. Publica ZIP determinístico e SHA-256, verifica a tag se já houver release e não sobrescreve versões. A configuração não é evidência de execução: consulte o resultado real em Actions.

## 9. Estrutura

```text
src/clocktrust/     modelo, validação, motor, CLI e SARIF
tests/              testes unitários, adversariais e integração
examples/           política e snapshots sintéticos
docs/               arquitetura, contrato, regras, ameaças, operação
scripts/            empacotamento determinístico
.github/workflows/  testes e publicação condicionada
```

## 10. Referências e contribuição

- [RFC 5905 — NTPv4](https://www.rfc-editor.org/info/rfc5905/)
- [RFC 8915 — Network Time Security](https://www.rfc-editor.org/info/rfc8915/)
- [Chronyc: tracking, sources e autenticação](https://chrony-project.org/doc/latest/chronyc.html)
- [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

Contribuições: [CONTRIBUTING.md](CONTRIBUTING.md). Vulnerabilidades: [SECURITY.md](SECURITY.md). Histórico: [CHANGELOG.md](CHANGELOG.md). Licença [MIT](LICENSE).
