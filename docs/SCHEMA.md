# Contrato JSON v1

UTF-8, máximo 4 MiB por arquivo. Chaves duplicadas, campos desconhecidos e tipos incorretos são rejeitados. IDs de 1–80 caracteres ASCII: começam alfanuméricos, depois letras, números, `. _ : -`. IDs únicos por inventário. Timestamps UTC completos com segundos, sem frações ou leap second. Inteiros de microssegundos de até 10¹² em valor absoluto, não floats. Idades 0–31.536.000 segundos. Até 256 hosts e 64 fontes por host; política até 16.384 fontes totais. Exemplos completos em `examples/`.

## Política

| Campo | Tipo e semântica |
|---|---|
| `version` | inteiro 1 |
| `max_snapshot_age_s` | idade máxima aceitável |
| `sources` | lista de objetos `id`, `group`, `upstream_host` opcional (ID de host interno ou null) |
| `hosts` | lista de contratos por host |

Cada contrato: `id`, `allowed` (lista de IDs de fontes conhecidas, sem repetição), `require_nts` (booleano), `min_groups` (1–64, não maior que o número de domínios declarados), `max_error_us`, `max_source_uncertainty_us`, `max_age_s`, `max_holdover_s`, `max_stratum` (1–15). Limites inclusivos. `require_nts=false` admite NTS ou autenticação simétrica; nunca aceita `none` ou `unknown`.

## Snapshot

`version`, `observed_at`, `hosts`. Cada host tem `id`, `synchronized` (bool), `leap` (`normal`, `insert`, `delete`, `unsynchronized`, `unknown`), `system_offset_us` (sinal permitido), `root_delay_us`, `root_dispersion_us` (não negativos), `holdover_s` (tempo desde última atualização confiável, definido pelo coletor), `sources`.

Cada amostra tem `id`, `selected`, `reachable` (booleanos), `authentication` (`nts`, `symmetric`, `none`, `unknown`), `leap` (mesma enumeração), `stratum` (0–16; elegível apenas 1 até limite), `offset_us` (estimativa de correção relativa ao host, mesma convenção de sinal em todas as fontes), `delay_us`, `dispersion_us` (não negativos, referentes ao caminho de referência correspondente), `age_s` (idade da medição no instante de coleta). O coletor precisa documentar como derivou cada valor. `selected` significa referência principal, não todas as fontes combinadas pelo daemon.

## Saída

`schema_version`, `observed_at`, `as_of` (ISO UTC com offset), `metrics` por host (`clock_error_us`, `eligible_groups`, `quorum_regions_us`, `selected`), `findings` ordenados por `(rule,host,source)`. Um achado tem `rule`, `severity`, `host`, `source`, `message`. `source` pode conter ID de domínio/host em regras topológicas. `compare` acrescenta `regression` com `new`, `persistent`, `resolved`; alterações de valor dentro da mesma regra permanecem persistentes. SARIF não contém métricas ou comparação; mantém achados e IDs lógicos.
