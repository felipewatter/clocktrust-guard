# Catálogo de 22 regras

Severidade é fixa no motor; o operador configura o limiar do gate. CT011 também representa autenticação simétrica ausente quando NTS não é obrigatório. CT021 usa o ID do domínio no campo source.

| ID | Severity | Condition |
|---|---|---|
| CT001 | critical | Snapshot is from the future |
| CT002 | high | Snapshot is stale |
| CT003 | critical | Required host missing |
| CT004 | high | Unmanaged host |
| CT005 | critical | Host not synchronized |
| CT006 | high | Host clock error bound exceeds policy |
| CT007 | high | Holdover exceeds policy |
| CT008 | critical | Unexpected or unknown selected source |
| CT009 | high | Unexpected configured/observed source |
| CT010 | critical | Selected source violates health/auth policy |
| CT011 | high | Source authentication does not satisfy policy |
| CT012 | medium | Source unhealthy or stale |
| CT013 | critical | Selected source count is not exactly one |
| CT014 | critical | Independent eligible source quorum unavailable |
| CT015 | critical | No common quorum interval |
| CT016 | high | Multiple disjoint quorum intervals |
| CT017 | critical | Selected source disagrees with unique quorum interval |
| CT018 | critical | Selected time dependency cycle |
| CT019 | critical | Selected upstream host missing or unhealthy |
| CT020 | high | Selected source leap status disagrees with host |
| CT021 | high | One failure domain has conflicting source intervals |
| CT022 | critical | Selected upstream host has unresolved trust risk |
