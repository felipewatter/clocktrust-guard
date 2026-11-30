# Threat model / modelo de ameaças

## Ativos e objetivos

Confiabilidade de timestamps, autenticação temporalmente sensível, sequência de eventos e disponibilidade. Detectar evidência de fontes não autorizadas, desvio, falta de autenticação, domínios conflitantes, ausência de quorum, ciclos e degradação propagada.

## Fronteiras

Contrato mantido separadamente por equipe autorizada; coleta e hora de avaliação são externas e confiáveis. Snapshot é entrada não confiável sintaticamente, mas a semântica depende da integridade do coletor. Não aceite snapshots de terceiros como prova. Restrinja permissões do workspace e audite mudanças da política. Nunca execute como root.

## Controles e riscos residuais

| Ameaça | Controle | Residual |
|---|---|---|
| Replay/frescor | janela e timestamps explícitos | snapshot falsificado ou relógio do avaliador comprometido |
| Downgrade | NTS ou simétrica conforme contrato | alegação de autenticação falsa; NTS não elimina atraso assimétrico |
| Fontes correlacionadas | domínio independente, um voto | dependência comum não declarada |
| Divergência | intervalos conservadores, quorum | fontes em conluio podem concordar em horário incorreto |
| Loops | grafo selecionado | topologia externa ou não selecionada desconhecida |
| Entrada hostil | limites, tipos, rejeição de duplicatas, sem execução | arquivos locais especiais/dispositivos podem bloquear leitura; use arquivos regulares confiáveis |
| Dados sensíveis | IDs restritos, erros de I/O genéricos, sem rede | identificadores e métricas podem revelar topologia; sanitize relatórios |

Não há verificação de assinatura, integridade persistente, proteção de armazenamento, acesso a chaves ou teste real do protocolo. Não é certificação de segurança. Ameaças ao coletor, ao kernel, à fonte raiz e ao relógio de referência estão fora do escopo.
