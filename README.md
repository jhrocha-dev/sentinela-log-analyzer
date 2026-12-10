# Sentinela — Analisador de logs de autenticação

CLI defensiva em Python para analisar eventos de autenticação e produzir evidências revisáveis. As regras são heurísticas: alertas indicam sinais para investigação, não confirmam invasões nem conformidade com controles.

Requer Python 3.10+, sem bibliotecas externas. No PowerShell, nesta pasta:

```powershell
python -m pip install .
sentinela --input sample_auth_events.jsonl
```

Também é possível executar diretamente sem instalar:

```powershell
python sentinela.py --input sample_auth_events.jsonl
```

Exportar CSV (gera também `alertas.csv.sha256`):

```powershell
python sentinela.py --input sample_auth_events.jsonl --format csv --output alertas.csv
```

Limiares podem ser ajustados na linha de comando:

```powershell
python sentinela.py --input sample_auth_events.jsonl `
  --window-minutes 10 --failure-threshold 5 --spray-threshold 5 `
  --success-after-failures-threshold 3 --mfa-failure-threshold 5 `
  --mfa-fatigue-threshold 3 --distributed-threshold 5 `
  --future-tolerance-minutes 5 --max-bytes 209715200
```

Use `python sentinela.py --help` para ver todas as opções e seus limites.

## Testes e verificação

```powershell
python -m unittest -v
```

A suíte inclui um teste de fuzz (entradas aleatórias com semente fixa) que garante que o programa termina sempre com código 0 ou 2, nunca com traceback. Para checagem estática:

```powershell
python -m pip install ".[dev]"
python -m mypy
python -m ruff check .
```

A pipeline em `.github/workflows/tests.yml` roda testes, mypy e ruff no Python 3.10 a 3.13, em Linux e Windows.

## Regras

| Regra | Severidade base | Detecção |
|---|---|---|
| `AUTH-001` | média | Falhas de login para a mesma conta, origem e sistema no limiar ou acima dele, na janela. |
| `AUTH-002` | alta | Tentativas de uma origem contra várias contas do mesmo sistema na janela (possível password spraying). |
| `AUTH-003` | alta | Login bem-sucedido após o número configurado de falhas recentes da mesma conta, origem e sistema. |
| `AUTH-004` | média/alta | Tentativa (média) ou sucesso (alta) de login em conta marcada como desativada. |
| `AUTH-005` | média | Falhas de MFA para a mesma conta, origem e sistema no limiar ou acima dele, na janela. |
| `AUTH-006` | alta | Login bem-sucedido de conta privilegiada (`privileged: true`) sem MFA (`mfa: false`). |
| `AUTH-007` | alta | MFA aprovado após várias recusas da mesma conta e sistema, de qualquer origem (possível fadiga de MFA). |
| `AUTH-008` | alta | Login bem-sucedido a partir de uma origem que acabou de falhar contra várias contas (spraying que deu certo). |
| `AUTH-009` | alta | Falhas contra a mesma conta e sistema vindas de várias origens (força bruta distribuída). |
| `AUTH-010` | média | Eventos com horário no futuro em relação à análise (relógio dessincronizado ou log adulterado). |
| `AUTH-011` | média | Campos de texto com caracteres de controle ou Unicode invisível (possível injeção em log ou evasão). |

Nas regras `AUTH-001` a `AUTH-005` e `AUTH-007` a `AUTH-009`, se algum evento da evidência for de conta privilegiada, a severidade sobe um nível (média → alta → crítica) e o alerta traz `privileged_involved: true`.

Nas regras de limiar (`AUTH-001`, `AUTH-002`, `AUTH-005` e `AUTH-009`), um evento pertence a no máximo um episódio: eventos que já sustentaram um alerta não são reaproveitados no episódio seguinte.

Contas são agrupadas pela forma normalizada (`username_normalized`): Unicode NFKC, sem caracteres invisíveis, sem espaços nas pontas e sem diferença de maiúsculas. Assim, `Ana`, ` ana` e `ａｎａ` contam como a mesma conta e não escapam das regras. O valor original continua na evidência.

## Relatório

O relatório JSON inclui versão do esquema e das regras, limiares, horário da análise, SHA-256 e tamanho do arquivo de entrada, limitações declaradas e os eventos que sustentam cada alerta. Para regras de limiar, o alerta traz os horários de início e fim do episódio completo, os horários da janela móvel de pico e a contagem atingida nessa janela; a lista `evidence` contém os eventos de todo o episódio. Cada evidência registra o número da linha e o ID do evento (ou um ID derivado da linha), o timestamp original e o timestamp normalizado em UTC. O CSV contém uma linha `metadata` com metadados em JSON e uma linha `alert` por alerta, com as respectivas evidências. Se nenhum alerta for encontrado, a linha de metadados continua presente.

Proteções na saída:

- **Gravação atômica**: o relatório é gravado em arquivo temporário e só então substitui o destino; uma falha no meio não deixa relatório parcial.
- **Sem sobrescrita acidental**: se o arquivo de saída já existir, é preciso passar `--force`. A saída nunca pode ser o arquivo de entrada nem a chave.
- **Hash do relatório**: com `--output`, é gravado `<arquivo>.sha256` no formato do `sha256sum`, para verificar depois se o relatório foi alterado.
- **Caracteres perigosos escapados**: caracteres de controle, sequências ANSI, inversão de texto (U+202E) e caracteres invisíveis aparecem como `\uXXXX`. No JSON isso é equivalente ao valor original; no CSV e no terminal impede que o texto exibido engane quem lê.
- **Fórmulas neutralizadas no CSV**: células que começariam com `=`, `+`, `-` ou `@` recebem um `'` na frente.

### Pseudonimização (LGPD)

Para compartilhar um relatório sem expor dados pessoais, gere uma chave secreta e passe o arquivo:

```powershell
python -c "import pathlib, secrets; pathlib.Path('chave.key').write_text(secrets.token_hex(32))"
python sentinela.py --input eventos.jsonl --pseudonymize-key-file chave.key --output relatorio.json
```

Conta, IP e dispositivo viram identificadores HMAC-SHA256 (`user-…`, `ip-…`, `device-…`). A mesma chave sempre gera o mesmo identificador, então as correlações e os alertas continuam funcionando. Guarde a chave com o mesmo cuidado de uma senha: quem tem a chave consegue testar se um valor conhecido corresponde a um identificador. A chave é lida de arquivo, e não da linha de comando, para não ficar no histórico do terminal.

### Códigos de saída

| Código | Significado |
|---|---|
| `0` | Análise concluída (com ou sem alertas). |
| `2` | Entrada ou parâmetro inválido; a mensagem indica a linha com problema. |
| `3` | Erro inesperado; nenhum relatório é gravado e nenhum traceback é exibido. |
| `130` | Interrompido pelo usuário (Ctrl+C). |

## Formato de entrada

Uma linha JSON por evento, com os campos obrigatórios:

```json
{"timestamp":"2026-10-27T09:00:00-03:00","source_ip":"203.0.113.1","username":"ana","event":"login_failed"}
```

`event` aceita `login_failed`, `login_success`, `mfa_failed` ou `mfa_success`. `source_ip` precisa ser um endereço IPv4 ou IPv6 válido. Campos opcionais: `event_id`, `system`, `auth_method`, `mfa` (booleano), `device`, `account_status` (`active`, `disabled` ou `unknown`) e `privileged` (booleano). As regras agrupam eventos por sistema, IP e conta conforme aplicável; quando `system` não é informado, os eventos ficam no grupo de sistema desconhecido. Linhas em branco e linhas iniciadas por `#` são ignoradas. O arquivo deve estar em UTF-8.

`timestamp` precisa ter data, hora e fuso horário, entre 1970 e 9998. Formatos aceitos, iguais em qualquer versão do Python:

- `2026-10-27T09:00:00Z` ou `2026-10-27T06:00:00-03:00` (também `-0300`);
- separador `T`, `t` ou espaço; segundos opcionais (`2026-10-27T09:00Z`);
- fração de segundo com até 9 dígitos, separada por `.` ou `,` (é truncada em microssegundos).

Limites de segurança contra arquivos malformados ou hostis:

- O arquivo inteiro tem limite de 200 MiB por padrão (`--max-bytes`), e cada linha, de 65.536 caracteres.
- JSON aninhado demais, números gigantes, `NaN`/`Infinity`, chaves duplicadas e texto Unicode inválido são rejeitados com mensagem indicando a linha.

Dados sensíveis são rejeitados, inclusive em objetos aninhados:

- **Pelo nome do campo**: nomes que indiquem senha, token, cookie, credencial ou chave de API/privada.
- **Pelo valor**: textos que parecem JWT, chave privada PEM, chave AWS, token do GitHub, `Bearer …` ou `senha=…`.

A mensagem de erro nunca repete o valor sensível. O formato antigo, só com os quatro campos obrigatórios, continua válido.

`account_status` e `privileged` só são úteis se vierem de uma fonte confiável. A ferramenta não infere comportamento incomum de dispositivos ou contas sem baseline. Avalie falsos positivos e adapte os limiares ao ambiente antes de usar em triagem. Um hash ajuda a detectar mudanças no arquivo, mas não prova sua origem nem autenticidade.

## Relação com a ISO/IEC 27001:2022

A ferramenta pode **apoiar** a operação de alguns controles do Anexo A, mas não demonstra conformidade sozinha. Um mapeamento formal depende do escopo, da declaração de aplicabilidade e dos processos da organização.

| Controle | Como a ferramenta apoia |
|---|---|
| A.5.25 Avaliação e decisão sobre eventos de segurança | Classifica eventos de autenticação em alertas com severidade e evidência. |
| A.5.28 Coleta de evidências | SHA-256 da entrada e do relatório, evidência por linha do arquivo, versão das regras e gravação atômica. |
| A.5.34 Privacidade e proteção de dados pessoais | Pseudonimização por HMAC e rejeição de segredos nos logs. |
| A.8.5 Autenticação segura | Regras de força bruta, spraying, fadiga de MFA e conta privilegiada sem MFA. |
| A.8.15 Registro de eventos (logging) | Valida a estrutura dos logs e detecta tentativas de injeção (`AUTH-011`). |
| A.8.16 Atividades de monitoramento | Regras `AUTH-001` a `AUTH-011` com limiares configuráveis. |
| A.8.17 Sincronização de relógios | Normaliza tudo para UTC e sinaliza eventos no futuro (`AUTH-010`). |

O mesmo cuidado vale para CIS e NIST: revise o mapeamento antes de citá-lo em auditoria.

Use dados fictícios ou sanitizados. Consulte também as recomendações de logging da OWASP: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
