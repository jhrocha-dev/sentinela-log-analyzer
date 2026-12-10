# Sentinela — Analisador de logs de autenticação

CLI defensiva em Python para analisar eventos de autenticação e produzir evidências revisáveis. As regras são heurísticas: alertas indicam sinais para investigação, não confirmam invasões nem conformidade com controles.

Requer Python 3.10+, sem bibliotecas externas. No PowerShell, nesta pasta:

```powershell
python -m pip install .
sentinela --input sample_auth_events.jsonl
```

Também é possível executar sem instalar:

```powershell
python -m sentinela --input sample_auth_events.jsonl
```

Exportar CSV (gera também `alertas.csv.sha256`):

```powershell
python -m sentinela --input sample_auth_events.jsonl --format csv --output alertas.csv
```

Use `python -m sentinela --help` para ver todas as opções e seus limites.

## Logs reais

Além do JSON Lines próprio da ferramenta, `--input-format` aceita três fontes comuns. Linhas que não são de autenticação são ignoradas, e registros de autenticação malformados são pulados; as duas contagens aparecem em `metadata.input` do relatório.

**Linux (SSH)** — `/var/log/auth.log`, `/var/log/secure` ou `journalctl -u ssh -o short-iso`:

```powershell
python -m sentinela --input auth.log --input-format linux-auth
```

Linhas no formato clássico `Oct 27 09:00:01` não têm ano nem fuso. Nesse caso informe os dois, para a ferramenta não adivinhar o horário:

```powershell
python -m sentinela --input auth.log --input-format linux-auth --syslog-year 2026 --syslog-utc-offset -03:00
```

Mensagens agrupadas pelo rsyslog (`message repeated 5 times: [...]`) contam como 5 eventos.

**Windows (eventos 4624 e 4625 do log Security)** — exporte em XML, como administrador:

```powershell
wevtutil qe Security /q:"*[System[(EventID=4624 or EventID=4625)]]" /f:xml > security.xml
python -m sentinela --input security.xml --input-format windows-xml
```

Contas de máquina (`PC$`), logons de serviço e eventos sem IP de origem são ignorados. O código `0xC0000072` vira `account_status: disabled` (regra `AUTH-004`), e um token elevado vira `privileged: true`. XML com `DOCTYPE`/`ENTITY` é recusado, por proteção contra expansão de entidades.

**Microsoft Entra ID (Azure AD)** — logs de entrada baixados em JSON no portal, ou a resposta da Graph API (`/auditLogs/signIns`):

```powershell
python -m sentinela --input signins.json --input-format entra-json
```

O código `500121` vira falha de MFA, `50057` vira conta desativada, e as interrupções que só pedem mais uma etapa (`50074`, `50076` etc.) são ignoradas.

Arquivos redirecionados com `>` no Windows PowerShell 5.1 saem em UTF-16; a ferramenta reconhece esse formato automaticamente.

## Configuração e exceções

Limiares e exceções aprovadas podem ficar num arquivo JSON versionado junto com o processo da equipe. Veja [config.example.json](config.example.json):

```powershell
python -m sentinela --input eventos.jsonl --config config.json
```

Precedência: opção na linha de comando > arquivo de configuração > padrão.

Cada exceção (`suppressions`) exige `id`, uma justificativa em `reason` e pelo menos um critério: `source_networks`, `usernames` ou `systems`. Opcionalmente, aceita `rules` (as regras afetadas) e `expires` (data de validade, `AAAA-MM-DD`). Regras de funcionamento:

- **Casamento completo**: o alerta só é suprimido se **todos** os eventos da evidência casarem com **todos** os critérios. Uma exceção para um scanner não esconde um ataque real que se misture à mesma janela.
- **Nada some**: alertas suprimidos vão para `suppressed_alerts` no JSON (`suppressed_alert` no CSV), com o `id` da exceção. O relatório também lista cada exceção e quantos alertas ela suprimiu.
- **Validade**: exceções vencidas são ignoradas, e o relatório avisa.
- **Integridade**: `AUTH-010` e `AUTH-011` verificam a integridade do próprio log e não podem ser suprimidas.
- **Rastreabilidade**: o SHA-256 do arquivo de configuração fica registrado em `metadata.config`, para comprovar qual configuração gerou o relatório.

Campos desconhecidos ou valores fora dos limites são rejeitados, para que um erro de digitação não mude silenciosamente o comportamento.

## Automação

Com `--fail-on`, a ferramenta sai com código `1` quando houver algum alerta (não suprimido) da severidade indicada ou acima. O relatório é gravado mesmo assim. Útil em tarefas agendadas e pipelines:

```powershell
python -m sentinela --input eventos.jsonl --output relatorio.json --force --fail-on high
if ($LASTEXITCODE -eq 1) { Write-Warning "Há alertas de severidade alta ou crítica." }
```

| Código | Significado |
|---|---|
| `0` | Análise concluída (sem alertas na severidade de `--fail-on`, se informado). |
| `1` | Há alertas na severidade de `--fail-on` ou acima. |
| `2` | Entrada, configuração ou parâmetro inválido; a mensagem indica o problema. |
| `3` | Erro inesperado; nenhum relatório é gravado e nenhum traceback é exibido. |
| `130` | Interrompido pelo usuário (Ctrl+C). |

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

### Como contas e origens são agrupadas

Os agrupamentos são feitos para que variações simples não escondam um ataque:

- **Contas**: usam a forma normalizada (`username_normalized`): Unicode NFKC, sem caracteres invisíveis, sem espaços nas pontas e sem diferença de maiúsculas. `Ana`, ` ana` e `ａｎａ` são a mesma conta.
- **IPv4 escrito como IPv6**: `::ffff:203.0.113.1` é tratado como `203.0.113.1`.
- **IPv6**: agrupado pela rede `/64` (campo `source_group`), porque quem controla uma `/64` pode trocar de endereço a cada tentativa. Ajuste com `--ipv6-prefix` (`128` = endereço exato).

Os valores originais continuam na evidência.

## Relatório

O relatório JSON inclui versão do esquema e das regras, limiares, horário da análise, SHA-256 e tamanho do arquivo de entrada, estatísticas de leitura, configuração usada, exceções, limitações declaradas e os eventos que sustentam cada alerta. Para regras de limiar, o alerta traz os horários de início e fim do episódio completo, os horários da janela móvel de pico e a contagem atingida nessa janela. Cada evidência registra o número da linha e o ID do evento (ou um ID derivado da linha), o timestamp original e o timestamp normalizado em UTC. O CSV contém uma linha `metadata`, uma linha `alert` por alerta e uma linha `suppressed_alert` por alerta suprimido.

**Evidências grandes**: um ataque com milhares de tentativas geraria um relatório enorme. Por padrão, cada alerta guarda até 200 evidências (as primeiras e as últimas), com `evidence_total` (quantidade real), `evidence_truncated` e `evidence_sha256`. O hash é calculado sobre a lista **completa**, então é possível provar depois que a evidência cortada é a mesma do arquivo original. Ajuste com `--max-evidence` (`0` = todas).

Proteções na saída:

- **Gravação atômica**: o relatório é gravado em arquivo temporário e só então substitui o destino; uma falha no meio não deixa relatório parcial.
- **Sem sobrescrita acidental**: se o arquivo de saída já existir, é preciso passar `--force`. A saída nunca pode ser a entrada, a chave nem a configuração.
- **Hash do relatório**: com `--output`, é gravado `<arquivo>.sha256` no formato do `sha256sum`.
- **Caracteres perigosos escapados**: caracteres de controle, sequências ANSI, inversão de texto (U+202E) e caracteres invisíveis aparecem como `\uXXXX`. No JSON isso é equivalente ao valor original; no CSV e no terminal impede que o texto exibido engane quem lê.
- **Fórmulas neutralizadas no CSV**: células que começariam com `=`, `+`, `-` ou `@` recebem um `'` na frente.

### Pseudonimização (LGPD)

Para compartilhar um relatório sem expor dados pessoais, gere uma chave secreta e passe o arquivo:

```powershell
python -c "import pathlib, secrets; pathlib.Path('chave.key').write_text(secrets.token_hex(32))"
python -m sentinela --input eventos.jsonl --pseudonymize-key-file chave.key --output relatorio.json
```

Conta, IP, rede IPv6 e dispositivo viram identificadores HMAC-SHA256 (`user-…`, `ip-…`, `net-…`, `device-…`). A mesma chave sempre gera o mesmo identificador, então correlações, alertas e exceções da configuração continuam funcionando. Guarde a chave com o mesmo cuidado de uma senha: quem tem a chave consegue testar se um valor conhecido corresponde a um identificador. A chave é lida de arquivo, e não da linha de comando, para não ficar no histórico do terminal.

## Formato JSON Lines

Uma linha JSON por evento, com os campos obrigatórios:

```json
{"timestamp":"2026-10-27T09:00:00-03:00","source_ip":"203.0.113.1","username":"ana","event":"login_failed"}
```

`event` aceita `login_failed`, `login_success`, `mfa_failed` ou `mfa_success`. `source_ip` precisa ser um endereço IPv4 ou IPv6 válido. Campos opcionais: `event_id`, `system`, `auth_method`, `mfa` (booleano), `device`, `account_status` (`active`, `disabled` ou `unknown`) e `privileged` (booleano). Quando `system` não é informado, os eventos ficam no grupo de sistema desconhecido. Linhas em branco e linhas iniciadas por `#` são ignoradas. O arquivo deve estar em UTF-8 (ou UTF-16 com BOM).

`timestamp` precisa ter data, hora e fuso horário, entre 1970 e 9998. Formatos aceitos, iguais em qualquer versão do Python:

- `2026-10-27T09:00:00Z` ou `2026-10-27T06:00:00-03:00` (também `-0300`);
- separador `T`, `t` ou espaço; segundos opcionais (`2026-10-27T09:00Z`);
- fração de segundo com até 9 dígitos, separada por `.` ou `,` (é truncada em microssegundos).

Limites de segurança contra arquivos malformados ou hostis:

- O arquivo inteiro tem limite de 200 MiB por padrão (`--max-bytes`); cada linha, de 65.536 caracteres; e a entrada toda, de 5 milhões de eventos.
- JSON aninhado demais, números gigantes, `NaN`/`Infinity`, chaves duplicadas e texto Unicode inválido são rejeitados com mensagem indicando a linha.

Dados sensíveis são rejeitados, inclusive em objetos aninhados:

- **Pelo nome do campo**: nomes que indiquem senha, token, cookie, credencial ou chave de API/privada.
- **Pelo valor**: textos que parecem JWT, chave privada PEM, chave AWS, token do GitHub, `Bearer …` ou `senha=…`.

A mensagem de erro nunca repete o valor sensível.

`account_status` e `privileged` só são úteis se vierem de uma fonte confiável. A ferramenta não infere comportamento incomum de dispositivos ou contas sem baseline. Avalie falsos positivos e adapte os limiares e as exceções ao ambiente antes de usar em triagem. Um hash ajuda a detectar mudanças no arquivo, mas não prova sua origem nem autenticidade.

## Uso como biblioteca

```python
from pathlib import Path

from sentinela import analyze, parse_input

resultado = parse_input(Path("auth.log").read_bytes(), "linux-auth")
relatorio = analyze(resultado["events"])
for alerta in relatorio["alerts"]:
    print(alerta["rule"], alerta["severity"], alerta["description"])
```

## Testes e verificação

```powershell
python -m unittest -v
```

A suíte inclui testes de fuzz (entradas aleatórias com semente fixa, para os quatro formatos de entrada), que garantem que o programa termina sempre com erro tratado, nunca com traceback. Para checagem estática:

```powershell
python -m pip install ".[dev]"
python -m mypy
python -m ruff check .
```

A pipeline em `.github/workflows/tests.yml` roda testes, mypy e ruff no Python 3.10 a 3.13, em Linux e Windows.

### Estrutura do código

| Módulo | Responsabilidade |
|---|---|
| `sentinela/models.py` | Tipos, constantes, limites e catálogo de regras. |
| `sentinela/text.py` | Decodificação, JSON estrito, Unicode e detecção de segredos. |
| `sentinela/converters.py` | Conversão de logs Linux, Windows e Entra ID. |
| `sentinela/parsing.py` | Validação de eventos, timestamps e endereços IP. |
| `sentinela/config.py` | Arquivo de configuração e exceções. |
| `sentinela/rules.py` | Regras de detecção. |
| `sentinela/privacy.py` | Pseudonimização. |
| `sentinela/output.py` | Relatórios JSON/CSV e gravação atômica. |
| `sentinela/cli.py` | Linha de comando. |

## Relação com a ISO/IEC 27001:2022

A ferramenta pode **apoiar** a operação de alguns controles do Anexo A, mas não demonstra conformidade sozinha. Um mapeamento formal depende do escopo, da declaração de aplicabilidade e dos processos da organização.

| Controle | Como a ferramenta apoia |
|---|---|
| A.5.25 Avaliação e decisão sobre eventos de segurança | Classifica eventos de autenticação em alertas com severidade e evidência; exceções exigem justificativa e validade. |
| A.5.28 Coleta de evidências | SHA-256 da entrada, da configuração, do relatório e de cada conjunto de evidências; evidência por linha do arquivo; versão das regras; gravação atômica. |
| A.5.34 Privacidade e proteção de dados pessoais | Pseudonimização por HMAC e rejeição de segredos nos logs. |
| A.8.5 Autenticação segura | Regras de força bruta, spraying, fadiga de MFA e conta privilegiada sem MFA. |
| A.8.15 Registro de eventos (logging) | Lê logs reais de Linux, Windows e Entra ID; valida a estrutura e detecta tentativas de injeção (`AUTH-011`). |
| A.8.16 Atividades de monitoramento | Regras `AUTH-001` a `AUTH-011`, limiares configuráveis e `--fail-on` para execução agendada. |
| A.8.17 Sincronização de relógios | Normaliza tudo para UTC e sinaliza eventos no futuro (`AUTH-010`). |

O mesmo cuidado vale para CIS e NIST: revise o mapeamento antes de citá-lo em auditoria.

Use dados fictícios ou sanitizados. Consulte também as recomendações de logging da OWASP: https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html

## Licença

MIT — veja [LICENSE](LICENSE).
