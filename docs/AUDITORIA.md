# Auditoria técnica

Data: 2026-12-29. Estado inicial: commit `7c0c4d2`. Ambiente: Windows 11, FPC 3.2.2 de 32 e 64 bits.

Esforço: P = horas, M = dias.

## Conclusão

Nenhum problema crítico. As assinaturas Pascal e o cálculo do Argon2 já estavam corretos. Os riscos estavam no uso: exemplo com salt fixo, erros tratados como senha incorreta e verificação sem limites.

## Problemas encontrados

| Severidade | Problema | Esforço | Situação |
|---|---|---|---|
| ALTO | Custos lidos de um hash adulterado podem esgotar CPU, memória ou threads | M | Limites em `argon2helper`; a API direta continua sem limites |
| ALTO | Salt fixo no exemplo do README | P | Corrigido |
| ALTO | A libargon2 não libera a memória se falhar ao criar threads | P | Mitigado pelos limites; defeito do projeto oficial |
| MÉDIO | O exemplo tratava qualquer erro como senha inválida | P | Corrigido |
| MÉDIO | Licença indefinida | P | Corrigido |
| MÉDIO | O README aceitava a DLL no `PATH`, o que permite carregar uma DLL falsa | P | Documentação corrigida |
| MÉDIO | Layout do contexto mudava com `-CPPACKRECORD` | P | Corrigido |
| MÉDIO | `argon2binding` não compilava fora do Windows | P | Corrigido, não testado |
| MÉDIO | README prometia helpers inexistentes e citava Delphi | P | Corrigido |
| MÉDIO | Suíte sem a maioria dos vetores oficiais | P | Corrigido |
| MÉDIO | `argon2_verify` aceita versão desconhecida (`v=99`) | P | Recusada em `argon2helper` |
| BAIXO | `argon2_verify` aceita bytes não ASCII no lugar de `/` no Base64; senha errada continua recusada | P | Recusados em `argon2helper` |
| BAIXO | DLLs com debug, sem versão e com 30 símbolos internos exportados | P | Corrigido |
| BAIXO | DLLs sem assinatura digital | M | Pendente: exige certificado |
| BAIXO | `TArgon2Type` duplicado nas duas units | P | Documentado |
| BAIXO | `.gitignore` não versionado | P | Corrigido |
| OPCIONAL | Carga dinâmica da DLL, com erro tratável quando ela falta | M | Próxima versão |

## Evidências

- **Assinaturas:** 22 de 22 funções e 38 constantes iguais a `argon2.h`; os 18 campos do contexto têm a mesma posição em C e Pascal (72 bytes em 32 bits, 120 em 64).
- **Origem das DLLs antigas:** recompiladas do código oficial, com SHA-256 idêntico ao do repositório.
- **Interoperabilidade:** 400 combinações aleatórias iguais às da CLI oficial, nas DLLs antigas; 600 combinações iguais entre a DLL antiga e a nova de 64 bits; hashes do helper conferidos com o OpenSSL.
- **`test.c` oficial:** executado contra as DLLs novas, 37 verificações aprovadas em cada arquitetura.
- **Fuzzing:** 150 mil hashes malformados em cada DLL antiga e 40 mil em cada DLL nova, sem travamento nem acesso fora do limite, com resultados iguais em 32 e 64 bits.
- **Memória:** a limpeza interna da libargon2 permanece no código compilado das DLLs antigas. Hash e senha são comparados sem saída antecipada, conforme o código-fonte; os tempos não foram medidos.

## Decisões

- Units e DLLs continuam na raiz, para não quebrar projetos existentes.
- A API anterior não mudou; o helper é uma unit nova.
- `Argon2NeedsRehash` compara custos por igualdade, não só por valores inferiores, porque memória e iterações se compensam.
- Delphi não é suportado por falta de compilador para testar.

## Próxima versão

1. Carga dinâmica com caminho absoluto, que elimina a busca no `PATH` e permite tratar a falta da DLL.
2. Testes em Linux com a `libargon2` da distribuição.
3. Assinatura digital das DLLs.
