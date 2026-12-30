# Argon2Laz

Argon2 para Lazarus e Free Pascal no Windows, Linux e macOS: hash e verificação de senhas com a implementação oficial em C ([P-H-C/phc-winner-argon2](https://github.com/P-H-C/phc-winner-argon2)) e uma API Pascal simples. No Windows, as DLLs já vêm prontas; no Linux e no macOS, usa a biblioteca do sistema.

```pascal
uses argon2helper;

Hash := Argon2HashPassword(Senha);          // grave esta string no banco
if Argon2VerifyPassword(Senha, Hash) then   // no login
  ...
```

## Recursos

| Arquivo | Para quê |
|---|---|
| `argon2helper.pas` | **Recomendado.** Hash, verificação, salt aleatório, perfis, limites e rehash |
| `argon2bindingex.pas` | API pública completa da libargon2 (22 funções), incluindo contexto e chave secreta |
| `argon2binding.pas` | Binding mínimo e independente para Argon2id |
| `argon2_32.dll`, `argon2_64.dll` | libargon2 para Windows de 32 e 64 bits |
| `argon2laz.lpk` | Pacote Lazarus com as três units |
| `examples/` | Exemplos compiláveis |

Use `argon2binding` ou `argon2bindingex`, não as duas juntas: ambas declaram `TArgon2Type`.

## Plataformas

| Plataforma | Situação |
|---|---|
| Windows x86, FPC 3.2.2 | Testado (Windows 11) |
| Windows x64, FPC 3.2.2 | Testado (Windows 11) |
| Pacote no Lazarus 4.8 (32 bits) e 5.0RC1 (64 bits) | Compilação testada com `lazbuild` |
| Linux x86_64 e ARM64, FPC 3.2.2 | Testado no CI (Ubuntu 24.04) |
| macOS Intel, FPC 3.2.2 | Testado no CI (macOS 15) |
| macOS Apple Silicon, FPC 3.2.4 | Testado no CI (macOS 26) |
| Linux de 32 bits | **Não testado** |
| Delphi | **Não suportado.** As units usam `{$mode objfpc}` |

A DLL de 32 bits exige um processador com SSE2.

## Instalação

### Windows

1. Com o seu projeto aberto no Lazarus, abra `argon2laz.lpk`, clique em **Compilar** e depois em **Usar > Adicionar ao projeto**. Se preferir, copie `argon2helper.pas` e `argon2bindingex.pas` para o seu projeto.
2. Copie a DLL da arquitetura do programa para a **mesma pasta do executável**: `argon2_32.dll` ou `argon2_64.dll`. O pacote não faz essa cópia.

O pacote não é instalado na IDE: ele não tem componentes visuais, e o Lazarus recusa a instalação com a mensagem "is only for runtime". Basta adicioná-lo ao projeto.

Não dependa do `PATH` nem do diretório atual: se a DLL faltar ao lado do executável, o Windows procura nesses locais e pode carregar um arquivo malicioso. Em produção, instale em uma pasta sem permissão de escrita para usuários comuns.

Se a DLL faltar ou for de outra arquitetura, o Windows encerra o programa antes do primeiro `begin`; `try/except` não captura essa falha.

### Linux

```bash
sudo apt install fpc libargon2-dev      # para compilar (Debian/Ubuntu)
```

Nas máquinas que só executam o programa, basta o pacote `libargon2-1`.

### macOS

```bash
brew install argon2
fpc -Fu<pasta-do-argon2laz> -Fl"$(brew --prefix argon2)/lib" -XR"$(xcrun --show-sdk-path)" programa.pas
```

O programa compilado procura a biblioteca do Homebrew, que também precisa estar instalada na máquina do usuário.

### Threads no Linux e no macOS

Se o seu programa usa `TThread`, inclua `cthreads` como primeira unit do projeto, como em qualquer programa Free Pascal nesses sistemas.

## Uso

### Hash e verificação

```pascal
Hash := Argon2HashPassword(Senha);

if not Argon2VerifyPassword(Senha, Hash) then
  Negar;
```

`Argon2VerifyPassword` só retorna `False` quando a senha está errada. Hash corrompido, falta de memória e outras falhas geram `EArgon2Error`.

O **salt** (16 bytes, do gerador criptográfico do sistema: `BCryptGenRandom` no Windows, `/dev/urandom` no Linux e no macOS) é criado a cada hash e fica dentro da string retornada, no formato PHC. Você não precisa gerá-lo nem guardá-lo à parte. Reserve `VARCHAR(128)` para as configurações deste README.

### Codificação da senha

- `UnicodeString` é convertida para UTF-8.
- `AnsiString`/`string` é usada byte a byte. No Lazarus ela já costuma ser UTF-8; em programas de console pode estar em outra página de código. Use sempre a mesma codificação ao gerar e ao verificar.

### Parâmetros

```pascal
Opcoes := Argon2ProfileOptions(apServer);
Opcoes.TimeCost := 2;
Hash := Argon2HashPassword(Senha, Opcoes);
```

| Perfil | Memória | Iterações | Lanes | Origem |
|---|---|---|---|---|
| `apDevelopment` | 19 MiB | 2 | 1 | Mínimo da [OWASP](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) |
| `apServer` | 46 MiB | 1 | 1 | OWASP |
| `apDesktop` (padrão) | 64 MiB | 3 | 4 | 2ª opção da [RFC 9106](https://www.rfc-editor.org/rfc/rfc9106.html) |
| `apHighSecurity` | 2 GiB | 1 | 4 | 1ª opção da RFC 9106; só 64 bits |

Os números vêm dessas referências; a associação a cada perfil é uma sugestão deste projeto. Calibre no seu ambiente com `examples/ex3_calibracao.lpr` e considere que a memória total é o custo multiplicado pelos hashes simultâneos.

### Atualizar hashes antigos

```pascal
if Argon2VerifyPassword(Senha, Hash) and Argon2NeedsRehash(Hash, Opcoes) then
  Hash := Argon2HashPassword(Senha, Opcoes); // e grave o novo valor
```

`Argon2NeedsRehash` retorna `True` para qualquer diferença de variante, versão, custos ou tamanho do hash, e para salt menor. Custos **maiores** que os atuais também contam, pois memória e iterações se compensam.

### Erros e limites

```pascal
case Argon2TryVerify(Senha, Hash, Argon2DefaultLimits, Codigo) of
  vrOk:            Entrar;
  vrMismatch:      Negar;
  vrInvalidHash,
  vrLimitExceeded,
  vrError:         RegistrarFalha(Codigo);
end;
```

Os custos usados na verificação vêm do próprio hash, então um hash adulterado poderia travar o servidor. Por padrão, o helper recusa hashes acima de 256 MiB, 16 iterações ou 16 lanes, e com menos de 16 bytes. Se suas opções passam disso, use `Argon2LimitsFor(Opcoes)`.

### API estendida

`argon2bindingex` corresponde a `argon2.h`. Cuidados ao usá-la diretamente:

- Só `ARGON2_VERIFY_MISMATCH` (-35) significa senha incorreta.
- Em `argon2*_verify_ctx`, `out_` recebe o hash recalculado. Nunca passe o mesmo buffer como hash esperado: qualquer senha seria aceita.
- As funções `*_verify` não limitam os custos lidos do hash.

Veja `examples/ex5_contexto.lpr` para usar uma chave secreta (*pepper*).

## Limitações conhecidas

- **Memória sensível:** a libargon2 limpa sua memória de trabalho e o helper limpa as cópias UTF-8 que cria. A string da senha do seu programa não é apagada, e não há garantia sobre registradores, swap ou dumps.
- **32 bits:** o limite teórico é 2 GiB; na prática, a memória contígua disponível é menor.
- **Falha ao criar threads:** a libargon2 oficial não libera a memória do cálculo nesse caso raro. Os limites do helper reduzem o risco.
- **Linux e macOS:** a versão da libargon2 e suas correções dependem do sistema, não deste projeto.
- **DLLs sem assinatura digital.** Confira os arquivos pelo `SHA256SUMS`.
- A libargon2 não tem função para consultar a própria versão; ela está nas propriedades do arquivo da DLL.

## Testes

```powershell
.\scripts\test.ps1 -Bits 64 -Fpc C:\lazarus\fpc\3.2.2\bin\x86_64-win64\fpc.exe
```

O script (PowerShell 7) compila e executa as suítes e os exemplos. Com `-OpenSsl openssl` (3.2 ou superior), também confere os hashes com o OpenSSL. No Linux e no macOS, use `bash scripts/test.sh`. As suítes incluem os vetores da RFC 9106 e os do projeto oficial, exceto os de 1 GiB.

## DLLs: origem e compilação

As DLLs vêm do código oficial, sem alterações, no commit [`f57e61e`](https://github.com/P-H-C/phc-winner-argon2/commit/f57e61e19229e23c4445b85494dbf7c07de721cb) (27 commits após a tag `20190702`). Para recompilar com o MSYS2:

```bash
bash scripts/build-dlls.sh
```

Detalhes, versões do compilador e assinatura digital: [docs/BUILD.md](docs/BUILD.md). Resultado da auditoria: [docs/AUDITORIA.md](docs/AUDITORIA.md).

## Licenças

- **Units, exemplos, testes e scripts deste repositório:** [MIT](LICENSE).
- **DLLs:** libargon2 sob [CC0 1.0 ou Apache 2.0](licenses/argon2-LICENSE.txt), à sua escolha. Elas contêm partes dos runtimes [mingw-w64](licenses/mingw-w64-runtime.txt) e GCC ([exceção de runtime](licenses/gcc-runtime-exception.txt)).

Ao distribuir seu programa com a DLL, inclua os textos da pasta `licenses/`.

## Histórico

Veja o [CHANGELOG](CHANGELOG.md).
