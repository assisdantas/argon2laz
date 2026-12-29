# Histórico de versões

## Não lançado (sugestão: 1.1.0)

### Adicionado
- Suporte testado a Linux (x86_64 e ARM64) e macOS (Intel e Apple Silicon), com a libargon2 do sistema.
- `scripts/test.sh` e testes no GitHub Actions para essas plataformas.

### Corrigido
- No macOS, nenhum programa compilava: a libargon2 não era informada ao linker.

As DLLs do Windows não mudaram.

## 1.0.0 - 2026-12-29

### Adicionado
- `argon2helper.pas`: hash e verificação de alto nível, salt aleatório, perfis, limites na verificação e `Argon2NeedsRehash`.
- Limites e flags de `argon2.h` em `argon2bindingex.pas`.
- Pacote Lazarus `argon2laz.lpk`, cinco exemplos e testes automatizados.
- Build reproduzível das DLLs, `SHA256SUMS` e workflow do GitHub Actions.
- Licença MIT para o código Pascal e textos de licença dos componentes das DLLs.

### Alterado
- DLLs recompiladas do mesmo código oficial, com otimização SSE2, informação de versão, proteção de pilha e sem símbolos de debug.
- **Possível incompatibilidade:** as DLLs exportam só as 22 funções públicas de `argon2.h`. Antes, exportavam também 30 símbolos internos, que as units nunca usaram.
- **Possível incompatibilidade:** a DLL de 32 bits exige SSE2.
- README reescrito; removidos o salt fixo, a menção a Delphi e a orientação de usar o `PATH`.

### Corrigido
- O layout de `TArgon2Context` não depende mais das opções de compilação do projeto (`-CPPACKRECORD`).
- `argon2binding.pas` define o nome da biblioteca também fora do Windows (não testado nessas plataformas).
- Nome da biblioteca no Linux de 32 bits (não testado).
- `.gitignore` ignorava a si mesmo e não era versionado.
