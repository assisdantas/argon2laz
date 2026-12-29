# Compilação das DLLs

## Como compilar

Requisitos: git e [MSYS2](https://www.msys2.org/) com `mingw-w64-i686-gcc` e `mingw-w64-x86_64-gcc`.

```bash
bash scripts/build-dlls.sh          # gera build/argon2_32.dll, argon2_64.dll e SHA256SUMS
```

O script baixa o código oficial e compila exatamente o commit fixado. Para usar um clone local, defina `ARGON2_SRC`.

## Versões usadas nas DLLs publicadas

| Item | Versão |
|---|---|
| libargon2 | `f57e61e19229e23c4445b85494dbf7c07de721cb` (`20190702-27-gf57e61e`) |
| GCC | 15.2.0 (MSYS2 Rev13) |
| binutils | 2.46-2 |
| mingw-w64 crt | 13.0.0.r560 |

Com essas versões, dois builds em pastas diferentes da mesma máquina geraram arquivos idênticos. Não foi testado em outra máquina, e outra versão do compilador gera um SHA-256 diferente.

## Escolhas

- `opt.c` com SSE2: cerca de 30% mais rápido que a DLL anterior em 32 bits com uma lane. Em 64 bits não houve ganho mensurável. AVX2 seria mais rápido, mas falharia em processadores sem suporte.
- `-mstackrealign` em 32 bits: necessário porque programas Pascal não garantem pilha alinhada em 16 bytes.
- `libargon2.def`: exporta só a API pública.
- ASLR, DEP e proteção de pilha ativos; ASLR de alta entropia em 64 bits. Sem CFG.
- Dependências: apenas `KERNEL32.dll` e `msvcrt.dll`.

## Assinatura digital

As DLLs publicadas **não são assinadas**. Quem tiver um certificado de assinatura de código pode assinar com o Windows SDK:

```powershell
signtool sign /fd SHA256 /tr <servidor-de-carimbo> /td SHA256 /a argon2_32.dll argon2_64.dll
```

Assinar altera o arquivo: publique o SHA-256 de antes e o de depois.
