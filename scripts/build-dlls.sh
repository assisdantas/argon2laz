#!/usr/bin/env bash
# Compila argon2_32.dll e argon2_64.dll a partir do código oficial.
#
# Uso: bash scripts/build-dlls.sh [pasta-de-saída]     (padrão: build)
#
# Requer git e o MSYS2 com mingw-w64-i686-gcc e mingw-w64-x86_64-gcc.
#   MSYS2_ROOT  raiz do MSYS2 (padrão: /c/msys64; vazio dentro do próprio MSYS2)
#   ARGON2_SRC  clone local do código oficial, para não baixar de novo
#
# Com as mesmas versões de compilador, o resultado é idêntico byte a byte.
set -euo pipefail

COMMIT=f57e61e19229e23c4445b85494dbf7c07de721cb
REPO=https://github.com/P-H-C/phc-winner-argon2.git
FONTES="argon2 core blake2/blake2b thread encoding opt"

AQUI=$(cd "$(dirname "$0")" && pwd)
mkdir -p "${1:-build}"
SAIDA=$(cd "${1:-build}" && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# git archive: compila exatamente o commit, sem alterações locais do clone
if [ -z "${ARGON2_SRC:-}" ]; then
  git clone --quiet "$REPO" "$TMP/clone"
  ARGON2_SRC=$TMP/clone
fi
mkdir "$TMP/fonte"
git -C "$ARGON2_SRC" archive "$COMMIT" include src | tar -x -C "$TMP/fonte"
cp "$AQUI/libargon2.def" "$AQUI/version.rc" "$TMP/fonte/"
cd "$TMP/fonte"

export LC_ALL=C SOURCE_DATE_EPOCH=1624579200

compilar() {
  local bits=$1 link=$2 objs="" f
  shift 2
  (
    export PATH="${MSYS2_ROOT-/c/msys64}/mingw$bits/bin:$PATH"
    gcc --version | head -n 1
    for f in $FONTES; do
      gcc -std=c99 -O3 "$@" -DNDEBUG -Iinclude -Isrc -Wall \
        -fstack-protector-strong -fno-ident -c "src/$f.c" -o "$(basename "$f").o"
      objs="$objs $(basename "$f").o"
    done
    windres "-DBITS=$bits" version.rc -O coff -o version.o
    gcc -shared -static -static-libgcc -s -o "argon2_$bits.dll" \
      $objs version.o libargon2.def \
      -Wl,--no-insert-timestamp,--dynamicbase,--nxcompat$link
    rm -f ./*.o
  )
}

# x86 exige SSE2; -mstackrealign protege chamadas com pilha alinhada em 4 bytes
compilar 32 "" -march=i686 -msse2 -mfpmath=sse -mstackrealign
compilar 64 ",--high-entropy-va" -march=x86-64

sha256sum --text argon2_32.dll argon2_64.dll > SHA256SUMS
cp argon2_32.dll argon2_64.dll SHA256SUMS "$SAIDA/"
cat SHA256SUMS
