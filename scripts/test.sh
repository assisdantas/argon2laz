#!/usr/bin/env bash
# Compila e executa testes e exemplos no Linux e no macOS.
#
# Uso: bash scripts/test.sh
# Requer o Free Pascal e a libargon2 do sistema:
#   Debian/Ubuntu: apt install fpc libargon2-dev
#   macOS:         brew install fpc argon2
set -uo pipefail

cd "$(dirname "$0")/.."
SAIDA=build/test-unix
mkdir -p "$SAIDA"
OPCOES=(-B -Sew -vew -Fu. "-FE$SAIDA" "-FU$SAIDA")
if [ "$(uname -s)" = Darwin ]; then
  OPCOES+=("-XR$(xcrun --show-sdk-path)" "-Fl$(brew --prefix argon2)/lib")
fi

falhas=0
passo() { # nome, código de saída
  if [ "$2" -eq 0 ]; then
    echo "ok     $1"
  else
    echo "FALHOU ($2) $1"
    falhas=$((falhas + 1))
  fi
}

uname -sm
fpc -iV
for fonte in tests/*.pas examples/*.lpr; do
  nome=$(basename "${fonte%.*}")
  rm -f "$SAIDA/$nome"
  log=$(fpc "${OPCOES[@]}" "$fonte" 2>&1)
  codigo=$?
  [ $codigo -eq 0 ] || echo "$log"
  passo "compila $nome" $codigo
  [ -x "$SAIDA/$nome" ] || continue

  texto=$(echo segredo | "$SAIDA/$nome" 2>&1)
  codigo=$?
  if [ $codigo -eq 0 ]; then
    echo "$texto" | grep 'testes passaram'
  else
    echo "$texto" | grep -v '^ok'
  fi
  passo "executa $nome" $codigo
done

if [ "$falhas" -gt 0 ]; then
  echo "$falhas passo(s) falharam"
  exit 1
fi
echo "Todos os passos passaram"
