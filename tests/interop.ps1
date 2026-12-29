<#
  Confere com o OpenSSL 3.2+ os hashes gerados pelo argon2helper.
  Uso: tests\interop.ps1 -Exe .\ex1_hash.exe [-OpenSsl openssl] [-Repeticoes 5]
#>
param(
  [Parameter(Mandatory)] [string] $Exe,
  [string] $OpenSsl = 'openssl',
  [int] $Repeticoes = 5
)
$ErrorActionPreference = 'Stop'
$Exe = (Resolve-Path $Exe).Path

function ConvertTo-Hex([string] $Base64) {
  $bytes = [Convert]::FromBase64String($Base64 + '=' * ((4 - $Base64.Length % 4) % 4))
  -join ($bytes | ForEach-Object { $_.ToString('x2') })
}

foreach ($i in 1..$Repeticoes) {
  $senha = "senha-de-teste-$i"
  $saida = ($senha | & $Exe) -join ''
  if ($saida -notmatch '\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$([^$]+)\$(\S+)$') {
    throw "Saída inesperada: $saida"
  }
  $m, $t, $p, $salt, $hash = $Matches[1..5]
  $esperado = ConvertTo-Hex $hash
  $kdf = & $OpenSsl kdf -keylen ($esperado.Length / 2) -kdfopt "pass:$senha" `
    -kdfopt "hexsalt:$(ConvertTo-Hex $salt)" -kdfopt "iter:$t" `
    -kdfopt "memcost:$m" -kdfopt "lanes:$p" ARGON2ID
  if ($LASTEXITCODE -ne 0) { throw 'O OpenSSL falhou (é necessária a versão 3.2 ou superior)' }
  $obtido = ("$kdf" -replace '[:\s]', '').ToLower()
  if ($obtido -ne $esperado) { throw "Divergência na repetição ${i}: $saida" }
}
"$Repeticoes/$Repeticoes hashes conferem com o OpenSSL"
