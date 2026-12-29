<#
  Compila e executa testes e exemplos para uma arquitetura.
  Uso: scripts\test.ps1 -Bits 64 [-Fpc C:\lazarus64\fpc\3.2.2\bin\x86_64-win64\fpc.exe]
                        [-FpcArgs -Px86_64,-Twin64] [-OpenSsl openssl]
  Sem -OpenSsl, a conferência com o OpenSSL é omitida.
#>
param(
  [Parameter(Mandatory)] [ValidateSet(32, 64)] [int] $Bits,
  [string] $Fpc = 'fpc',
  [string[]] $FpcArgs = @(),
  [string] $OpenSsl
)
$ErrorActionPreference = 'Stop'
$raiz = Split-Path $PSScriptRoot
$saida = Join-Path $raiz "build\test-$Bits"
$outra = if ($Bits -eq 32) { 64 } else { 32 }
$falhas = @()

function Test-Passo([string] $Nome, [int] $Codigo, [int] $Esperado = 0) {
  $ok = $Codigo -eq $Esperado
  "{0} {1}" -f $(if ($ok) { 'ok    ' } else { "FALHOU ($Codigo)" }), $Nome
  if (-not $ok) { $script:falhas += $Nome }
}

# Evita a caixa de diálogo do Windows nos testes de DLL ausente ou incompatível
Add-Type -Namespace Win32 -Name ErrorMode -MemberDefinition `
  '[DllImport("kernel32.dll")] public static extern uint SetErrorMode(uint mode);'
[void] [Win32.ErrorMode]::SetErrorMode(0x8003)

New-Item -ItemType Directory -Force $saida, "$saida\sem-dll", "$saida\dll-errada" | Out-Null
Copy-Item "$raiz\argon2_$Bits.dll" $saida -Force

$fontes = @(Get-ChildItem "$raiz\tests\*.pas") + @(Get-ChildItem "$raiz\examples\*.lpr")
foreach ($fonte in $fontes) {
  $exe = "$saida\$($fonte.BaseName).exe"
  if (Test-Path $exe) { Remove-Item $exe }
  # -Sew: avisos do compilador são tratados como erro
  $log = & $Fpc @FpcArgs -B -Sew -vew "-Fu$raiz" "-FE$saida" "-FU$saida" $fonte.FullName
  if ($LASTEXITCODE -ne 0) { $log }
  Test-Passo "compila $($fonte.Name)" $LASTEXITCODE
  if (-not (Test-Path $exe)) { continue }

  $texto = 'segredo' | & $exe
  $codigo = $LASTEXITCODE
  $texto | Where-Object { $_ -match '^FALHOU|testes passaram' }
  Test-Passo "executa $($fonte.BaseName)" $codigo
}

# Sem a DLL correta o Windows encerra o processo antes do programa iniciar.
# Executa dentro da pasta porque o diretório atual também é pesquisado.
Copy-Item "$saida\ex1_hash.exe" "$saida\sem-dll" -Force
Copy-Item "$saida\ex1_hash.exe" "$saida\dll-errada" -Force
Copy-Item "$raiz\argon2_$outra.dll" "$saida\dll-errada\argon2_$Bits.dll" -Force
Push-Location "$saida\sem-dll"
'x' | & .\ex1_hash.exe | Out-Null
Pop-Location
Test-Passo 'DLL ausente impede a execução' $LASTEXITCODE 0xC0000135
Push-Location "$saida\dll-errada"
'x' | & .\ex1_hash.exe | Out-Null
Pop-Location
Test-Passo 'DLL de outra arquitetura impede a execução' $LASTEXITCODE 0xC000007B

if ($OpenSsl) {
  & "$raiz\tests\interop.ps1" -Exe "$saida\ex1_hash.exe" -OpenSsl $OpenSsl
}

if ($falhas) { throw "Falhas: $($falhas -join ', ')" }
"Todos os passos passaram em $Bits bits"
# Os testes de carga da DLL deixam $LASTEXITCODE diferente de zero
exit 0
