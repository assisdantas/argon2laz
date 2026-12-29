program ex3_calibracao;

// Mede cada perfil nesta máquina e mostra uma configuração personalizada.
// Compare os tempos com a latência aceitável e com o número de logins
// simultâneos: a memória total é MemoryCost vezes os hashes em paralelo.

{$mode objfpc}{$H+}
{$codepage utf8}

uses
  SysUtils, argon2helper;

procedure Medir(const Nome: string; const Opcoes: TArgon2Options);
const
  REPETICOES = 3;
var
  Inicio, Tempo, Melhor: QWord;
  i: Integer;
begin
  Melhor := High(QWord);
  try
    for i := 1 to REPETICOES do
    begin
      Inicio := GetTickCount64;
      Argon2HashPassword('senha de teste', Opcoes);
      Tempo := GetTickCount64 - Inicio;
      if Tempo < Melhor then
        Melhor := Tempo;
    end;
    WriteLn(Format('%-16s m=%7d KiB  t=%d  p=%d  %5d ms',
      [Nome, Opcoes.MemoryCost, Opcoes.TimeCost, Opcoes.Parallelism, Melhor]));
  except
    on E: EArgon2Error do
      WriteLn(Nome, ': ', E.Message);
  end;
end;

var
  Opcoes: TArgon2Options;
begin
  Medir('Desenvolvimento', Argon2ProfileOptions(apDevelopment));
  Medir('Servidor', Argon2ProfileOptions(apServer));
  Medir('Desktop', Argon2ProfileOptions(apDesktop));
  Medir('Alta segurança', Argon2ProfileOptions(apHighSecurity));

  Opcoes := Argon2DefaultOptions;
  Opcoes.MemoryCost := 131072; // 128 MiB
  Opcoes.TimeCost := 4;
  Medir('Personalizado', Opcoes);
end.
