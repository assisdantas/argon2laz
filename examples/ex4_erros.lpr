program ex4_erros;

// Diferencia senha incorreta de falhas que precisam de atenção.

{$mode objfpc}{$H+}
{$codepage utf8}

uses
  argon2helper;

procedure Verificar(const Caso, Senha, Hash: string);
var
  Codigo: Integer;
begin
  Write(Caso, ': ');
  case Argon2TryVerify(Senha, Hash, Argon2DefaultLimits, Codigo) of
    vrOk:            WriteLn('senha correta');
    vrMismatch:      WriteLn('senha incorreta');
    vrInvalidHash:   WriteLn('hash inválido: ', Argon2ErrorText(Codigo));
    vrLimitExceeded: WriteLn('custos do hash acima do limite aceito');
    vrError:         WriteLn('falha operacional: ', Argon2ErrorText(Codigo));
  end;
end;

var
  Hash: string;
  Opcoes: TArgon2Options;
begin
  Hash := Argon2HashPassword('segredo', Argon2ProfileOptions(apDevelopment));
  Verificar('Correta', 'segredo', Hash);
  Verificar('Incorreta', 'outra', Hash);
  Verificar('Truncado', 'segredo', Copy(Hash, 1, 30));
  Verificar('Custo abusivo', 'segredo',
    '$argon2id$v=19$m=8,t=4000000000,p=1$c29tZXNhbHQ' +
    '$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc');

  Opcoes := Argon2DefaultOptions;
  Opcoes.SaltLength := 8;
  try
    Argon2HashPassword('segredo', Opcoes);
  except
    on E: EArgon2Error do
      WriteLn('Opções: ', E.Message);
  end;
end.
