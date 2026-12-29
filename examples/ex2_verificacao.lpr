program ex2_verificacao;

// Simula um login: verifica a senha e atualiza hashes com parâmetros antigos.

{$mode objfpc}{$H+}
{$codepage utf8}

uses
  argon2helper;

var
  Armazenado, Senha: string;
begin
  // Hash antigo, gravado com o perfil mínimo
  Armazenado := Argon2HashPassword('segredo', Argon2ProfileOptions(apDevelopment));

  Write('Senha (a correta é "segredo"): ');
  ReadLn(Senha);

  if not Argon2VerifyPassword(Senha, Armazenado) then
  begin
    WriteLn('Senha incorreta.');
    Halt(1);
  end;
  WriteLn('Senha correta.');

  // Só é possível refazer o hash aqui, enquanto a senha está disponível
  if Argon2NeedsRehash(Armazenado, Argon2DefaultOptions) then
  begin
    Armazenado := Argon2HashPassword(Senha, Argon2DefaultOptions);
    WriteLn('Hash atualizado: ', Armazenado);
  end;
end.
