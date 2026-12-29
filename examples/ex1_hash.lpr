program ex1_hash;

// Gera o hash de uma senha, pronto para gravar no banco.

{$mode objfpc}{$H+}

uses
  argon2helper;

var
  Senha: string;
begin
  Write('Senha: ');
  ReadLn(Senha);
  // O salt aleatório é gerado a cada chamada e fica dentro do próprio hash
  WriteLn(Argon2HashPassword(Senha));
end.
