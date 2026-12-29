program ex5_contexto;

{ API estendida: Argon2id com chave secreta ("pepper"), que não fica no banco.
  Em uma aplicação real, guarde a chave fora do código e do banco de dados. }

{$mode objfpc}{$H+}
{$codepage utf8}

uses
  SysUtils, argon2helper, argon2bindingex;

type
  THash = array[0..31] of Byte;

function Preparar(var Saida: THash; const Senha, Chave: RawByteString;
  const Salt: TBytes): TArgon2Context;
begin
  Result := Default(TArgon2Context);
  Result.out_ := @Saida;
  Result.outlen := SizeOf(Saida);
  Result.pwd := PByte(PAnsiChar(Senha));
  Result.pwdlen := Length(Senha);
  Result.salt := @Salt[0];
  Result.saltlen := Length(Salt);
  Result.secret := PByte(PAnsiChar(Chave));
  Result.secretlen := Length(Chave);
  Result.t_cost := 3;
  Result.m_cost := 65536;
  Result.lanes := 4;
  Result.threads := 4;
  Result.version := ARGON2_VERSION_13;
end;

procedure Verificar(const Caso: string; const Senha, Chave: RawByteString;
  const Salt: TBytes; const Esperado: THash);
var
  Contexto: TArgon2Context;
  Calculado: THash; // nunca use aqui o mesmo buffer de Esperado: a biblioteca
                    // recalcula em out_ e a comparação aprovaria tudo
  Codigo: Integer;
begin
  Contexto := Preparar(Calculado, Senha, Chave, Salt);
  Codigo := argon2id_verify_ctx(@Contexto, @Esperado);
  WriteLn(Caso, ': ', argon2_error_message(Codigo));
end;

var
  Contexto: TArgon2Context;
  Hash: THash;
  Salt: TBytes;
  Chave: RawByteString;
  Codigo: Integer;
begin
  Salt := Argon2GenerateSalt;
  Chave := 'chave-de-demonstracao';
  Contexto := Preparar(Hash, 'segredo', Chave, Salt);
  Codigo := argon2id_ctx(@Contexto);
  if Codigo <> ARGON2_OK then
  begin
    WriteLn('Erro: ', argon2_error_message(Codigo));
    Halt(1);
  end;
  Verificar('Senha e chave corretas', 'segredo', Chave, Salt, Hash);
  Verificar('Senha incorreta', 'outra', Chave, Salt, Hash);
  Verificar('Chave incorreta', 'segredo', 'outra-chave', Salt, Hash);
end.
