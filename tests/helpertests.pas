program helpertests;

{ Testes da unit argon2helper. Código de saída 0 = tudo passou. }

{$mode objfpc}{$H+}
{$codepage utf8}

uses
  SysUtils, argon2bindingex, argon2helper;

const
  // Vetor do projeto oficial: "password", "somesalt"
  HASH_OFICIAL = '$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ' +
    '$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc';
  // Vetor oficial da versão 1.0 (argon2i), sem o campo v=
  HASH_V10 = '$argon2i$m=65536,t=2,p=1$c29tZXNhbHQ' +
    '$9sTbSlTio3Biev89thdrlKKiCaYsjjYVJxGAL3swxpQ';
  FIM = '$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc';

var
  Total, Falhas: Integer;
  Rapido: TArgon2Options;

procedure Checar(const Nome: string; Ok: Boolean);
begin
  Inc(Total);
  if Ok then
    WriteLn('ok     ', Nome)
  else
  begin
    Inc(Falhas);
    WriteLn('FALHOU ', Nome);
  end;
end;

procedure ChecarResultado(const Nome: string; const Hash: AnsiString;
  Esperado: TArgon2VerifyResult);
var
  Codigo: Integer;
  Obtido: TArgon2VerifyResult;
begin
  Obtido := Argon2TryVerify('password', Hash, Argon2DefaultLimits, Codigo);
  Checar(Format('%s (%d, código %d)', [Nome, Ord(Obtido), Codigo]), Obtido = Esperado);
end;

procedure ChecarOpcoes(const Nome: string; const Opcoes: TArgon2Options);
begin
  try
    Argon2HashPassword('x', Opcoes);
    Checar('recusa ' + Nome, False);
  except
    on EArgon2Error do
      Checar('recusa ' + Nome, True);
  end;
end;

procedure TestarHash;
var
  A, B: AnsiString;
  Info: TArgon2HashInfo;
  P: TArgon2Profile;
  O: TArgon2Options;
  V: TArgon2Variant;
begin
  A := Argon2HashPassword('segredo', Rapido);
  B := Argon2HashPassword('segredo', Rapido);
  Checar('mesma senha gera hashes diferentes', A <> B);
  Checar('verifica os dois', Argon2VerifyPassword('segredo', A) and
    Argon2VerifyPassword('segredo', B));
  Checar('rejeita senha incorreta', not Argon2VerifyPassword('Segredo', A));

  for V in TArgon2Variant do
  begin
    O := Rapido;
    O.Variant := V;
    A := Argon2HashPassword('segredo', O);
    Checar('variante ' + IntToStr(Ord(V)), Argon2TryParseHash(A, Info) and
      (Info.Variant = V) and Argon2VerifyPassword('segredo', A));
  end;

  for P in [apDevelopment, apDesktop, apServer] do
  begin
    O := Argon2ProfileOptions(P);
    A := Argon2HashPassword('segredo', O);
    Checar('perfil ' + IntToStr(Ord(P)), Argon2TryParseHash(A, Info) and
      (Info.Version = ARGON2_ENCODED_V13) and (Info.MemoryCost = O.MemoryCost) and
      (Info.TimeCost = O.TimeCost) and (Info.Parallelism = O.Parallelism) and
      (Info.SaltLength = 16) and (Info.HashLength = 32) and
      Argon2VerifyPassword('segredo', A) and not Argon2NeedsRehash(A, O));
  end;

  O := Rapido;
  O.SaltLength := 1024;
  O.HashLength := 1024;
  A := Argon2HashPassword('segredo', O);
  Checar('salt e hash de 1024 bytes', Argon2VerifyPassword('segredo', A, Argon2LimitsFor(O)));
end;

procedure TestarSenhas;
var
  H: AnsiString;
  U: UnicodeString;
  Bytes, Outra: RawByteString;
  U8: UTF8String;
begin
  U := 'S'#$00E3'o '#$0142#$D83D#$DD11; // são, ł e um emoji
  Bytes := 'S'#$C3#$A3'o '#$C5#$82#$F0#$9F#$94#$91;
  H := Argon2HashPassword(U, Rapido);
  SetCodePage(Bytes, CP_NONE, False);
  Checar('UnicodeString equivale aos bytes UTF-8', Argon2VerifyPassword(Bytes, H));
  U8 := UTF8Encode(U);
  Checar('UTF8String não sofre conversão', Argon2VerifyPassword(U8, H));

  H := Argon2HashPassword('', Rapido);
  Checar('senha vazia', Argon2VerifyPassword('', H) and not Argon2VerifyPassword(' ', H));
  Bytes := 'a'#0'b';
  Outra := 'a'#0'c';
  H := Argon2HashPassword(Bytes, Rapido);
  Checar('dados binários com #0', Argon2VerifyPassword(Bytes, H) and
    not Argon2VerifyPassword(Outra, H));
  SetLength(Bytes, 10 * 1024 * 1024);
  FillChar(Bytes[1], Length(Bytes), 'x');
  H := Argon2HashPassword(Bytes, Rapido);
  Checar('senha de 10 MB', Argon2VerifyPassword(Bytes, H));
  Checar('a senha do chamador não é alterada', (Bytes[1] = 'x') and (Bytes[Length(Bytes)] = 'x'));
end;

procedure TestarSalt;
var
  A, B: TBytes;
  i, Zeros: Integer;
begin
  A := Argon2GenerateSalt;
  B := Argon2GenerateSalt;
  Checar('salt padrão de 16 bytes, sem repetição', (Length(A) = 16) and
    not CompareMem(@A[0], @B[0], 16));
  A := Argon2GenerateSalt(1024);
  Zeros := 0;
  for i := 0 to High(A) do
    if A[i] = 0 then
      Inc(Zeros);
  Checar('salt preenchido por inteiro', Zeros < 50);
  try
    Argon2GenerateSalt(7);
    Checar('recusa salt de 7 bytes', False);
  except
    on EArgon2Error do
      Checar('recusa salt de 7 bytes', True);
  end;
end;

procedure TestarOpcoes;
var
  O: TArgon2Options;
begin
  O := Rapido; O.TimeCost := 0;      ChecarOpcoes('t=0', O);
  O := Rapido; O.Parallelism := 0;   ChecarOpcoes('p=0', O);
  O := Rapido; O.Parallelism := 256; ChecarOpcoes('p=256', O);
  O := Rapido; O.MemoryCost := 7;    ChecarOpcoes('m=7', O);
  O := Rapido; O.SaltLength := 15;   ChecarOpcoes('salt de 15 bytes', O);
  O := Rapido; O.HashLength := 15;   ChecarOpcoes('hash de 15 bytes', O);
  {$IFDEF CPU32}
  ChecarOpcoes('2 GiB em 32 bits', Argon2ProfileOptions(apHighSecurity));
  O := Rapido;
  O.MemoryCost := ARGON2_MAX_MEMORY - 1024;
  try
    Argon2HashPassword('x', O);
    Checar('falha de alocação', False);
  except
    on E: EArgon2Error do
      Checar('falha de alocação', E.ErrorCode = ARGON2_MEMORY_ALLOCATION_ERROR);
  end;
  {$ENDIF}
end;

procedure TestarVerificacao;
var
  H: AnsiString;
  i, Aceitos: Integer;
  Codigo: Integer;
  Info: TArgon2HashInfo;
begin
  ChecarResultado('vetor oficial', HASH_OFICIAL, vrOk);
  ChecarResultado('versão 1.0 sem campo v=', HASH_V10, vrOk);
  ChecarResultado('versão 1.0 com v=16',
    StringReplace(HASH_V10, '$m=', '$v=16$m=', []), vrOk);
  ChecarResultado('versão declarada errada',
    StringReplace(HASH_OFICIAL, 'v=19', 'v=16', []), vrMismatch);
  ChecarResultado('vazio', '', vrInvalidHash);
  ChecarResultado('versão desconhecida',
    StringReplace(HASH_OFICIAL, 'v=19', 'v=99', []), vrInvalidHash);
  ChecarResultado('m=0', '$argon2id$v=19$m=0,t=2,p=1' + FIM, vrInvalidHash);
  ChecarResultado('t=0', '$argon2id$v=19$m=64,t=0,p=1' + FIM, vrInvalidHash);
  ChecarResultado('p=0', '$argon2id$v=19$m=64,t=2,p=0' + FIM, vrInvalidHash);
  ChecarResultado('zero à esquerda', '$argon2id$v=19$m=064,t=2,p=1' + FIM, vrInvalidHash);
  ChecarResultado('número acima de 32 bits',
    '$argon2id$v=19$m=4294967296,t=2,p=1' + FIM, vrInvalidHash);
  ChecarResultado('sufixo', HASH_OFICIAL + #13, vrInvalidHash);
  ChecarResultado('#0 embutido', HASH_OFICIAL + #0'x', vrInvalidHash);
  // A biblioteca C aceita qualquer byte >= $80 no lugar de '/'
  ChecarResultado('byte não ASCII', '$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHQ$' +
    AnsiString(#$FF) + StringOfChar(AnsiChar('A'), 42), vrInvalidHash);
  ChecarResultado('salt vazio', '$argon2id$v=19$m=64,t=1,p=1$' + Copy(FIM, 13, MaxInt),
    vrInvalidHash);
  ChecarResultado('salt curto', '$argon2id$v=19$m=64,t=2,p=1$c29t' +
    Copy(FIM, 13, MaxInt), vrInvalidHash);
  ChecarResultado('memória abusiva', '$argon2id$v=19$m=4294967295,t=1,p=1' + FIM, vrLimitExceeded);
  ChecarResultado('iterações abusivas', '$argon2id$v=19$m=8,t=4294967295,p=1' + FIM, vrLimitExceeded);
  ChecarResultado('lanes abusivas', '$argon2id$v=19$m=131072,t=1,p=4000' + FIM, vrLimitExceeded);
  ChecarResultado('hash de 4 bytes', '$argon2id$v=19$m=64,t=1,p=1$c29tZXNhbHQ$AAAAAA', vrLimitExceeded);

  // Todo prefixo do hash é recusado como inválido ou não confere; nunca aceito
  Aceitos := 0;
  H := Argon2HashPassword('password', Rapido);
  for i := 0 to Length(H) - 1 do
    if Argon2TryVerify('password', Copy(H, 1, i), Argon2DefaultLimits, Codigo) = vrOk then
      Inc(Aceitos);
  Checar('nenhum hash truncado é aceito', Aceitos = 0);

  try
    Argon2VerifyPassword('password', 'lixo');
    Checar('atalho Boolean não esconde erro', False);
  except
    on E: EArgon2Error do
      Checar('atalho Boolean não esconde erro', E.ErrorCode = ARGON2_DECODING_FAIL);
  end;
  Checar('parse do vetor oficial', Argon2TryParseHash(HASH_OFICIAL, Info) and
    (Info.SaltLength = 8) and (Info.HashLength = 32) and (Info.MemoryCost = 65536));
end;

procedure TestarRehash;
var
  O: TArgon2Options;
  H: AnsiString;
begin
  H := Argon2HashPassword('x', Rapido);
  Checar('rehash: mesmas opções', not Argon2NeedsRehash(H, Rapido));
  O := Rapido; Inc(O.TimeCost);        Checar('rehash: t', Argon2NeedsRehash(H, O));
  O := Rapido; Inc(O.MemoryCost, 8);   Checar('rehash: m', Argon2NeedsRehash(H, O));
  O := Rapido; Inc(O.Parallelism);     Checar('rehash: p', Argon2NeedsRehash(H, O));
  O := Rapido; Inc(O.HashLength);      Checar('rehash: tamanho', Argon2NeedsRehash(H, O));
  O := Rapido; Inc(O.SaltLength);      Checar('rehash: salt', Argon2NeedsRehash(H, O));
  O := Rapido; O.Variant := avArgon2i; Checar('rehash: variante', Argon2NeedsRehash(H, O));
  Checar('rehash: versão 1.0', Argon2NeedsRehash(HASH_V10, Rapido));
  try
    Argon2NeedsRehash('lixo', Rapido);
    Checar('rehash: hash malformado', False);
  except
    on EArgon2Error do
      Checar('rehash: hash malformado', True);
  end;
end;

begin
  SetTextCodePage(Output, CP_UTF8);
  Rapido := Argon2DefaultOptions;
  Rapido.MemoryCost := 256;
  Rapido.TimeCost := 1;
  Rapido.Parallelism := 2;

  TestarHash;
  TestarSenhas;
  TestarSalt;
  TestarOpcoes;
  TestarVerificacao;
  TestarRehash;
  WriteLn(Total - Falhas, '/', Total, ' testes passaram');
  if Falhas > 0 then
    Halt(1);
end.
