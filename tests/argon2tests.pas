program argon2tests;

{ Testes automatizados das DLLs e dos dois bindings.
  Uso: argon2tests            (código de saída 0 = tudo passou)
  No Windows, a DLL da arquitetura deve estar ao lado do .exe. }

{$mode objfpc}{$H+}

uses
  {$IFDEF UNIX}cthreads,{$ENDIF}
  {$IFDEF WINDOWS}Windows,{$ENDIF}
  Classes, SysUtils, argon2binding, argon2bindingex;

type
  TBytes32 = array[0..31] of Byte;

  // Hash e verificação simultâneos, para validar o uso em servidores multithread
  THashThread = class(TThread)
  public
    Falhas: Integer;
    procedure Execute; override;
  end;

const
  // argon2i/argon2id: test.c do projeto oficial. argon2d: OpenSSL.
  // password / somesalt, t=2, m=65536, p=1, v=0x13
  VET_ID = '09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7';
  VET_I  = 'c1628832147d9720c5bd1cfd61367078729f6dfb6f8fea9ff98158e0d7816ed0';
  VET_D  = '955e5d5b163a1b60bba35fc36d0496474fba4f6b59ad53628666f07fb2f93eaf';
  VET_I_V10 = 'f6c4db4a54e2a370627aff3db6176b94a2a209a62c8e36152711802f7b30c694';
  // RFC 9106, seção 5 (com secret, dados adicionais e 4 lanes)
  RFC_D  = '512b391b6f1162975371d30919734294f868e3be3984f3c1a13a4db9fabe4acb';
  RFC_I  = 'c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8';
  RFC_ID = '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659';

  SENHA: AnsiString = 'password';
  SALT : AnsiString = 'somesalt';

var
  Total, Falhas: Integer;
  Alocacoes, Liberacoes: Integer;
  {$IFDEF WINDOWS}
  CpConsole: UINT;
  {$ENDIF}

procedure Checar(const nome: string; ok: Boolean; const detalhe: string = '');
begin
  Inc(Total);
  if ok then
    WriteLn('ok     ', nome)
  else
  begin
    Inc(Falhas);
    WriteLn('FALHOU ', nome, ' ', detalhe);
  end;
end;

procedure ChecarRc(const nome: string; obtido, esperado: Integer);
begin
  Checar(nome, obtido = esperado, Format('obtido=%d esperado=%d', [obtido, esperado]));
end;

function Hex(const b: TBytes32): string;
var
  i: Integer;
begin
  Result := '';
  for i := 0 to High(b) do
    Result := Result + LowerCase(IntToHex(b[i], 2));
end;

procedure ChecarHash(const nome: string; rc: Integer; const b: TBytes32; const esperado: string);
begin
  Checar(nome, (rc = 0) and (Hex(b) = esperado), Format('rc=%d %s', [rc, Hex(b)]));
end;

function Alocar(memory: PPointer; bytes: NativeUInt): Integer; cdecl;
begin
  Inc(Alocacoes);
  GetMem(memory^, bytes);
  Result := 0;
end;

procedure Liberar(memory: Pointer; bytes: NativeUInt); cdecl;
begin
  Inc(Liberacoes);
  FreeMem(memory);
end;

procedure THashThread.Execute;
var
  i: Integer;
  h: TBytes32;
  enc: array[0..127] of AnsiChar;
begin
  for i := 1 to 20 do
  begin
    if (argon2bindingex.argon2id_hash_raw(2, 65536, 1, PAnsiChar(SENHA), Length(SENHA),
        PAnsiChar(SALT), Length(SALT), @h, 32) <> 0) or (Hex(h) <> VET_ID) then
      Inc(Falhas);
    if (argon2bindingex.argon2id_hash_encoded(1, 1024, 2, PAnsiChar(SENHA), Length(SENHA),
        PAnsiChar(SALT), Length(SALT), 32, @enc[0], SizeOf(enc)) <> 0) or
       (argon2bindingex.argon2id_verify(@enc[0], PAnsiChar(SENHA), Length(SENHA)) <> 0) then
      Inc(Falhas);
  end;
end;

procedure TestarLayout;
begin
  // Tamanhos e posições medidos em C (argon2.h), nas duas arquiteturas
  Checar('posições de TArgon2Context', (PtrUInt(@PArgon2Context(nil)^.pwd) =
    {$IFDEF CPU64}16{$ELSE}8{$ENDIF}) and (PtrUInt(@PArgon2Context(nil)^.flags) =
    {$IFDEF CPU64}112{$ELSE}68{$ENDIF}));
  Checar('SizeOf(TArgon2Type) = 4', (SizeOf(argon2binding.TArgon2Type) = 4) and
    (SizeOf(argon2bindingex.TArgon2Type) = 4));
  Checar('SizeOf(TArgon2Context)', SizeOf(TArgon2Context) =
    {$IFDEF CPU64}120{$ELSE}72{$ENDIF}, IntToStr(SizeOf(TArgon2Context)));
end;

procedure TestarVetores;
var
  h: TBytes32;
  p, s: PAnsiChar;
begin
  p := PAnsiChar(SENHA);
  s := PAnsiChar(SALT);
  ChecarHash('raw argon2id', argon2id_hash_raw(2, 65536, 1, p, 8, s, 8, @h, 32), h, VET_ID);
  ChecarHash('raw argon2i', argon2i_hash_raw(2, 65536, 1, p, 8, s, 8, @h, 32), h, VET_I);
  ChecarHash('raw argon2d', argon2d_hash_raw(2, 65536, 1, p, 8, s, 8, @h, 32), h, VET_D);
  ChecarHash('argon2_hash v0x10', argon2bindingex.argon2_hash(2, 65536, 1, p, 8, s, 8,
    @h, 32, nil, 0, argon2bindingex.Argon2_i, ARGON2_VERSION_10), h, VET_I_V10);
  ChecarHash('argon2_hash (binding mínimo)', argon2binding.argon2_hash(2, 65536, 1, p, 8, s, 8,
    @h, 32, nil, 0, argon2binding.Argon2_id, argon2binding.ARGON2_VERSION_13), h, VET_ID);
end;

// Todos os vetores de src/test.c do projeto oficial (exceto os de 1 GiB)
procedure TestarVetoresOficiais;
type
  TVetor = record
    v: LongWord;
    tipo: argon2bindingex.TArgon2Type;
    t, m, p: LongWord;
    senha, salt, hash: PAnsiChar;
  end;
const
  VETORES: array[0..23] of TVetor = (
    (v: $10; tipo: argon2bindingex.Argon2_i; t: 2; m: 65536; p: 1; senha: 'password'; salt: 'somesalt';
     hash: 'f6c4db4a54e2a370627aff3db6176b94a2a209a62c8e36152711802f7b30c694'),
    (v: $10; tipo: argon2bindingex.Argon2_i; t: 2; m: 262144; p: 1; senha: 'password'; salt: 'somesalt';
     hash: '3e689aaa3d28a77cf2bc72a51ac53166761751182f1ee292e3f677a7da4c2467'),
    (v: $10; tipo: argon2bindingex.Argon2_i; t: 2; m: 256; p: 1; senha: 'password'; salt: 'somesalt';
     hash: 'fd4dd83d762c49bdeaf57c47bdcd0c2f1babf863fdeb490df63ede9975fccf06'),
    (v: $10; tipo: argon2bindingex.Argon2_i; t: 2; m: 256; p: 2; senha: 'password'; salt: 'somesalt';
     hash: 'b6c11560a6a9d61eac706b79a2f97d68b4463aa3ad87e00c07e2b01e90c564fb'),
    (v: $10; tipo: argon2bindingex.Argon2_i; t: 1; m: 65536; p: 1; senha: 'password'; salt: 'somesalt';
     hash: '81630552b8f3b1f48cdb1992c4c678643d490b2b5eb4ff6c4b3438b5621724b2'),
    (v: $10; tipo: argon2bindingex.Argon2_i; t: 4; m: 65536; p: 1; senha: 'password'; salt: 'somesalt';
     hash: 'f212f01615e6eb5d74734dc3ef40ade2d51d052468d8c69440a3a1f2c1c2847b'),
    (v: $10; tipo: argon2bindingex.Argon2_i; t: 2; m: 65536; p: 1; senha: 'differentpassword'; salt: 'somesalt';
     hash: 'e9c902074b6754531a3a0be519e5baf404b30ce69b3f01ac3bf21229960109a3'),
    (v: $10; tipo: argon2bindingex.Argon2_i; t: 2; m: 65536; p: 1; senha: 'password'; salt: 'diffsalt';
     hash: '79a103b90fe8aef8570cb31fc8b22259778916f8336b7bdac3892569d4f1c497'),
    (v: $13; tipo: argon2bindingex.Argon2_i; t: 2; m: 65536; p: 1; senha: 'password'; salt: 'somesalt';
     hash: 'c1628832147d9720c5bd1cfd61367078729f6dfb6f8fea9ff98158e0d7816ed0'),
    (v: $13; tipo: argon2bindingex.Argon2_i; t: 2; m: 262144; p: 1; senha: 'password'; salt: 'somesalt';
     hash: '296dbae80b807cdceaad44ae741b506f14db0959267b183b118f9b24229bc7cb'),
    (v: $13; tipo: argon2bindingex.Argon2_i; t: 2; m: 256; p: 1; senha: 'password'; salt: 'somesalt';
     hash: '89e9029f4637b295beb027056a7336c414fadd43f6b208645281cb214a56452f'),
    (v: $13; tipo: argon2bindingex.Argon2_i; t: 2; m: 256; p: 2; senha: 'password'; salt: 'somesalt';
     hash: '4ff5ce2769a1d7f4c8a491df09d41a9fbe90e5eb02155a13e4c01e20cd4eab61'),
    (v: $13; tipo: argon2bindingex.Argon2_i; t: 1; m: 65536; p: 1; senha: 'password'; salt: 'somesalt';
     hash: 'd168075c4d985e13ebeae560cf8b94c3b5d8a16c51916b6f4ac2da3ac11bbecf'),
    (v: $13; tipo: argon2bindingex.Argon2_i; t: 4; m: 65536; p: 1; senha: 'password'; salt: 'somesalt';
     hash: 'aaa953d58af3706ce3df1aefd4a64a84e31d7f54175231f1285259f88174ce5b'),
    (v: $13; tipo: argon2bindingex.Argon2_i; t: 2; m: 65536; p: 1; senha: 'differentpassword'; salt: 'somesalt';
     hash: '14ae8da01afea8700c2358dcef7c5358d9021282bd88663a4562f59fb74d22ee'),
    (v: $13; tipo: argon2bindingex.Argon2_i; t: 2; m: 65536; p: 1; senha: 'password'; salt: 'diffsalt';
     hash: 'b0357cccfbef91f3860b0dba447b2348cbefecadaf990abfe9cc40726c521271'),
    (v: $13; tipo: argon2bindingex.Argon2_id; t: 2; m: 65536; p: 1; senha: 'password'; salt: 'somesalt';
     hash: '09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7'),
    (v: $13; tipo: argon2bindingex.Argon2_id; t: 2; m: 262144; p: 1; senha: 'password'; salt: 'somesalt';
     hash: '78fe1ec91fb3aa5657d72e710854e4c3d9b9198c742f9616c2f085bed95b2e8c'),
    (v: $13; tipo: argon2bindingex.Argon2_id; t: 2; m: 256; p: 1; senha: 'password'; salt: 'somesalt';
     hash: '9dfeb910e80bad0311fee20f9c0e2b12c17987b4cac90c2ef54d5b3021c68bfe'),
    (v: $13; tipo: argon2bindingex.Argon2_id; t: 2; m: 256; p: 2; senha: 'password'; salt: 'somesalt';
     hash: '6d093c501fd5999645e0ea3bf620d7b8be7fd2db59c20d9fff9539da2bf57037'),
    (v: $13; tipo: argon2bindingex.Argon2_id; t: 1; m: 65536; p: 1; senha: 'password'; salt: 'somesalt';
     hash: 'f6a5adc1ba723dddef9b5ac1d464e180fcd9dffc9d1cbf76cca2fed795d9ca98'),
    (v: $13; tipo: argon2bindingex.Argon2_id; t: 4; m: 65536; p: 1; senha: 'password'; salt: 'somesalt';
     hash: '9025d48e68ef7395cca9079da4c4ec3affb3c8911fe4f86d1a2520856f63172c'),
    (v: $13; tipo: argon2bindingex.Argon2_id; t: 2; m: 65536; p: 1; senha: 'differentpassword'; salt: 'somesalt';
     hash: '0b84d652cf6b0c4beaef0dfe278ba6a80df6696281d7e0d2891b817d8c458fde'),
    (v: $13; tipo: argon2bindingex.Argon2_id; t: 2; m: 65536; p: 1; senha: 'password'; salt: 'diffsalt';
     hash: 'bdf32b05ccc42eb15d58fd19b1f856b113da1e9a5874fdcc544308565aa8141c'));
var
  i, rc: Integer;
  h: TBytes32;
  enc: array[0..127] of AnsiChar;
begin
  for i := 0 to High(VETORES) do
    with VETORES[i] do
    begin
      rc := argon2bindingex.argon2_hash(t, m, p, senha, StrLen(senha),
        salt, StrLen(salt), @h, 32, @enc[0], SizeOf(enc), tipo, v);
      ChecarHash(Format('oficial #%d v=%d tipo=%d m=%d t=%d p=%d',
        [i, v, Ord(tipo), m, t, p]), rc, h, hash);
      ChecarRc('  verify', argon2bindingex.argon2_verify(@enc[0], senha,
        StrLen(senha), tipo), 0);
    end;
end;

procedure TestarContexto;
var
  c: TArgon2Context;
  h: TBytes32;
  pwd: array[0..31] of Byte;
  sal: array[0..15] of Byte;
  sec: array[0..7] of Byte;
  ad: array[0..11] of Byte;

  procedure Preparar;
  begin
    FillChar(pwd, SizeOf(pwd), 1);
    FillChar(sal, SizeOf(sal), 2);
    FillChar(sec, SizeOf(sec), 3);
    FillChar(ad, SizeOf(ad), 4);
    FillChar(c, SizeOf(c), 0);
    c.out_ := @h;       c.outlen := SizeOf(h);
    c.pwd := @pwd;      c.pwdlen := SizeOf(pwd);
    c.salt := @sal;     c.saltlen := SizeOf(sal);
    c.secret := @sec;   c.secretlen := SizeOf(sec);
    c.ad := @ad;        c.adlen := SizeOf(ad);
    c.t_cost := 3;      c.m_cost := 32;
    c.lanes := 4;       c.threads := 4;
    c.version := argon2bindingex.ARGON2_VERSION_13;
    c.allocate_cbk := @Alocar;
    c.free_cbk := @Liberar;
  end;

var
  ref: TBytes32;
begin
  Preparar;
  ChecarHash('RFC 9106 argon2d_ctx', argon2d_ctx(@c), h, RFC_D);
  ref := h;
  Preparar;
  ChecarRc('argon2d_verify_ctx', argon2d_verify_ctx(@c, @ref), 0);
  Preparar;
  ChecarHash('RFC 9106 argon2i_ctx', argon2i_ctx(@c), h, RFC_I);
  ref := h;
  Preparar;
  ChecarRc('argon2i_verify_ctx', argon2i_verify_ctx(@c, @ref), 0);
  Preparar;
  ChecarHash('RFC 9106 argon2_ctx(id)', argon2_ctx(@c, argon2bindingex.Argon2_id), h, RFC_ID);
  Preparar;
  ChecarHash('RFC 9106 argon2id_ctx', argon2id_ctx(@c), h, RFC_ID);
  ref := h;
  Preparar;
  ChecarRc('argon2id_verify_ctx', argon2id_verify_ctx(@c, @ref), 0);
  ref[31] := ref[31] xor 1;
  Preparar;
  ChecarRc('argon2_verify_ctx rejeita hash alterado',
    argon2_verify_ctx(@c, @ref, argon2bindingex.Argon2_id), ARGON2_VERIFY_MISMATCH);
  Checar('callbacks de memória balanceados', (Alocacoes = 8) and (Liberacoes = 8),
    Format('%d/%d', [Alocacoes, Liberacoes]));
end;

procedure TestarEncoded;
var
  enc: array[0..255] of AnsiChar;
  n: NativeUInt;
  p, s: PAnsiChar;
  bin, outra, utf: AnsiString;
begin
  p := PAnsiChar(SENHA);
  s := PAnsiChar(SALT);
  n := argon2binding.argon2_encodedlen(2, 65536, 1, 8, 32, argon2binding.Argon2_id);
  ChecarRc('encoded com buffer exato', argon2binding.argon2id_hash_encoded(
    2, 65536, 1, p, 8, s, 8, 32, @enc[0], n), 0);
  Checar('string encoded', StrPas(@enc[0]) = '$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ' +
    '$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc', StrPas(@enc[0]));
  Checar('encodedlen inclui o #0', StrLen(@enc[0]) + 1 = n);
  ChecarRc('verify senha certa', argon2binding.argon2id_verify(@enc[0], p, 8), 0);
  ChecarRc('verify genérico', argon2binding.argon2_verify(@enc[0], p, 8, argon2binding.Argon2_id), 0);
  ChecarRc('verify senha errada', argon2binding.argon2id_verify(@enc[0], PAnsiChar('Password'), 8),
    ARGON2_VERIFY_MISMATCH);
  ChecarRc('verify tipo errado', argon2i_verify(@enc[0], p, 8), ARGON2_DECODING_FAIL);
  ChecarRc('verify string corrompida', argon2binding.argon2id_verify('$argon2id$lixo', p, 8),
    ARGON2_DECODING_FAIL);
  ChecarRc('encoded com buffer curto', argon2binding.argon2id_hash_encoded(
    2, 1024, 1, p, 8, s, 8, 32, @enc[0], 20), ARGON2_ENCODING_FAIL);

  ChecarRc('argon2i encoded', argon2i_hash_encoded(1, 64, 1, p, 8, s, 8, 32, @enc[0], 256), 0);
  ChecarRc('argon2i verify', argon2i_verify(@enc[0], p, 8), 0);
  ChecarRc('argon2d encoded', argon2d_hash_encoded(1, 64, 1, p, 8, s, 8, 32, @enc[0], 256), 0);
  ChecarRc('argon2d verify', argon2d_verify(@enc[0], p, 8), 0);

  bin := 'a'#0'b';
  outra := 'a'#0'c';
  argon2bindingex.argon2id_hash_encoded(1, 64, 1, PAnsiChar(bin), 3, s, 8, 32, @enc[0], 256);
  ChecarRc('senha com #0 interno', argon2bindingex.argon2id_verify(@enc[0], PAnsiChar(outra), 3),
    ARGON2_VERIFY_MISMATCH);
  utf := 'S'#$C3#$A3'o_'#$F0#$9F#$94#$91;
  argon2bindingex.argon2id_hash_encoded(1, 64, 1, PAnsiChar(utf), Length(utf), s, 8, 32, @enc[0], 256);
  ChecarRc('senha UTF-8', argon2bindingex.argon2id_verify(@enc[0], PAnsiChar(utf), Length(utf)), 0);
  ChecarRc('senha vazia: hash', argon2bindingex.argon2id_hash_encoded(
    1, 64, 1, PAnsiChar(''), 0, s, 8, 32, @enc[0], 256), 0);
  ChecarRc('senha vazia: verify', argon2bindingex.argon2id_verify(@enc[0], PAnsiChar(''), 0), 0);
end;

procedure TestarErros;
var
  h: TBytes32;
  p, s: PAnsiChar;
  i: Integer;
  semMsg: string;
begin
  p := PAnsiChar(SENHA);
  s := PAnsiChar(SALT);
  ChecarRc('salt curto', argon2id_hash_raw(1, 64, 1, p, 8, s, 7, @h, 32), ARGON2_SALT_TOO_SHORT);
  ChecarRc('senha nil com tamanho', argon2id_hash_raw(1, 64, 1, nil, 8, s, 8, @h, 32),
    ARGON2_PWD_PTR_MISMATCH);
  ChecarRc('salt nil com tamanho', argon2id_hash_raw(1, 64, 1, p, 8, nil, 8, @h, 32),
    ARGON2_SALT_PTR_MISMATCH);
  ChecarRc('encoded nil', argon2bindingex.argon2id_verify(nil, p, 8), ARGON2_DECODING_FAIL);
  ChecarRc('contexto nil', argon2id_ctx(nil), ARGON2_INCORRECT_PARAMETER);
  ChecarRc('t_cost zero', argon2id_hash_raw(0, 64, 1, p, 8, s, 8, @h, 32), ARGON2_TIME_TOO_SMALL);
  ChecarRc('memória insuficiente', argon2id_hash_raw(1, 7, 1, p, 8, s, 8, @h, 32), ARGON2_MEMORY_TOO_LITTLE);
  ChecarRc('lanes zero', argon2id_hash_raw(1, 64, 0, p, 8, s, 8, @h, 32), ARGON2_LANES_TOO_FEW);
  ChecarRc('saída curta', argon2id_hash_raw(1, 64, 1, p, 8, s, 8, @h, 3), ARGON2_OUTPUT_TOO_SHORT);
  {$IFDEF CPU32}
  ChecarRc('32 bits: acima do limite de 2 GB', argon2id_hash_raw(1, 2097153, 1, p, 8, s, 8, @h, 32),
    ARGON2_MEMORY_TOO_MUCH);
  ChecarRc('32 bits: 2 GB não alocável', argon2id_hash_raw(1, 2097152, 1, p, 8, s, 8, @h, 32),
    ARGON2_MEMORY_ALLOCATION_ERROR);
  {$ENDIF}
  semMsg := '';
  for i := ARGON2_VERIFY_MISMATCH to 0 do
    if StrPas(argon2bindingex.argon2_error_message(i)) = 'Unknown error code' then
      semMsg := semMsg + IntToStr(i) + ' ';
  Checar('todos os códigos têm mensagem', semMsg = '', semMsg);
  Checar('type2string', (StrPas(argon2_type2string(argon2bindingex.Argon2_id, 1)) = 'Argon2id') and
    (StrPas(argon2_type2string(argon2bindingex.Argon2_d, 0)) = 'argon2d'));
end;

procedure TestarConcorrencia;
var
  t: array[0..7] of THashThread;
  i, soma: Integer;
begin
  for i := 0 to High(t) do
    t[i] := THashThread.Create(False);
  soma := 0;
  for i := 0 to High(t) do
  begin
    t[i].WaitFor;
    if Assigned(t[i].FatalException) then
      Inc(soma);
    Inc(soma, t[i].Falhas);
    t[i].Free;
  end;
  ChecarRc('8 threads x 20 iterações', soma, 0);
end;

begin
  // Fonte em UTF-8: ajusta o console para exibir os acentos
  {$IFDEF WINDOWS}
  CpConsole := GetConsoleOutputCP;
  SetConsoleOutputCP(CP_UTF8);
  {$ENDIF}
  SetMultiByteConversionCodePage(CP_UTF8);
  SetTextCodePage(Output, CP_UTF8);

  WriteLn('DLL: ', argon2bindingex.ARGON2_LIB);
  TestarLayout;
  TestarVetores;
  TestarVetoresOficiais;
  TestarContexto;
  TestarEncoded;
  TestarErros;
  TestarConcorrencia;
  WriteLn(Total - Falhas, '/', Total, ' testes passaram');
  Flush(Output);
  {$IFDEF WINDOWS}
  if CpConsole <> 0 then
    SetConsoleOutputCP(CpConsole);
  {$ENDIF}
  if Falhas > 0 then
    Halt(1);
end.
