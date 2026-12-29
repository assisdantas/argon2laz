unit argon2helper;

{ Camada de alto nível sobre argon2bindingex.

  - O salt é gerado a cada hash pelo gerador criptográfico do sistema.
  - Senhas em RawByteString/AnsiString são usadas byte a byte, sem conversão:
    passe sempre a mesma codificação (de preferência UTF-8). Senhas em
    UnicodeString são convertidas para UTF-8.
  - Falhas geram EArgon2Error; nunca são confundidas com senha incorreta. }

{$mode objfpc}{$H+}
{$codepage utf8}

interface

uses
  SysUtils;

const
  ARGON2_ENCODED_V10 = $10;
  ARGON2_ENCODED_V13 = $13;

type
  // Mesma ordem de TArgon2Type
  TArgon2Variant = (avArgon2d, avArgon2i, avArgon2id);

  TArgon2Profile = (
    apDevelopment,   // 19 MiB, t=2, p=1: mínimo recomendado pela OWASP
    apDesktop,       // 64 MiB, t=3, p=4: 2ª opção da RFC 9106 (padrão)
    apServer,        // 46 MiB, t=1, p=1: OWASP, menos CPU por login
    apHighSecurity   // 2 GiB,  t=1, p=4: 1ª opção da RFC 9106 (só 64 bits)
  );

  TArgon2Options = record
    Variant: TArgon2Variant;
    TimeCost: Cardinal;      // iterações
    MemoryCost: Cardinal;    // KiB
    Parallelism: Cardinal;   // lanes e threads
    HashLength: Cardinal;    // bytes
    SaltLength: Cardinal;    // bytes
  end;

  // Dados públicos contidos em um hash codificado
  TArgon2HashInfo = record
    Variant: TArgon2Variant;
    Version: Cardinal;
    TimeCost: Cardinal;
    MemoryCost: Cardinal;
    Parallelism: Cardinal;
    HashLength: Cardinal;
    SaltLength: Cardinal;
  end;

  { Limites aplicados antes de verificar. Os custos vêm do próprio hash: sem
    limites, um hash adulterado poderia esgotar CPU, memória ou threads. }
  TArgon2Limits = record
    MaxTimeCost: Cardinal;
    MaxMemoryCost: Cardinal; // KiB
    MaxParallelism: Cardinal;
    MinHashLength: Cardinal;
    MaxHashLength: Cardinal;
    MaxSaltLength: Cardinal;
  end;

  TArgon2VerifyResult = (
    vrOk,
    vrMismatch,        // senha incorreta
    vrInvalidHash,     // hash malformado ou versão desconhecida
    vrLimitExceeded,   // parâmetros do hash fora de TArgon2Limits
    vrError            // falha operacional (memória, threads...)
  );

  EArgon2Error = class(Exception)
  private
    FErrorCode: Integer;
  public
    constructor CreateCode(const Msg: string; ACode: Integer);
    // Código ARGON2_* da biblioteca; 0 se a falha não veio dela
    property ErrorCode: Integer read FErrorCode;
  end;

// Configuração ---------------------------------------------------------------

function Argon2DefaultOptions: TArgon2Options;
function Argon2ProfileOptions(Profile: TArgon2Profile): TArgon2Options;
// Gera EArgon2Error se as opções forem inválidas ou fracas demais
procedure Argon2ValidateOptions(const Options: TArgon2Options);

function Argon2DefaultLimits: TArgon2Limits;
// Limites padrão, ampliados se necessário para aceitar hashes de Options
function Argon2LimitsFor(const Options: TArgon2Options): TArgon2Limits;

// Hash -----------------------------------------------------------------------

function Argon2GenerateSalt(Length: Cardinal = 16): TBytes;

function Argon2HashPassword(const Password: RawByteString): AnsiString; overload;
function Argon2HashPassword(const Password: RawByteString;
  const Options: TArgon2Options): AnsiString; overload;
function Argon2HashPassword(const Password: UnicodeString): AnsiString; overload;
function Argon2HashPassword(const Password: UnicodeString;
  const Options: TArgon2Options): AnsiString; overload;

// Verificação ----------------------------------------------------------------

// False somente para senha incorreta; qualquer outra falha gera EArgon2Error
function Argon2VerifyPassword(const Password: RawByteString;
  const EncodedHash: AnsiString): Boolean; overload;
function Argon2VerifyPassword(const Password: RawByteString;
  const EncodedHash: AnsiString; const Limits: TArgon2Limits): Boolean; overload;
function Argon2VerifyPassword(const Password: UnicodeString;
  const EncodedHash: AnsiString): Boolean; overload;
function Argon2VerifyPassword(const Password: UnicodeString;
  const EncodedHash: AnsiString; const Limits: TArgon2Limits): Boolean; overload;

// Mesma verificação, sem exceções. ErrorCode recebe o código da biblioteca, ou
// 0 em vrLimitExceeded: decida sempre pelo resultado, não pelo código
function Argon2TryVerify(const Password: RawByteString;
  const EncodedHash: AnsiString; const Limits: TArgon2Limits;
  out ErrorCode: Integer): TArgon2VerifyResult; overload;
function Argon2TryVerify(const Password: UnicodeString;
  const EncodedHash: AnsiString; const Limits: TArgon2Limits;
  out ErrorCode: Integer): TArgon2VerifyResult; overload;

// Inspeção -------------------------------------------------------------------

function Argon2TryParseHash(const EncodedHash: AnsiString;
  out Info: TArgon2HashInfo): Boolean;

{ True se o hash foi gerado com variante, versão, custos ou tamanho de hash
  diferentes de Options, ou com salt menor. Custos são comparados por igualdade
  porque memória e iterações se compensam. Chame após uma verificação
  bem-sucedida e gere um novo hash. Hash malformado gera EArgon2Error. }
function Argon2NeedsRehash(const EncodedHash: AnsiString;
  const Options: TArgon2Options): Boolean;

// Mensagem da biblioteca (em inglês) para um código ARGON2_*
function Argon2ErrorText(ErrorCode: Integer): string;

implementation

uses
  {$IFNDEF WINDOWS}Classes,{$ENDIF}
  argon2bindingex;

const
  MIN_SALT = 16;
  MIN_HASH = 16;

{$IFDEF WINDOWS}
const
  BCRYPT_USE_SYSTEM_PREFERRED_RNG = 2;

function BCryptGenRandom(hAlgorithm: Pointer; pbBuffer: PByte;
  cbBuffer, dwFlags: LongWord): LongInt; stdcall; external 'bcrypt.dll';
{$ENDIF}

constructor EArgon2Error.CreateCode(const Msg: string; ACode: Integer);
begin
  if ACode <> 0 then
    inherited CreateFmt('%s (%d: %s)', [Msg, ACode, Argon2ErrorText(ACode)])
  else
    inherited Create(Msg);
  FErrorCode := ACode;
end;

function Argon2ErrorText(ErrorCode: Integer): string;
begin
  Result := StrPas(argon2_error_message(ErrorCode));
end;

// Zera uma cópia interna; FillChar é chamada da RTL e o FPC não a elimina
procedure Wipe(var S: RawByteString);
begin
  if S <> '' then
  begin
    UniqueString(AnsiString(S));
    FillChar(S[1], Length(S), 0);
    S := '';
  end;
end;

{ Configuração }

function Argon2DefaultOptions: TArgon2Options;
begin
  Result := Argon2ProfileOptions(apDesktop);
end;

function Argon2ProfileOptions(Profile: TArgon2Profile): TArgon2Options;

  procedure Costs(M, T, P: Cardinal);
  begin
    Result.MemoryCost := M;
    Result.TimeCost := T;
    Result.Parallelism := P;
  end;

begin
  Result.Variant := avArgon2id;
  Result.HashLength := 32;
  Result.SaltLength := 16;
  case Profile of
    apDevelopment:  Costs(19456, 2, 1);
    apServer:       Costs(47104, 1, 1);
    apHighSecurity: Costs(2097152, 1, 4);
  else
    Costs(65536, 3, 4);
  end;
end;

procedure Argon2ValidateOptions(const Options: TArgon2Options);

  procedure Fail(const Msg: string);
  begin
    raise EArgon2Error.CreateCode(
      Format('Opções do Argon2 inválidas: %s', [Msg]), 0);
  end;

begin
  if Options.TimeCost < ARGON2_MIN_TIME then
    Fail('TimeCost deve ser pelo menos 1');
  if (Options.Parallelism < ARGON2_MIN_LANES) or (Options.Parallelism > 255) then
    Fail('Parallelism deve estar entre 1 e 255');
  if Options.MemoryCost < ARGON2_MIN_MEMORY * Options.Parallelism then
    Fail('MemoryCost deve ser pelo menos 8 KiB por lane');
  {$IFNDEF CPU64}
  if Options.MemoryCost >= ARGON2_MAX_MEMORY then
    Fail('MemoryCost não cabe em um processo de 32 bits');
  {$ENDIF}
  if (Options.SaltLength < MIN_SALT) or (Options.SaltLength > 1024) then
    Fail('SaltLength deve estar entre 16 e 1024 bytes');
  if (Options.HashLength < MIN_HASH) or (Options.HashLength > 1024) then
    Fail('HashLength deve estar entre 16 e 1024 bytes');
end;

function Argon2DefaultLimits: TArgon2Limits;
begin
  Result.MaxTimeCost := 16;
  Result.MaxMemoryCost := 262144;
  Result.MaxParallelism := 16;
  Result.MinHashLength := MIN_HASH;
  Result.MaxHashLength := 64;
  Result.MaxSaltLength := 64;
end;

function Argon2LimitsFor(const Options: TArgon2Options): TArgon2Limits;

  procedure Grow(var Limit: Cardinal; Value: Cardinal);
  begin
    if Value > Limit then
      Limit := Value;
  end;

begin
  Result := Argon2DefaultLimits;
  Grow(Result.MaxTimeCost, Options.TimeCost);
  Grow(Result.MaxMemoryCost, Options.MemoryCost);
  Grow(Result.MaxParallelism, Options.Parallelism);
  Grow(Result.MaxHashLength, Options.HashLength);
  Grow(Result.MaxSaltLength, Options.SaltLength);
end;

{ Hash }

function Argon2GenerateSalt(Length: Cardinal): TBytes;
{$IFDEF WINDOWS}
var
  Status: LongInt;
{$ELSE}
var
  Source: TFileStream;
{$ENDIF}
begin
  Result := nil;
  if (Length < ARGON2_MIN_SALT_LENGTH) or (Length > 1024) then
    raise EArgon2Error.CreateCode('Tamanho de salt inválido', 0);
  SetLength(Result, Length);
  {$IFDEF WINDOWS}
  Status := BCryptGenRandom(nil, @Result[0], Length, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  if Status <> 0 then
    raise EArgon2Error.CreateCode(
      'BCryptGenRandom falhou: 0x' + IntToHex(Status, 8), 0);
  {$ELSE}
  Source := TFileStream.Create('/dev/urandom', fmOpenRead or fmShareDenyNone);
  try
    Source.ReadBuffer(Result[0], Length); // exceção se a leitura for parcial
  finally
    Source.Free;
  end;
  {$ENDIF}
end;

function Argon2HashPassword(const Password: RawByteString;
  const Options: TArgon2Options): AnsiString;
var
  Salt: TBytes;
  Size: NativeUInt;
  Code: Integer;
begin
  Argon2ValidateOptions(Options);
  Salt := Argon2GenerateSalt(Options.SaltLength);
  Result := '';
  Size := argon2_encodedlen(Options.TimeCost, Options.MemoryCost,
    Options.Parallelism, Options.SaltLength, Options.HashLength,
    TArgon2Type(Ord(Options.Variant)));
  SetLength(Result, Size); // Size já inclui o #0
  Code := argon2_hash(Options.TimeCost, Options.MemoryCost, Options.Parallelism,
    PAnsiChar(Password), System.Length(Password), @Salt[0], System.Length(Salt),
    nil, Options.HashLength, PAnsiChar(Result), Size,
    TArgon2Type(Ord(Options.Variant)), ARGON2_VERSION_13);
  if Code <> ARGON2_OK then
    raise EArgon2Error.CreateCode('Falha ao gerar o hash', Code);
  SetLength(Result, StrLen(PAnsiChar(Result)));
end;

function Argon2HashPassword(const Password: RawByteString): AnsiString;
begin
  Result := Argon2HashPassword(Password, Argon2DefaultOptions);
end;

function Argon2HashPassword(const Password: UnicodeString;
  const Options: TArgon2Options): AnsiString;
var
  Utf8: RawByteString;
begin
  Utf8 := UTF8Encode(Password);
  try
    Result := Argon2HashPassword(Utf8, Options);
  finally
    Wipe(Utf8);
  end;
end;

function Argon2HashPassword(const Password: UnicodeString): AnsiString;
begin
  Result := Argon2HashPassword(Password, Argon2DefaultOptions);
end;

{ Inspeção }

function Argon2TryParseHash(const EncodedHash: AnsiString;
  out Info: TArgon2HashInfo): Boolean;
var
  Index: Integer;

  function Accept(const Text: AnsiString): Boolean;
  begin
    Result := Copy(EncodedHash, Index, Length(Text)) = Text;
    if Result then
      Inc(Index, Length(Text));
  end;

  // Decimal sem sinal e sem zeros à esquerda, como a biblioteca C exige
  function Number(out Value: Cardinal): Boolean;
  var
    Start: Integer;
    Acc: QWord;
  begin
    Start := Index;
    Acc := 0;
    while (Index <= Length(EncodedHash)) and (EncodedHash[Index] in ['0'..'9']) do
    begin
      Acc := Acc * 10 + QWord(Ord(EncodedHash[Index]) - Ord('0'));
      if Acc > High(Cardinal) then
        Exit(False);
      Inc(Index);
    end;
    Value := Cardinal(Acc);
    Result := (Index > Start) and
      ((EncodedHash[Start] <> '0') or (Index = Start + 1));
  end;

  // Base64 sem preenchimento; retorna a quantidade de bytes representada
  function Base64Size(out Size: Cardinal): Boolean;
  var
    Start, Count: Integer;
  begin
    Start := Index;
    while (Index <= Length(EncodedHash)) and
      (EncodedHash[Index] in ['A'..'Z', 'a'..'z', '0'..'9', '+', '/']) do
      Inc(Index);
    Count := Index - Start;
    Size := Cardinal(Int64(Count) * 3 div 4);
    Result := (Count > 0) and (Count mod 4 <> 1);
  end;

begin
  FillChar(Info, SizeOf(Info), 0);
  Index := 1;
  Result := False;
  if Accept('$argon2id$') then
    Info.Variant := avArgon2id
  else if Accept('$argon2i$') then
    Info.Variant := avArgon2i
  else if Accept('$argon2d$') then
    Info.Variant := avArgon2d
  else
    Exit;

  // Hashes da versão 1.0 podem não trazer o campo v=
  Info.Version := ARGON2_ENCODED_V10;
  if Accept('v=') and not (Number(Info.Version) and Accept('$')) then
    Exit;
  if (Info.Version <> ARGON2_ENCODED_V10) and (Info.Version <> ARGON2_ENCODED_V13) then
    Exit;

  Result := Accept('m=') and Number(Info.MemoryCost) and
    Accept(',t=') and Number(Info.TimeCost) and
    Accept(',p=') and Number(Info.Parallelism) and
    Accept('$') and Base64Size(Info.SaltLength) and
    Accept('$') and Base64Size(Info.HashLength) and
    (Index = Length(EncodedHash) + 1);
end;

function Argon2NeedsRehash(const EncodedHash: AnsiString;
  const Options: TArgon2Options): Boolean;
var
  Info: TArgon2HashInfo;
begin
  Argon2ValidateOptions(Options);
  if not Argon2TryParseHash(EncodedHash, Info) then
    raise EArgon2Error.CreateCode('Hash malformado', ARGON2_DECODING_FAIL);
  Result := (Info.Variant <> Options.Variant) or
    (Info.Version <> ARGON2_ENCODED_V13) or
    (Info.MemoryCost <> Options.MemoryCost) or
    (Info.TimeCost <> Options.TimeCost) or
    (Info.Parallelism <> Options.Parallelism) or
    (Info.HashLength <> Options.HashLength) or
    (Info.SaltLength < Options.SaltLength);
end;

{ Verificação }

function Argon2TryVerify(const Password: RawByteString;
  const EncodedHash: AnsiString; const Limits: TArgon2Limits;
  out ErrorCode: Integer): TArgon2VerifyResult;
var
  Info: TArgon2HashInfo;
begin
  ErrorCode := ARGON2_DECODING_FAIL;
  if not Argon2TryParseHash(EncodedHash, Info) then
    Exit(vrInvalidHash);

  if (Info.TimeCost > Limits.MaxTimeCost) or
    (Info.MemoryCost > Limits.MaxMemoryCost) or
    (Info.Parallelism > Limits.MaxParallelism) or
    (Info.HashLength < Limits.MinHashLength) or
    (Info.HashLength > Limits.MaxHashLength) or
    (Info.SaltLength > Limits.MaxSaltLength) then
  begin
    ErrorCode := 0; // recusado aqui, antes de chamar a biblioteca
    Exit(vrLimitExceeded);
  end;

  ErrorCode := argon2_verify(PAnsiChar(EncodedHash), PAnsiChar(Password),
    Length(Password), TArgon2Type(Ord(Info.Variant)));
  case ErrorCode of
    ARGON2_OK:
      Result := vrOk;
    ARGON2_VERIFY_MISMATCH:
      Result := vrMismatch;
    ARGON2_DECODING_FAIL, ARGON2_DECODING_LENGTH_FAIL, ARGON2_SALT_TOO_SHORT,
    ARGON2_OUTPUT_TOO_SHORT, ARGON2_TIME_TOO_SMALL, ARGON2_MEMORY_TOO_LITTLE,
    ARGON2_LANES_TOO_FEW:
      Result := vrInvalidHash;
  else
    Result := vrError;
  end;
end;

function Argon2TryVerify(const Password: UnicodeString;
  const EncodedHash: AnsiString; const Limits: TArgon2Limits;
  out ErrorCode: Integer): TArgon2VerifyResult;
var
  Utf8: RawByteString;
begin
  Utf8 := UTF8Encode(Password);
  try
    Result := Argon2TryVerify(Utf8, EncodedHash, Limits, ErrorCode);
  finally
    Wipe(Utf8);
  end;
end;

function ToBoolean(Outcome: TArgon2VerifyResult; Code: Integer): Boolean;
begin
  case Outcome of
    vrOk:
      Result := True;
    vrMismatch:
      Result := False;
    vrInvalidHash:
      raise EArgon2Error.CreateCode('Hash inválido', Code);
    vrLimitExceeded:
      raise EArgon2Error.CreateCode(
        'Parâmetros do hash fora dos limites aceitos', Code);
  else
    raise EArgon2Error.CreateCode('Falha ao verificar a senha', Code);
  end;
end;

function Argon2VerifyPassword(const Password: RawByteString;
  const EncodedHash: AnsiString; const Limits: TArgon2Limits): Boolean;
var
  Outcome: TArgon2VerifyResult;
  Code: Integer;
begin
  Outcome := Argon2TryVerify(Password, EncodedHash, Limits, Code);
  Result := ToBoolean(Outcome, Code);
end;

function Argon2VerifyPassword(const Password: RawByteString;
  const EncodedHash: AnsiString): Boolean;
begin
  Result := Argon2VerifyPassword(Password, EncodedHash, Argon2DefaultLimits);
end;

function Argon2VerifyPassword(const Password: UnicodeString;
  const EncodedHash: AnsiString; const Limits: TArgon2Limits): Boolean;
var
  Outcome: TArgon2VerifyResult;
  Code: Integer;
begin
  Outcome := Argon2TryVerify(Password, EncodedHash, Limits, Code);
  Result := ToBoolean(Outcome, Code);
end;

function Argon2VerifyPassword(const Password: UnicodeString;
  const EncodedHash: AnsiString): Boolean;
begin
  Result := Argon2VerifyPassword(Password, EncodedHash, Argon2DefaultLimits);
end;

end.
