unit argon2bindingex;

{$mode objfpc}{$H+}
// Layout da ABI C, independente das opções de compilação do projeto
{$PACKENUM 4}
{$PACKRECORDS C}
{$IFDEF DARWIN}
  // No macOS, `external` sozinho não informa a biblioteca ao linker
  {$LINKLIB argon2}
{$ENDIF}

interface

const
{$IFDEF WINDOWS}
  {$IFDEF CPU64}
    ARGON2_LIB = 'argon2_64.dll';
  {$ELSE}
    ARGON2_LIB = 'argon2_32.dll';
  {$ENDIF}
{$ENDIF}
{$IFDEF LINUX}
  ARGON2_LIB = 'libargon2.so.1';
{$ENDIF}
{$IFDEF DARWIN}
  ARGON2_LIB = 'libargon2.dylib';
{$ENDIF}

const
  ARGON2_OK                  = 0;
  ARGON2_VERSION_10          = $10;
  ARGON2_VERSION_13          = $13;
  ARGON2_VERSION_NUMBER      = ARGON2_VERSION_13;

  // Limites da biblioteca C
  ARGON2_MIN_LANES           = 1;
  ARGON2_MAX_LANES           = $FFFFFF;
  ARGON2_MIN_THREADS         = 1;
  ARGON2_MAX_THREADS         = $FFFFFF;
  ARGON2_SYNC_POINTS         = 4;
  ARGON2_MIN_OUTLEN          = 4;
  ARGON2_MIN_MEMORY          = 2 * ARGON2_SYNC_POINTS; // em KiB, por lane
  ARGON2_MAX_MEMORY          = {$IFDEF CPU64}$FFFFFFFF{$ELSE}$200000{$ENDIF}; // em KiB
  ARGON2_MIN_TIME            = 1;
  ARGON2_MIN_SALT_LENGTH     = 8;

  // Flags de TArgon2Context: a biblioteca zera a senha/secret do chamador
  ARGON2_DEFAULT_FLAGS       = 0;
  ARGON2_FLAG_CLEAR_PASSWORD = 1;
  ARGON2_FLAG_CLEAR_SECRET   = 2;

  // Códigos de erro
  ARGON2_OUTPUT_PTR_NULL     = -1;
  ARGON2_OUTPUT_TOO_SHORT    = -2;
  ARGON2_OUTPUT_TOO_LONG     = -3;
  ARGON2_PWD_TOO_SHORT       = -4;
  ARGON2_PWD_TOO_LONG        = -5;
  ARGON2_SALT_TOO_SHORT      = -6;
  ARGON2_SALT_TOO_LONG       = -7;
  ARGON2_AD_TOO_SHORT        = -8;
  ARGON2_AD_TOO_LONG         = -9;
  ARGON2_SECRET_TOO_SHORT    = -10;
  ARGON2_SECRET_TOO_LONG     = -11;
  ARGON2_TIME_TOO_SMALL      = -12;
  ARGON2_TIME_TOO_LARGE      = -13;
  ARGON2_MEMORY_TOO_LITTLE   = -14;
  ARGON2_MEMORY_TOO_MUCH     = -15;
  ARGON2_LANES_TOO_FEW       = -16;
  ARGON2_LANES_TOO_MANY      = -17;
  ARGON2_PWD_PTR_MISMATCH    = -18;
  ARGON2_SALT_PTR_MISMATCH   = -19;
  ARGON2_SECRET_PTR_MISMATCH = -20;
  ARGON2_AD_PTR_MISMATCH     = -21;
  ARGON2_MEMORY_ALLOCATION_ERROR = -22;
  ARGON2_FREE_MEMORY_CBK_NULL    = -23;
  ARGON2_ALLOCATE_MEMORY_CBK_NULL = -24;
  ARGON2_INCORRECT_PARAMETER = -25;
  ARGON2_INCORRECT_TYPE      = -26;
  ARGON2_OUT_PTR_MISMATCH    = -27;
  ARGON2_THREADS_TOO_FEW     = -28;
  ARGON2_THREADS_TOO_MANY    = -29;
  ARGON2_MISSING_ARGS        = -30;
  ARGON2_ENCODING_FAIL       = -31;
  ARGON2_DECODING_FAIL       = -32;
  ARGON2_THREAD_FAIL         = -33;
  ARGON2_DECODING_LENGTH_FAIL = -34;
  ARGON2_VERIFY_MISMATCH     = -35;

type
  TArgon2Type = (
    Argon2_d  = 0,
    Argon2_i  = 1,
    Argon2_id = 2
  );

  TArgon2Version = (
    ARGON2_VER_10 = $10,
    ARGON2_VER_13 = $13
  );

  // Callbacks de memória customizados
  TAllocateMemoryFunc = function(memory: PPointer; bytes_to_allocate: NativeUInt): Integer; cdecl;
  TFreeMemoryFunc     = procedure(memory: Pointer; bytes_to_allocate: NativeUInt); cdecl;

  // Estrutura de contexto completo
  TArgon2Context = record
    out_    : PByte;        // buffer de saída
    outlen  : LongWord;     // tamanho da saída
    pwd     : PByte;        // senha
    pwdlen  : LongWord;     // tamanho da senha
    salt    : PByte;        // salt
    saltlen : LongWord;     // tamanho do salt
    secret  : PByte;        // chave secreta opcional
    secretlen: LongWord;    // tamanho da chave secreta
    ad      : PByte;        // dados adicionais opcionais
    adlen   : LongWord;     // tamanho dos dados adicionais
    t_cost  : LongWord;     // número de iterações
    m_cost  : LongWord;     // memória em KB
    lanes   : LongWord;     // número de lanes (paralelismo interno)
    threads : LongWord;     // número de threads
    version : LongWord;     // versão do argon2
    allocate_cbk: TAllocateMemoryFunc; // alocador customizado (nil = padrão)
    free_cbk    : TFreeMemoryFunc;     // liberador customizado (nil = padrão)
    flags   : LongWord;     // flags opcionais
  end;
  PArgon2Context = ^TArgon2Context;

// =============================================================================
// Funções de alto nível — Hash encoded (string pronta para armazenar)
// =============================================================================

function argon2i_hash_encoded(
  t_cost     : LongWord;
  m_cost     : LongWord;
  parallelism: LongWord;
  pwd        : Pointer;
  pwdlen     : NativeUInt;
  salt       : Pointer;
  saltlen    : NativeUInt;
  hashlen    : NativeUInt;
  encoded    : PAnsiChar;
  encodedlen : NativeUInt
): Integer; cdecl; external ARGON2_LIB;

function argon2d_hash_encoded(
  t_cost     : LongWord;
  m_cost     : LongWord;
  parallelism: LongWord;
  pwd        : Pointer;
  pwdlen     : NativeUInt;
  salt       : Pointer;
  saltlen    : NativeUInt;
  hashlen    : NativeUInt;
  encoded    : PAnsiChar;
  encodedlen : NativeUInt
): Integer; cdecl; external ARGON2_LIB;

function argon2id_hash_encoded(
  t_cost     : LongWord;
  m_cost     : LongWord;
  parallelism: LongWord;
  pwd        : Pointer;
  pwdlen     : NativeUInt;
  salt       : Pointer;
  saltlen    : NativeUInt;
  hashlen    : NativeUInt;
  encoded    : PAnsiChar;
  encodedlen : NativeUInt
): Integer; cdecl; external ARGON2_LIB;

// =============================================================================
// Funções de alto nível — Hash raw (bytes puros)
// =============================================================================

function argon2i_hash_raw(
  t_cost     : LongWord;
  m_cost     : LongWord;
  parallelism: LongWord;
  pwd        : Pointer;
  pwdlen     : NativeUInt;
  salt       : Pointer;
  saltlen    : NativeUInt;
  hash       : Pointer;
  hashlen    : NativeUInt
): Integer; cdecl; external ARGON2_LIB;

function argon2d_hash_raw(
  t_cost     : LongWord;
  m_cost     : LongWord;
  parallelism: LongWord;
  pwd        : Pointer;
  pwdlen     : NativeUInt;
  salt       : Pointer;
  saltlen    : NativeUInt;
  hash       : Pointer;
  hashlen    : NativeUInt
): Integer; cdecl; external ARGON2_LIB;

function argon2id_hash_raw(
  t_cost     : LongWord;
  m_cost     : LongWord;
  parallelism: LongWord;
  pwd        : Pointer;
  pwdlen     : NativeUInt;
  salt       : Pointer;
  saltlen    : NativeUInt;
  hash       : Pointer;
  hashlen    : NativeUInt
): Integer; cdecl; external ARGON2_LIB;

// =============================================================================
// Funções de alto nível — Verificação
// =============================================================================

function argon2i_verify(
  encoded: PAnsiChar;
  pwd    : Pointer;
  pwdlen : NativeUInt
): Integer; cdecl; external ARGON2_LIB;

function argon2d_verify(
  encoded: PAnsiChar;
  pwd    : Pointer;
  pwdlen : NativeUInt
): Integer; cdecl; external ARGON2_LIB;

function argon2id_verify(
  encoded: PAnsiChar;
  pwd    : Pointer;
  pwdlen : NativeUInt
): Integer; cdecl; external ARGON2_LIB;

// =============================================================================
// Função genérica — Hash (qualquer tipo)
// =============================================================================

function argon2_hash(
  t_cost     : LongWord;
  m_cost     : LongWord;
  parallelism: LongWord;
  pwd        : Pointer;
  pwdlen     : NativeUInt;
  salt       : Pointer;
  saltlen    : NativeUInt;
  hash       : Pointer;
  hashlen    : NativeUInt;
  encoded    : PAnsiChar;
  encodedlen : NativeUInt;
  atype      : TArgon2Type;
  version    : LongWord
): Integer; cdecl; external ARGON2_LIB;

// =============================================================================
// Função genérica — Verificação (qualquer tipo)
// =============================================================================

function argon2_verify(
  encoded: PAnsiChar;
  pwd    : Pointer;
  pwdlen : NativeUInt;
  atype  : TArgon2Type
): Integer; cdecl; external ARGON2_LIB;

// =============================================================================
// Funções de baixo nível — Contexto completo
// =============================================================================

function argon2d_ctx(context: PArgon2Context): Integer;
  cdecl; external ARGON2_LIB;

function argon2i_ctx(context: PArgon2Context): Integer;
  cdecl; external ARGON2_LIB;

function argon2id_ctx(context: PArgon2Context): Integer;
  cdecl; external ARGON2_LIB;

function argon2_ctx(context: PArgon2Context; atype: TArgon2Type): Integer;
  cdecl; external ARGON2_LIB;

// =============================================================================
// Funções de baixo nível — Verificação por contexto
// =============================================================================

function argon2d_verify_ctx(
  context: PArgon2Context;
  hash   : PAnsiChar
): Integer; cdecl; external ARGON2_LIB;

function argon2i_verify_ctx(
  context: PArgon2Context;
  hash   : PAnsiChar
): Integer; cdecl; external ARGON2_LIB;

function argon2id_verify_ctx(
  context: PArgon2Context;
  hash   : PAnsiChar
): Integer; cdecl; external ARGON2_LIB;

function argon2_verify_ctx(
  context: PArgon2Context;
  hash   : PAnsiChar;
  atype  : TArgon2Type
): Integer; cdecl; external ARGON2_LIB;

// =============================================================================
// Utilitários
// =============================================================================

// Retorna mensagem de erro legível
function argon2_error_message(
  error_code: Integer
): PAnsiChar; cdecl; external ARGON2_LIB;

// Calcula tamanho necessário do buffer encoded
function argon2_encodedlen(
  t_cost     : LongWord;
  m_cost     : LongWord;
  parallelism: LongWord;
  saltlen    : LongWord;
  hashlen    : LongWord;
  atype      : TArgon2Type
): NativeUInt; cdecl; external ARGON2_LIB;

// Retorna string do tipo ("Argon2d", "Argon2i", "Argon2id")
function argon2_type2string(
  atype         : TArgon2Type;
  uppercase     : Integer
): PAnsiChar; cdecl; external ARGON2_LIB;

implementation
end.
