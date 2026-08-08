unit argon2binding;

{$mode objfpc}{$H+}

interface

const
  {$IFDEF WINDOWS}
    {$IFDEF CPU64}
	  ARGON2_LIB = 'argon2_64.dll';
    {$ELSE}
	  ARGON2_LIB = 'argon2_32.dll';
    {$ENDIF}
  {$ENDIF}
  ARGON2_OK  = 0;
  ARGON2_VERSION_13 = $13;

type
  TArgon2Type = (
    Argon2_d  = 0,
    Argon2_i  = 1,
    Argon2_id = 2
  );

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

function argon2_verify(
  encoded: PAnsiChar;
  pwd    : Pointer;
  pwdlen : NativeUInt;
  atype  : TArgon2Type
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

function argon2id_verify(
  encoded: PAnsiChar;
  pwd    : Pointer;
  pwdlen : NativeUInt
): Integer; cdecl; external ARGON2_LIB;

function argon2_encodedlen(
  t_cost     : LongWord;
  m_cost     : LongWord;
  parallelism: LongWord;
  saltlen    : LongWord;
  hashlen    : LongWord;
  atype      : TArgon2Type
): NativeUInt; cdecl; external ARGON2_LIB;

function argon2_error_message(
  error_code: Integer
): PAnsiChar; cdecl; external ARGON2_LIB;

implementation
end.
