program DCPSelfTest;
{ Console test: runs SelfTest of all ciphers and hashes, prints deterministic
  test vectors (to diff Win32 against Win64) and does mode roundtrips.
  Exit code 0 = everything passed. }

{$APPTYPE CONSOLE}

uses
  SysUtils,
  DCPcrypt2, DCPblockciphers,
  DCPblowfish, DCPcast128, DCPcast256, DCPdes, DCPgost, DCPice, DCPidea,
  DCPmars, DCPmisty1, DCPrc2, DCPrc4, DCPrc5, DCPrc6, DCPrijndael,
  DCPserpent, DCPtea, DCPtwofish,
  DCPhaval, DCPmd4, DCPmd5, DCPripemd128, DCPripemd160, DCPsha1, DCPsha256,
  DCPsha512, DCPtiger;

const
  Ciphers: array[0..19] of TDCP_cipherclass = (
    TDCP_blowfish, TDCP_cast128, TDCP_cast256, TDCP_des, TDCP_3des, TDCP_gost,
    TDCP_ice, TDCP_thinice, TDCP_ice2, TDCP_idea, TDCP_mars, TDCP_misty1,
    TDCP_rc2, TDCP_rc4, TDCP_rc5, TDCP_rc6, TDCP_rijndael, TDCP_serpent,
    TDCP_tea, TDCP_twofish);
  Hashes: array[0..9] of TDCP_hashclass = (
    TDCP_haval, TDCP_md4, TDCP_md5, TDCP_ripemd128, TDCP_ripemd160,
    TDCP_sha1, TDCP_sha256, TDCP_sha384, TDCP_sha512, TDCP_tiger);
  Lens: array[0..3] of integer = (16, 37, 64, 101);

var
  Failures: integer = 0;

function Hex(const Buf; Len: integer): string;
var
  i: integer;
begin
  Result:= '';
  for i:= 0 to Len - 1 do
    Result:= Result + IntToHex(PByte(@Buf)[i], 2);
end;

procedure Check(const Name: string; Ok: boolean);
begin
  if Ok then
    WriteLn('PASS ', Name)
  else
  begin
    WriteLn('FAIL ', Name);
    Inc(Failures);
  end;
end;

procedure TestCipher(C: TDCP_cipherclass);
var
  Key, Plain, Enc, Dec: array[0..255] of byte;
  i, L, KeyBits: integer;
  Cip: TDCP_cipher;
  Name: string;
begin
  Name:= C.GetAlgorithm;
  Check('SelfTest ' + Name, C.SelfTest);
  for i:= 0 to 255 do
  begin
    Key[i]:= (i * 7 + 3) and $FF;
    Plain[i]:= (i * 13 + 5) and $FF;
  end;
  KeyBits:= C.GetMaxKeySize;
  Cip:= C.Create(nil);
  try
    for L in Lens do
    begin
      Cip.Init(Key, KeyBits, nil);
      Cip.Encrypt(Plain, Enc, L);
      WriteLn('VECTOR ', Name, ' len=', L, ' ', Hex(Enc, L));
      Cip.Reset;
      Cip.Decrypt(Enc, Dec, L);
      Check(Format('Roundtrip %s len=%d', [Name, L]), CompareMem(@Plain, @Dec, L));
      Cip.Burn;
    end;
  finally
    Cip.Free;
  end;
end;

procedure TestTwofishModes;
var
  Key, Plain, Enc, Dec: array[0..127] of byte;
  Cip: TDCP_twofish;
  i, L: integer;

  procedure Verify(const Mode: string);
  begin
    WriteLn('VECTOR twofish-', Mode, ' len=', L, ' ', Hex(Enc, L));
    Check(Format('Twofish %s roundtrip len=%d', [Mode, L]), CompareMem(@Plain, @Dec, L));
    Cip.Reset;
  end;

begin
  for i:= 0 to 127 do
  begin
    Key[i]:= i;
    Plain[i]:= 255 - i;
  end;
  Cip:= TDCP_twofish.Create(nil);
  try
    Cip.Init(Key, 256, nil);
    for L in [16, 33, 100] do
    begin
      Cip.EncryptCBC(Plain, Enc, L); Cip.Reset; Cip.DecryptCBC(Enc, Dec, L);
      Verify('CBC');
      Cip.EncryptCFB8bit(Plain, Enc, L); Cip.Reset; Cip.DecryptCFB8bit(Enc, Dec, L);
      Verify('CFB8');
      Cip.EncryptCFBblock(Plain, Enc, L); Cip.Reset; Cip.DecryptCFBblock(Enc, Dec, L);
      Verify('CFBblock');
      Cip.EncryptOFB(Plain, Enc, L); Cip.Reset; Cip.DecryptOFB(Enc, Dec, L);
      Verify('OFB');
      Cip.EncryptCTR(Plain, Enc, L); Cip.Reset; Cip.DecryptCTR(Enc, Dec, L);
      Verify('CTR');
    end;
    Cip.Burn;
  finally
    Cip.Free;
  end;
end;

procedure TestHash(H: TDCP_hashclass);
var
  Obj: TDCP_hash;
  Digest: array[0..63] of byte;
  Data: array[0..299] of byte;
  i: integer;
begin
  Check('SelfTest ' + H.GetAlgorithm, H.SelfTest);
  for i:= 0 to High(Data) do
    Data[i]:= (i * 31 + 1) and $FF;
  Obj:= H.Create(nil);
  try
    Obj.Init;
    Obj.Update(Data, SizeOf(Data));
    Obj.Final(Digest);
    WriteLn('VECTOR ', H.GetAlgorithm, ' ', Hex(Digest, H.GetHashSize div 8));
  finally
    Obj.Free;
  end;
end;

var
  i: integer;
begin
  try
    for i:= Low(Ciphers) to High(Ciphers) do
      TestCipher(Ciphers[i]);
    TestTwofishModes;
    for i:= Low(Hashes) to High(Hashes) do
      TestHash(Hashes[i]);
  except
    on E: Exception do
    begin
      WriteLn('EXCEPTION ', E.ClassName, ': ', E.Message);
      Inc(Failures);
    end;
  end;
  WriteLn('Failures: ', Failures);
  if Failures > 0 then
    ExitCode:= 1;
end.
