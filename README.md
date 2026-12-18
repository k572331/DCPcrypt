# DCPcrypt
     =-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=
     =       DCPcrypt Cryptographic Component Library v2       =
     =          Copyright (c) 1999-2009 David Barton           =
     =             http://www.cityinthesky.co.uk/              =
     =               crypto@cityinthesky.co.uk                 =
     =-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=-=

## Win64 fix (fork)

This fork fixes 64-bit pointer arithmetic (`longword(@X)+n` casts truncated pointers under Win64 and caused access violations, e.g. in `TDCP_twofish.SelfTest`) in `DCPcrypt2.pas`, `DCPblockciphers.pas` and all ciphers, a Thin-ICE key schedule overrun, a MARS key schedule unsigned-index bug, and hash self tests that hashed UTF-16 instead of ANSI strings. `Tests\DCPSelfTest.dpr` is a console test (self tests, test vectors, cipher mode roundtrips) that yields identical output on Win32 and Win64.
