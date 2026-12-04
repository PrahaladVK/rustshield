// EICAR antivirus test file: a harmless, industry-standard file used to check
// that antivirus detection works without real malware.
//
// The test file is exactly this 68-byte string at the start of a small file
// (optionally followed by whitespace). Matching only that, rather than the
// string anywhere in a file, keeps source code, notes and archives that merely
// mention it from being flagged. The string is written in hex so this rule file
// does not contain it.
rule EICAR_Test_File {
    meta:
        description = "EICAR standard antivirus test file"
        // Handled like a real threat (quarantined) so the whole pipeline can be tested safely.
        severity    = 10
    strings:
        $eicar = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35
                   34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41
                   52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56
                   49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24
                   48 2B 48 2A }
    condition:
        $eicar at 0 and filesize <= 128
}
