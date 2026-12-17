import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import bookbender as L


def check(name, cond):
    if not cond:
        raise SystemExit("FAIL: " + name)
    print("PASS " + name)


# --- AES-256 (FIPS-197 C.3 vector) ---
key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
ct = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
pt = bytes.fromhex("00112233445566778899aabbccddeeff")
rks = L._expand_key(key)
check("AES-256 block decrypt", L._aes_decrypt_block(ct, rks) == pt)
check("AES-256 CBC decrypt (zero IV, PKCS#7 no-op)",
      L.aes_cbc_decrypt(bytes(16) + ct, key) == pt)

# --- BLAKE3 (official test vectors) ---
check("BLAKE3('')", L.blake(b"", 32).hex() ==
      "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
check("BLAKE3('abc')", L.blake(b"abc", 32).hex() ==
      "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85")
check("BLAKE3 XOF prefix == hash", L.blake(b"abc", 64)[:32] == L.blake(b"abc", 32))

# --- Optional end-to-end check against real samples (profile-2.9) ---
samples = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples")
lic_path = os.path.join(samples, "The_Nerd_Reich.lcpl")
pw_path = os.path.join(samples, "lcpl_code.txt")
if os.path.exists(lic_path) and os.path.exists(pw_path):
    lic = L.parse_license(open(lic_path, encoding="utf-8").read())
    passphrase = open(pw_path, encoding="utf-8").read().strip()
    print("license id:", lic["id"], "profile:", lic["encryption"]["profile"])
    try:
        L.derive_content_key(lic, "definitely-wrong")
        raise SystemExit("FAIL: wrong-passphrase accepted")
    except L.LcpError as err:
        check("wrong-passphrase rejected", True)
        print("  ", err)
    ck = L.derive_content_key(lic, passphrase)
    check("content key derived (32 bytes)", len(ck) == 32)
    print("content key:", ck.hex())
else:
    print("SKIP end-to-end key derivation (no sample license/passphrase in samples/)")

print("ALL CRYPTO TESTS OK")
