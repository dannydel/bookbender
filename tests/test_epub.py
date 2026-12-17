import base64
import io
import json
import os
import sys
import zipfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import bookbender as L


# --- minimal forward AES (used only to build synthetic encrypted content) ---
def _shift_rows(state):
    out = bytearray(16)
    for c in range(4):
        for r in range(4):
            out[4 * c + r] = state[4 * ((c + r) % 4) + r]
    return bytes(out)


def _sub_bytes(state):
    return bytes(L._SBOX[b] for b in state)


def _mix_columns(state):
    mul = L._gf_mul
    out = bytearray(16)
    for c in range(4):
        s0, s1 = state[4 * c], state[4 * c + 1]
        s2, s3 = state[4 * c + 2], state[4 * c + 3]
        out[4 * c] = mul(s0, 2) ^ mul(s1, 3) ^ s2 ^ s3
        out[4 * c + 1] = s0 ^ mul(s1, 2) ^ mul(s2, 3) ^ s3
        out[4 * c + 2] = s0 ^ s1 ^ mul(s2, 2) ^ mul(s3, 3)
        out[4 * c + 3] = mul(s0, 3) ^ s1 ^ s2 ^ mul(s3, 2)
    return bytes(out)


def _aes_encrypt_block(block, round_keys):
    nr = len(round_keys) - 1
    state = bytes(s ^ k for s, k in zip(block, round_keys[0]))
    for rnd in range(1, nr):
        state = _sub_bytes(state)
        state = _shift_rows(state)
        state = _mix_columns(state)
        state = bytes(s ^ k for s, k in zip(state, round_keys[rnd]))
    state = _sub_bytes(state)
    state = _shift_rows(state)
    state = bytes(s ^ k for s, k in zip(state, round_keys[nr]))
    return state


def aes_cbc_encrypt(plain, key, iv=b"\x00" * 16):
    pad = 16 - (len(plain) % 16)
    plain = plain + bytes([pad]) * pad
    rks = L._expand_key(key)
    fb = iv
    out = bytearray()
    for i in range(0, len(plain), 16):
        blk = bytes(p ^ f for p, f in zip(plain[i:i + 16], fb))
        ct = _aes_encrypt_block(blk, rks)
        out += ct
        fb = ct
    return iv + bytes(out)


def raw_deflate(data):
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    return c.compress(data) + c.flush()


# verify forward AES against the same FIPS-197 vector (guards the synthetic data)
key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
pt = bytes.fromhex("00112233445566778899aabbccddeeff")
ct = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
assert _aes_encrypt_block(pt, L._expand_key(key)) == ct, "forward AES mismatch"
print("PASS forward AES-256 (FIPS-197)")

# --- build a self-contained basic-profile license ---
passphrase = "test-passphrase"
user_key = L.sha256_bytes(passphrase.encode("utf-8"))  # basic profile: no transform
license_id = "00000000-0000-0000-0000-000000000000"
content_key = bytes(range(32))

license_obj = {
    "id": license_id,
    "encryption": {
        "profile": "http://readium.org/lcp/basic-profile",
        "content_key": {
            "encrypted_value": base64.b64encode(
                aes_cbc_encrypt(content_key, user_key)).decode(),
            "algorithm": "http://www.w3.org/2001/04/xmlenc#aes256-cbc",
        },
        "user_key": {
            "algorithm": "http://www.w3.org/2001/04/xmlenc#sha256",
            "key_check": base64.b64encode(
                aes_cbc_encrypt(license_id.encode("utf-8"), user_key)).decode(),
            "text_hint": "",
        },
    },
}
lic_text = json.dumps(license_obj)

chapter = ("<html><body><p>" + "hello " * 40 + "</p></body></html>").encode("utf-8")
plain_txt = b"just some plain text, not a multiple of sixteen bytes"

enc_ch1 = aes_cbc_encrypt(raw_deflate(chapter), content_key)
enc_plain = aes_cbc_encrypt(plain_txt, content_key)

encryption_xml = """<?xml version="1.0" encoding="UTF-8"?>
<encryption xmlns="urn:oasis:names:tc:opendocument:xmlns:container">
  <EncryptedData>
    <EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes256-cbc"/>
    <CipherData><CipherReference URI="OEBPS/ch1.xhtml"/></CipherData>
    <EncryptionProperties>
      <EncryptionProperty><Compression Method="8"/></EncryptionProperty>
    </EncryptionProperties>
  </EncryptedData>
  <EncryptedData>
    <EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes256-cbc"/>
    <CipherData><CipherReference URI="OEBPS/plain.txt"/></CipherData>
    <EncryptionProperties>
      <EncryptionProperty><Compression Method="0"/></EncryptionProperty>
    </EncryptionProperties>
  </EncryptedData>
</encryption>"""

buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as z:
    zi = zipfile.ZipInfo("mimetype")
    zi.compress_type = zipfile.ZIP_STORED
    z.writestr(zi, b"application/epub+zip")
    z.writestr("META-INF/container.xml",
               '<?xml version="1.0"?><container/>'.encode("utf-8"))
    z.writestr("META-INF/license.lcpl", lic_text.encode("utf-8"))
    z.writestr("META-INF/encryption.xml", encryption_xml.encode("utf-8"))
    zi = zipfile.ZipInfo("OEBPS/ch1.xhtml")
    zi.compress_type = zipfile.ZIP_STORED
    z.writestr(zi, enc_ch1)
    zi = zipfile.ZipInfo("OEBPS/plain.txt")
    zi.compress_type = zipfile.ZIP_STORED
    z.writestr(zi, enc_plain)
epub_bytes = buf.getvalue()

print("synthetic epub built:", len(epub_bytes), "bytes; has license =",
      L.zip_has_license(epub_bytes))

out = L.decrypt_epub(epub_bytes, None, passphrase)

zout = zipfile.ZipFile(io.BytesIO(out))
names = zout.namelist()
assert "OEBPS/ch1.xhtml" in names
assert "OEBPS/plain.txt" in names
assert "META-INF/encryption.xml" not in names
assert "META-INF/license.lcpl" not in names
assert zout.read("mimetype") == b"application/epub+zip"
assert zout.read("OEBPS/ch1.xhtml") == chapter, "compressed chapter mismatch"
assert zout.read("OEBPS/plain.txt") == plain_txt, "plain entry mismatch"

print("PASS EPUB decrypt round-trip (embedded license, deflate + stored entries)")
print("ALL EPUB TESTS OK")
