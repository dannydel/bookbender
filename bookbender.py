#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
bookbender - Decrypt Readium LCP-protected publications (EPUB / LCPDF / Webpub).

A pure-Python, dependency-free port of a WebAssembly ebook-decryption tool
(see reference/). Only the Python standard library is required.

It supports every Readium LCP encryption profile, including the production
profiles "2.0" through "2.9" and the legacy "profile-1.0" and "basic-profile".

Usage:
    python bookbender.py -p PASSPHRASE --epub in.epub -o out.epub
    python bookbender.py -p PASSPHRASE --lcpl license.lcpl -o out.epub
    python bookbender.py -p PASSPHRASE --lcpdf in.lcpdf -o out.pdf
    python bookbender.py -p PASSPHRASE --webpub in.webpub -o out.webpub

The passphrase is the plaintext "reading key" / "LCP passphrase" shown in your
reading-system or vendor account dashboard.
"""

import argparse
import base64
import hashlib
import hmac
import io
import json
import struct
import sys
import time
import urllib.request
import zlib
import zipfile

MASK32 = 0xFFFFFFFF
AES_BLOCK = 16

URI_SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
URI_AES256_CBC = "http://www.w3.org/2001/04/xmlenc#aes256-cbc"


class LcpError(Exception):
    pass


# --------------------------------------------------------------------------
# AES-128 / AES-256 (decryption only: key expansion + InvCipher)
# --------------------------------------------------------------------------

def _gf_mul(a, b):
    p = 0
    a &= 0xFF
    b &= 0xFF
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _build_sboxes():
    inv = [0] * 256
    for a in range(1, 256):
        for b in range(1, 256):
            if _gf_mul(a, b) == 1:
                inv[a] = b
                break
    sbox = [0] * 256
    for i in range(256):
        x = inv[i]
        sbox[i] = (x ^ _rotl8(x, 1) ^ _rotl8(x, 2) ^ _rotl8(x, 3) ^ _rotl8(x, 4) ^ 0x63) & 0xFF
    inv_sbox = [0] * 256
    for i in range(256):
        inv_sbox[sbox[i]] = i
    return sbox, inv_sbox


_SBOX, _INV_SBOX = _build_sboxes()
_RCON = [1]
for _ in range(14):
    _RCON.append(_gf_mul(_RCON[-1], 0x02))


def _sub_word(w):
    return (((_SBOX[(w >> 24) & 0xFF]) << 24) |
            ((_SBOX[(w >> 16) & 0xFF]) << 16) |
            ((_SBOX[(w >> 8) & 0xFF]) << 8) |
            (_SBOX[w & 0xFF])) & 0xFFFFFFFF


def _rot_word(w):
    return (((w << 8) & 0xFFFFFFFF) | (w >> 24)) & 0xFFFFFFFF


def _expand_key(key):
    nk = len(key) // 4
    nr = nk + 6
    w = [int.from_bytes(key[4 * i:4 * i + 4], "big") for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        temp = w[i - 1]
        if i % nk == 0:
            temp = _sub_word(_rot_word(temp)) ^ (_RCON[i // nk - 1] << 24)
        elif nk > 6 and i % nk == 4:
            temp = _sub_word(temp)
        w.append((w[i - nk] ^ temp) & 0xFFFFFFFF)
    return [b"".join(w[4 * r + j].to_bytes(4, "big") for j in range(4))
            for r in range(nr + 1)]


def _inv_shift_rows(state):
    out = bytearray(16)
    for c in range(4):
        for r in range(4):
            out[4 * c + r] = state[4 * ((c - r) % 4) + r]
    return bytes(out)


def _inv_sub_bytes(state):
    return bytes(_INV_SBOX[b] for b in state)


def _inv_mix_columns(state):
    out = bytearray(16)
    for c in range(4):
        s0, s1 = state[4 * c], state[4 * c + 1]
        s2, s3 = state[4 * c + 2], state[4 * c + 3]
        out[4 * c] = _gf_mul(s0, 14) ^ _gf_mul(s1, 11) ^ _gf_mul(s2, 13) ^ _gf_mul(s3, 9)
        out[4 * c + 1] = _gf_mul(s0, 9) ^ _gf_mul(s1, 14) ^ _gf_mul(s2, 11) ^ _gf_mul(s3, 13)
        out[4 * c + 2] = _gf_mul(s0, 13) ^ _gf_mul(s1, 9) ^ _gf_mul(s2, 14) ^ _gf_mul(s3, 11)
        out[4 * c + 3] = _gf_mul(s0, 11) ^ _gf_mul(s1, 13) ^ _gf_mul(s2, 9) ^ _gf_mul(s3, 14)
    return bytes(out)


def _aes_decrypt_block(block, round_keys):
    nr = len(round_keys) - 1
    state = bytes(s ^ k for s, k in zip(block, round_keys[nr]))
    for rnd in range(nr - 1, 0, -1):
        state = _inv_shift_rows(state)
        state = _inv_sub_bytes(state)
        state = bytes(s ^ k for s, k in zip(state, round_keys[rnd]))
        state = _inv_mix_columns(state)
    state = _inv_shift_rows(state)
    state = _inv_sub_bytes(state)
    state = bytes(s ^ k for s, k in zip(state, round_keys[0]))
    return state


def _remove_pkcs7(data):
    if data:
        pad = data[-1]
        if 0 < pad <= AES_BLOCK and pad <= len(data):
            return data[:len(data) - pad]
    return data


def aes_cbc_decrypt(encrypted, key):
    """Decrypt an 'IV || ciphertext' blob with AES-128/256-CBC + PKCS#7."""
    if len(encrypted) < AES_BLOCK:
        raise LcpError("encrypted blob missing IV")
    iv, body = encrypted[:AES_BLOCK], encrypted[AES_BLOCK:]
    if len(body) % AES_BLOCK != 0:
        raise LcpError("ciphertext length is not a multiple of the AES block size")
    if len(key) not in (16, 32):
        raise LcpError("unsupported AES key length: %d" % len(key))
    round_keys = _expand_key(key)
    feedback = iv
    plain = bytearray()
    for i in range(0, len(body), AES_BLOCK):
        chunk = body[i:i + AES_BLOCK]
        block = _aes_decrypt_block(chunk, round_keys)
        plain += bytes(b ^ fb for b, fb in zip(block, feedback))
        feedback = chunk
    return _remove_pkcs7(bytes(plain))
# --------------------------------------------------------------------------
# BLAKE3 (standard hash + extendable output) - ported from the reference impl
# --------------------------------------------------------------------------

_B3_IV = (0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
          0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19)
_B3_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_B3_CHUNK_START = 1
_B3_CHUNK_END = 2
_B3_PARENT = 4
_B3_ROOT = 8


def _b3_rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & MASK32


def _b3_g(state, a, b, c, d, mx, my):
    state[a] = (state[a] + state[b] + mx) & MASK32
    state[d] = _b3_rotr(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = _b3_rotr(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & MASK32
    state[d] = _b3_rotr(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = _b3_rotr(state[b] ^ state[c], 7)


def _b3_round(state, m):
    _b3_g(state, 0, 4, 8, 12, m[0], m[1])
    _b3_g(state, 1, 5, 9, 13, m[2], m[3])
    _b3_g(state, 2, 6, 10, 14, m[4], m[5])
    _b3_g(state, 3, 7, 11, 15, m[6], m[7])
    _b3_g(state, 0, 5, 10, 15, m[8], m[9])
    _b3_g(state, 1, 6, 11, 12, m[10], m[11])
    _b3_g(state, 2, 7, 8, 13, m[12], m[13])
    _b3_g(state, 3, 4, 9, 14, m[14], m[15])


def _b3_compress(cv, block, counter, block_len, flags):
    state = (list(cv[:8]) + list(_B3_IV[:4]) +
             [counter & MASK32, (counter >> 32) & MASK32, block_len, flags])
    m = list(block)
    for i in range(7):
        _b3_round(state, m)
        if i != 6:
            m = [m[_B3_PERM[j]] for j in range(16)]
    out = state[:]
    for i in range(8):
        out[i] = (state[i] ^ state[i + 8]) & MASK32
        out[i + 8] = (state[i + 8] ^ cv[i]) & MASK32
    return out


def _b3_words_from_le(buf):
    return [int.from_bytes(buf[i * 4:i * 4 + 4], "little")
            for i in range(len(buf) // 4)]


class _B3Output:
    __slots__ = ("cv", "block", "counter", "block_len", "flags")

    def __init__(self, cv, block, counter, block_len, flags):
        self.cv = cv
        self.block = block
        self.counter = counter
        self.block_len = block_len
        self.flags = flags

    def chaining_value(self):
        return _b3_compress(self.cv, self.block, self.counter,
                            self.block_len, self.flags)[:8]

    def root_output(self, n):
        out = bytearray()
        c = 0
        while len(out) < n:
            words = _b3_compress(self.cv, self.block, c, self.block_len,
                                 self.flags | _B3_ROOT)
            for w in words:
                out += w.to_bytes(4, "little")
            c += 1
        return bytes(out[:n])


class _B3ChunkState:
    def __init__(self, key_words, chunk_counter, flags):
        self.cv = list(key_words)
        self.chunk_counter = chunk_counter
        self.block = bytearray(64)
        self.block_len = 0
        self.blocks_compressed = 0
        self.flags = flags

    def start_flag(self):
        return _B3_CHUNK_START if self.blocks_compressed == 0 else 0

    def length(self):
        return 64 * self.blocks_compressed + self.block_len

    def update(self, data):
        i = 0
        while i < len(data):
            if self.block_len == 64:
                bw = _b3_words_from_le(bytes(self.block))
                self.cv = _b3_compress(self.cv, bw, self.chunk_counter, 64,
                                       self.flags | self.start_flag())[:8]
                self.blocks_compressed += 1
                self.block = bytearray(64)
                self.block_len = 0
            take = min(64 - self.block_len, len(data) - i)
            self.block[self.block_len:self.block_len + take] = data[i:i + take]
            self.block_len += take
            i += take

    def output(self):
        bw = _b3_words_from_le(bytes(self.block))
        return _B3Output(self.cv, bw, self.chunk_counter, self.block_len,
                         self.flags | self.start_flag() | _B3_CHUNK_END)


def _b3_parent_cv(left, right, key_words, flags):
    block = list(left[:8]) + list(right[:8])
    return _b3_compress(list(key_words), block, 0, 64, flags | _B3_PARENT)[:8]


def blake(data, length):
    """BLAKE3 extended output (XOF): hash `data` and return `length` bytes."""
    key_words = list(_B3_IV)
    flags = 0
    chunk = _B3ChunkState(key_words, 0, flags)
    cv_stack = []
    i = 0
    n = len(data)
    while i < n:
        if chunk.length() == 1024:
            chunk_cv = chunk.output().chaining_value()
            total = chunk.chunk_counter + 1
            new_cv = chunk_cv
            while total & 1 == 0:
                new_cv = _b3_parent_cv(cv_stack.pop(), new_cv, key_words, flags)
                total >>= 1
            cv_stack.append(new_cv)
            chunk = _B3ChunkState(key_words, total, flags)
        take = min(1024 - chunk.length(), n - i)
        chunk.update(data[i:i + take])
        i += take

    output = chunk.output()
    remaining = len(cv_stack)
    while remaining > 0:
        remaining -= 1
        output = _B3Output(list(key_words),
                           list(cv_stack[remaining]) + output.chaining_value(),
                           0, 64, flags | _B3_PARENT)
    return output.root_output(length)
# --------------------------------------------------------------------------
# Hash / MAC / KDF helpers (thin wrappers over the standard library)
# --------------------------------------------------------------------------

def sha256_bytes(data):
    return hashlib.sha256(data).digest()


def md5_bytes(data):
    return hashlib.md5(data).digest()


def crc32_bytes(data):
    return struct.pack(">I", zlib.crc32(data) & MASK32)


def adler32_bytes(data):
    return struct.pack(">I", zlib.adler32(data) & MASK32)


def xor_repeat(key, data):
    if not key:
        return b""
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def fnv11_interleaved(data):
    prime = 0x01000193
    offset = 0x811C9DC5
    h = offset
    hi = offset
    for byte in data:
        hi = ((hi * prime) ^ byte) & MASK32
        h = ((h ^ byte) * prime) & MASK32
    return bytes((
        (h >> 24) & 0xFF, (hi >> 24) & 0xFF,
        (h >> 16) & 0xFF, (hi >> 16) & 0xFF,
        (h >> 8) & 0xFF, (hi >> 8) & 0xFF,
        h & 0xFF, hi & 0xFF,
    ))


def hmac_sha256(key, msg):
    return hmac.new(key, msg, hashlib.sha256).digest()


def hmac_md5(key, msg):
    return hmac.new(key, msg, hashlib.md5).digest()


def pbkdf2_sha256(password, salt, iters):
    return hashlib.pbkdf2_hmac("sha256", password, salt, iters, 32)


def pbkdf2_sha1(password, salt, iters):
    return hashlib.pbkdf2_hmac("sha1", password, salt, iters, 20)


def pbkdf2_md5(password, salt, iters):
    return hashlib.pbkdf2_hmac("md5", password, salt, iters, 16)


def _getindex(data, md):
    if not data or md == 0:
        return 1
    offs = data[0] % len(data)
    if offs == 0:
        return 1
    ret = data[offs - 1] % md
    return 1 if ret == 0 else ret
# --------------------------------------------------------------------------
# LCP user-key profile transforms (exact ports of the Rust implementations)
# --------------------------------------------------------------------------

_PROFILE10_MASTERKEY = bytes.fromhex(
    "b3a07c4d42880e69398e05392405050efeea0664c0b638b7c986556fa9b58d77b3"
    "1a40eb6a4fdba1e4537229d9f779daad1cc41ee968153cb71f27dc9696d40f")


def _uk_basic(input_hash):
    return input_hash


def _uk_profile10(input_hash):
    current = bytearray.fromhex(input_hash)
    for byte in _PROFILE10_MASTERKEY:
        current.append(byte)
        current = bytearray(sha256_bytes(bytes(current)))
    return bytes(current).hex()


def _uk_profile20(input_hash):
    masterkey = bytes.fromhex(input_hash)
    blk = blake(masterkey, 64)
    strn = blk + crc32_bytes(blk) + adler32_bytes(blk)
    return sha256_bytes(hmac_sha256(adler32_bytes(blk), strn)).hex()


def _uk_profile21(input_hash):
    masterkey = bytes.fromhex(input_hash)
    blk = blake(masterkey, 32)
    crc = crc32_bytes(blk)
    adlr = adler32_bytes(blk)
    strn = crc + adlr + blk + crc + adlr
    iters = _getindex(masterkey, 9)
    return sha256_bytes(pbkdf2_sha256(strn, crc, iters)).hex()


def _uk_profile22(input_hash):
    masterkey = bytes.fromhex(input_hash)
    hsh = sha256_bytes(masterkey)
    crc = crc32_bytes(hsh)
    adlr = adler32_bytes(hsh)
    strn = crc + adlr + hsh + crc + adlr
    iters = _getindex(masterkey, 9)
    return sha256_bytes(pbkdf2_md5(strn, adlr, iters)).hex()


def _uk_profile23(input_hash):
    masterkey = bytes.fromhex(input_hash)
    blk1 = blake(masterkey, 64)
    blk2 = blake(blk1, 32)
    strn = blk1 + blk2
    adlr = adler32_bytes(masterkey)
    iters = _getindex(adlr, 10)
    return sha256_bytes(pbkdf2_sha1(strn, adlr, iters)).hex()


def _uk_profile24(input_hash):
    masterkey = bytes.fromhex(input_hash)
    st1 = xor_repeat(masterkey, b"Invalid block size!?")
    st2 = sha256_bytes(masterkey)
    blk = blake(hmac_sha256(st1, st2), 32)
    adlr = adler32_bytes(masterkey)
    iters = _getindex(masterkey, 9)
    return sha256_bytes(pbkdf2_sha1(blk, adlr, iters)).hex()


def _uk_profile25(input_hash):
    masterkey = bytes.fromhex(input_hash)
    fnv = fnv11_interleaved(masterkey)
    st1 = xor_repeat(fnv, masterkey)
    h = hmac_sha256(st1, sha256_bytes(masterkey))
    strn = h + fnv + h + st1
    blk = blake(strn, 32)
    adlr = adler32_bytes(masterkey)
    iters = _getindex(masterkey, 9)
    return sha256_bytes(pbkdf2_md5(blk, adlr, iters)).hex()


def _uk_profile26(input_hash):
    masterkey = bytes.fromhex(input_hash)
    fnv = fnv11_interleaved(masterkey)
    st1 = xor_repeat(fnv, masterkey)
    blk1 = blake(masterkey, 64)
    h = hmac_sha256(st1 + st1, blk1)
    return sha256_bytes(blake(h, 32)).hex()


def _uk_profile27(input_hash):
    masterkey = bytes.fromhex(input_hash)
    fnv = fnv11_interleaved(masterkey)
    st1 = xor_repeat(fnv, masterkey)
    adl5 = adler32_bytes(st1)
    crc6 = crc32_bytes(st1)
    strn = st1 + st1 + fnv + st1 + fnv + crc6 + adl5
    blk1 = blake(strn, 32)
    h = hmac_md5(st1 + st1, blk1) + b"\x00\x00\x00\x00"
    return sha256_bytes(blake(h, 64)).hex()


def _uk_profile28(input_hash):
    masterkey = bytes.fromhex(input_hash)
    v1 = fnv11_interleaved(masterkey)
    v2 = xor_repeat(v1, masterkey)
    v4 = adler32_bytes(v2)
    v5 = crc32_bytes(v2)
    msg = v2 + v2
    salt = v1 + v5 + v4
    v6 = pbkdf2_sha1(msg, salt, 3)
    v7 = hmac_sha256(v2, v6)
    v8 = blake(v7, 32)
    v9 = adler32_bytes(masterkey)
    iters = _getindex(v9, 9)
    return sha256_bytes(pbkdf2_sha1(v8, v9, iters)).hex()


def _uk_profile29(input_hash):
    masterkey = bytes.fromhex(input_hash)
    v1 = blake(masterkey, 32)
    v2 = md5_bytes(masterkey)
    v3 = fnv11_interleaved(v1)
    v5 = adler32_bytes(v2)
    v6 = crc32_bytes(v2)
    v7 = v3 + v3 + v1 + v3 + v3
    iters = _getindex(masterkey, 9)
    salt = v5 + v6
    return sha256_bytes(pbkdf2_sha256(v7, salt, iters)).hex()


_PROFILE_DISPATCH = {
    "http://readium.org/lcp/basic-profile": _uk_basic,
    "http://readium.org/lcp/profile-1.0": _uk_profile10,
    "http://readium.org/lcp/profile-2.0": _uk_profile20,
    "http://readium.org/lcp/profile-2.1": _uk_profile21,
    "http://readium.org/lcp/profile-2.2": _uk_profile22,
    "http://readium.org/lcp/profile-2.3": _uk_profile23,
    "http://readium.org/lcp/profile-2.4": _uk_profile24,
    "http://readium.org/lcp/profile-2.5": _uk_profile25,
    "http://readium.org/lcp/profile-2.6": _uk_profile26,
    "http://readium.org/lcp/profile-2.7": _uk_profile27,
    "http://readium.org/lcp/profile-2.8": _uk_profile28,
    "http://readium.org/lcp/profile-2.9": _uk_profile29,
}
# --------------------------------------------------------------------------
# License parsing + content key derivation
# --------------------------------------------------------------------------

def parse_license(text):
    if isinstance(text, (bytes, bytearray)):
        text = text.decode("utf-8")
    try:
        lic = json.loads(text)
    except ValueError as err:
        raise LcpError("failed to parse license JSON: %s" % err)

    if "id" not in lic or "encryption" not in lic:
        raise LcpError("this is not an LCP license")
    enc = lic["encryption"]
    for key in ("profile", "content_key", "user_key"):
        if key not in enc:
            raise LcpError("license is missing encryption.%s" % key)

    publication = None
    for link in lic.get("links", []):
        if link.get("rel") == "publication" and link.get("href"):
            publication = (link["href"], link.get("type", ""))
            break

    return {"id": lic["id"], "encryption": enc, "publication": publication}


def derive_content_key(license, passphrase):
    """Return the 32-byte content key after checking the user passphrase."""
    enc = license["encryption"]
    if enc["user_key"]["algorithm"] != URI_SHA256:
        raise LcpError("unsupported user key algorithm: %s"
                       % enc["user_key"]["algorithm"])
    if enc["content_key"]["algorithm"] != URI_AES256_CBC:
        raise LcpError("unsupported content key algorithm: %s"
                       % enc["content_key"]["algorithm"])

    input_hash = sha256_bytes(passphrase.encode("utf-8")).hex()
    profile_fn = _PROFILE_DISPATCH.get(enc["profile"])
    if profile_fn is None:
        raise LcpError("unsupported encryption profile: %s" % enc["profile"])
    user_key_hex = profile_fn(input_hash)
    user_key = bytes.fromhex(user_key_hex)

    # key check (decrypt the key_check blob, which must start with the id)
    check = aes_cbc_decrypt(base64.b64decode(enc["user_key"]["key_check"]),
                            user_key)
    if not check.startswith(license["id"].encode("utf-8")):
        raise LcpError("wrong user passphrase")

    content_key = aes_cbc_decrypt(
        base64.b64decode(enc["content_key"]["encrypted_value"]), user_key)
    return content_key


def _human_bytes(n):
    value = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            return "%d %s" % (int(value), unit) if unit == "B" else "%.1f %s" % (value, unit)
        value /= 1024.0


def _print_progress(received, total, start, finished, isatty):
    elapsed = time.time() - start
    speed = received / elapsed if elapsed > 0 else 0.0
    if total:
        pct = 100.0 * received / total
        line = "Downloading... %s / %s (%.0f%%)  %s/s" % (
            _human_bytes(received), _human_bytes(total), pct, _human_bytes(speed))
    else:
        line = "Downloading... %s  %s/s" % (_human_bytes(received), _human_bytes(speed))
    end = "\n" if finished or not isatty else "\r"
    sys.stderr.write(line + end)
    sys.stderr.flush()


def download_publication(url):
    req = urllib.request.Request(
        url, headers={"User-Agent": "ThoriumReader/windows-mac-linux/1.1"})
    with urllib.request.urlopen(req) as resp:
        content_length = resp.headers.get("Content-Length")
        total = int(content_length) if content_length and content_length.isdigit() else None
        chunks = []
        received = 0
        start = time.time()
        last_update = 0.0
        isatty = sys.stderr.isatty()
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            chunks.append(chunk)
            received += len(chunk)
            now = time.time()
            if now - last_update >= 0.2:
                _print_progress(received, total, start, False, isatty)
                last_update = now
        _print_progress(received, total, start, True, isatty)
        return b"".join(chunks)


def mimetype_to_kind(mimetype):
    mime = (mimetype or "").lower()
    if mime == "application/epub+zip":
        return "epub"
    if mime == "application/pdf+lcp":
        return "lcpdf"
    return "webpub"
# --------------------------------------------------------------------------
# EPUB decryption
# --------------------------------------------------------------------------

import xml.etree.ElementTree as ET


def _localname(tag):
    return tag.rsplit("}", 1)[-1]


def _copy_zinfo(info):
    z = zipfile.ZipInfo(info.filename, info.date_time)
    z.compress_type = info.compress_type
    z.external_attr = info.external_attr
    z.create_system = info.create_system
    z.internal_attr = info.internal_attr
    z.flag_bits = info.flag_bits
    if info.extra:
        z.extra = info.extra
    if info.comment:
        z.comment = info.comment
    return z


def _find_zip_entry(name_map, candidates):
    for c in candidates:
        if c in name_map:
            return c
    return None


def _parse_encryption_xml(xml_text):
    root = ET.fromstring(xml_text)
    out = []
    for elem in root.iter():
        if _localname(elem.tag) != "EncryptedData":
            continue
        algo_uri = None
        path = None
        compressed = False
        for child in elem:
            ln = _localname(child.tag)
            if ln == "EncryptionMethod":
                algo_uri = child.attrib.get("Algorithm")
            elif ln == "CipherData":
                for cc in child:
                    if _localname(cc.tag) == "CipherReference":
                        path = cc.attrib.get("URI")
            elif ln == "EncryptionProperties":
                for prop in child:
                    for ccomp in prop:
                        if _localname(ccomp.tag) == "Compression":
                            compressed = (ccomp.attrib.get("Method") == "8")
        out.append((path, algo_uri, compressed, ET.tostring(elem, encoding="unicode")))
    return out


def decrypt_epub(epub_bytes, license_text, passphrase):
    zf = zipfile.ZipFile(io.BytesIO(epub_bytes))
    infos = zf.infolist()
    data_map = {}
    for info in infos:
        data_map[info.filename] = b"" if info.is_dir() else zf.read(info.filename)
    zf.close()

    if license_text is not None:
        lic = parse_license(license_text)
    else:
        embedded = _find_zip_entry(
            data_map, ["META-INF/license.lcpl", "./META-INF/license.lcpl"])
        if embedded is None:
            raise LcpError("archive has no embedded license; provide --lcpl")
        lic = parse_license(data_map[embedded])

    content_key = derive_content_key(lic, passphrase)

    enc_name = _find_zip_entry(
        data_map, ["META-INF/encryption.xml", "./META-INF/encryption.xml"])
    if enc_name is None:
        raise LcpError("archive has no META-INF/encryption.xml")

    decrypted = set()
    raw_parts = []
    for path, algo_uri, compressed, raw_xml in _parse_encryption_xml(
            data_map[enc_name].decode("utf-8")):
        if path is None:
            continue
        if algo_uri == URI_AES256_CBC and path in data_map:
            plain = aes_cbc_decrypt(data_map[path], content_key)
            if compressed:
                plain = zlib.decompress(plain, -15)  # raw DEFLATE
            data_map[path] = plain
            decrypted.add(path)
        else:
            raw_parts.append(raw_xml)

    removals = set()
    if raw_parts:
        data_map[enc_name] = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<encryption xmlns="urn:oasis:names:tc:opendocument:xmlns:container">\n'
            + "\n".join(raw_parts) + "\n</encryption>\n").encode("utf-8")
    else:
        removals.add(enc_name)
    for leftover in ("META-INF/license.lcpl", "./META-INF/license.lcpl"):
        if leftover in data_map:
            removals.add(leftover)

    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in infos:
            name = info.filename
            if name in removals:
                continue
            zi = _copy_zinfo(info)
            if name in decrypted:
                zi.compress_type = zipfile.ZIP_DEFLATED
            if info.is_dir():
                zout.writestr(zi, b"")
            else:
                zout.writestr(zi, data_map.get(name, b""))
    return out.getvalue()
# --------------------------------------------------------------------------
# Webpub / LCPDF decryption + license helpers
# --------------------------------------------------------------------------

def _candidate_names(href):
    names = []

    def push(v):
        if v:
            names.append(v)

    push(href)
    frag = href.split("#", 1)[0]
    if frag != href:
        push(frag)
    query = frag.split("?", 1)[0]
    if query != frag:
        push(query)
    without_slash = query.lstrip("/")
    if without_slash != query:
        push(without_slash)
    without_dot = query.lstrip("./")
    if without_dot != query:
        push(without_dot)
    slash_dot = without_slash.lstrip("./")
    if slash_dot != without_slash:
        push(slash_dot)
    return names


def _resolve_entry_name(name_set, href):
    seen = set()
    for cand in _candidate_names(href):
        if cand in seen:
            continue
        seen.add(cand)
        if cand in name_set:
            return cand
    return None


def decrypt_webpub(webpub_bytes, license_text, passphrase):
    zf = zipfile.ZipFile(io.BytesIO(webpub_bytes))
    infos = zf.infolist()
    data_map = {}
    for info in infos:
        data_map[info.filename] = b"" if info.is_dir() else zf.read(info.filename)
    name_set = set(data_map.keys())
    zf.close()

    if license_text is not None:
        lic = parse_license(license_text)
    else:
        embedded = _find_zip_entry(data_map, ["license.lcpl", "./license.lcpl"])
        if embedded is None:
            raise LcpError("archive has no embedded license; provide --lcpl")
        lic = parse_license(data_map[embedded])

    content_key = derive_content_key(lic, passphrase)

    manifest_name = _find_zip_entry(data_map, ["manifest.json", "publication.json"])
    if manifest_name is None:
        raise LcpError("webpublication has no manifest.json/publication.json")
    manifest = json.loads(data_map[manifest_name].decode("utf-8"))

    overrides = {}
    changed = False
    for resource in manifest.get("readingOrder", []):
        props = resource.get("properties") or {}
        enc_info = props.get("encrypted")
        if not enc_info:
            continue
        if enc_info.get("algorithm") != URI_AES256_CBC:
            continue
        entry_name = _resolve_entry_name(name_set, resource.get("href", ""))
        if not entry_name:
            continue
        data_map[entry_name] = aes_cbc_decrypt(data_map[entry_name], content_key)
        overrides[entry_name] = zipfile.ZIP_STORED
        if "encrypted" in props:
            del props["encrypted"]
        if not props:
            resource.pop("properties", None)
        changed = True

    if changed:
        data_map[manifest_name] = json.dumps(manifest, indent=2).encode("utf-8")

    removals = set()
    for leftover in ("license.lcpl", "./license.lcpl"):
        if leftover in data_map:
            removals.add(leftover)

    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zout:
        for info in infos:
            name = info.filename
            if name in removals:
                continue
            zi = _copy_zinfo(info)
            if name in overrides:
                zi.compress_type = overrides[name]
            if info.is_dir():
                zout.writestr(zi, b"")
            else:
                zout.writestr(zi, data_map.get(name, b""))
    return out.getvalue()


def decrypt_lcpdf(lcpdf_bytes, license_text, passphrase):
    webpub_bytes = decrypt_webpub(lcpdf_bytes, license_text, passphrase)
    zf = zipfile.ZipFile(io.BytesIO(webpub_bytes))
    try:
        for info in zf.infolist():
            if not info.is_dir() and info.filename.endswith(".pdf"):
                return zf.read(info.filename)
    finally:
        zf.close()
    raise LcpError("decrypted publication did not contain a .pdf entry")


def zip_has_license(zip_bytes):
    zf = zipfile.ZipFile(io.BytesIO(zip_bytes))
    names = zf.namelist()
    zf.close()
    candidates = ("META-INF/license.lcpl", "license.lcpl",
                  "./license.lcpl", "./META-INF/license.lcpl")
    for name in names:
        if name in candidates:
            return True
        if name.lstrip("/") in ("license.lcpl", "META-INF/license.lcpl"):
            return True
    return False


def get_publication_url_type(license_text):
    lic = parse_license(license_text)
    pub = lic["publication"]
    if pub is None:
        return None
    return {"url": pub[0], "mimetype": pub[1]}
# --------------------------------------------------------------------------
# Command-line interface
# --------------------------------------------------------------------------

def _read_file(path):
    with open(path, "rb") as f:
        return f.read()


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Decrypt Readium LCP-protected publications "
                    "(EPUB / LCPDF / Webpub).")
    parser.add_argument("-p", "--passphrase", required=True,
                        help="plaintext LCP passphrase / reading key")
    parser.add_argument("--epub", help="path to an LCP-encrypted EPUB")
    parser.add_argument("--webpub", help="path to an LCP web publication")
    parser.add_argument("--lcpdf", help="path to an LCP-protected PDF")
    parser.add_argument("--lcpl", help="path to an LCP license (.lcpl/.json)")
    parser.add_argument("-o", "--output", required=True,
                        help="output file path")
    args = parser.parse_args(argv)

    inputs = [a for a in (args.epub, args.webpub, args.lcpdf) if a]
    if len(inputs) > 1:
        print("Only one of --epub, --webpub, or --lcpdf may be supplied.",
              file=sys.stderr)
        return 2

    license_text = None
    if args.lcpl:
        with open(args.lcpl, "r", encoding="utf-8") as f:
            license_text = f.read()

    if args.epub:
        kind, publication_bytes = "epub", _read_file(args.epub)
    elif args.webpub:
        kind, publication_bytes = "webpub", _read_file(args.webpub)
    elif args.lcpdf:
        kind, publication_bytes = "lcpdf", _read_file(args.lcpdf)
    elif license_text is not None:
        link = get_publication_url_type(license_text)
        if link is None:
            print("The license does not specify a publication link.",
                  file=sys.stderr)
            return 2
        print("Downloading publication from %s" % link["url"], file=sys.stderr)
        publication_bytes = download_publication(link["url"])
        kind = mimetype_to_kind(link["mimetype"])
    else:
        print("No supported input; use --epub, --webpub, --lcpdf, or --lcpl.",
              file=sys.stderr)
        return 2

    try:
        if kind == "epub":
            out_bytes = decrypt_epub(publication_bytes, license_text,
                                     args.passphrase)
        elif kind == "lcpdf":
            out_bytes = decrypt_lcpdf(publication_bytes, license_text,
                                      args.passphrase)
        else:
            out_bytes = decrypt_webpub(publication_bytes, license_text,
                                       args.passphrase)
    except LcpError as err:
        print("Failed to decrypt: %s" % err, file=sys.stderr)
        return 1

    with open(args.output, "wb") as f:
        f.write(out_bytes)
    print("Wrote %s" % args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())







