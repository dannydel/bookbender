# bookbender

A dependency-free Python tool that decrypts Readium LCP-protected publications
— EPUB, LCPDF and Webpub — using a plaintext passphrase ("reading key").

Only the Python standard library is required. It supports every Readium LCP
encryption profile, including the production profiles `2.0`–`2.9`,
`profile-1.0` and the `basic-profile`.

## Usage

```bash
python bookbender.py -p PASSPHRASE --epub in.epub -o out.epub
python bookbender.py -p PASSPHRASE --lcpl license.lcpl -o out.epub
python bookbender.py -p PASSPHRASE --lcpdf in.lcpdf -o out.pdf
python bookbender.py -p PASSPHRASE --webpub in.webpub -o out.webpub
```

When only `--lcpl` is supplied, the publication linked inside the license is
downloaded automatically (with a live progress indicator) and then decrypted.

## Project layout

```
bookbender.py          # the decryption tool (single file, no dependencies)
tests/
    test_crypto.py     # AES + BLAKE3 vectors, optional real-license check
    test_epub.py       # end-to-end EPUB decryption round-trip
    test_download.py   # download progress helper
reference/
    original-tool.html # the original web tool this was ported from
```

## Testing

```bash
python tests/test_crypto.py
python tests/test_epub.py
python tests/test_download.py
```

`test_crypto.py` additionally validates the full `profile-2.9` key derivation
when a `samples/` directory contains a real license and passphrase (these are
personal and are not committed to git).

## Notes

The passphrase is the plaintext LCP "reading key" shown in your reading system
or vendor account dashboard. Decrypting content you have legitimately licensed
for personal use (e.g. format shifting / interoperability) is generally fine;
do not redistribute decrypted publications.
