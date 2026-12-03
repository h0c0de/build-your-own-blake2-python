# Build Your Own BLAKE2 (RFC 7693)

Fungsi hash BLAKE2 dari nol dengan Python: BLAKE2b (kata 64-bit,
12 putaran, blok 128 byte) dan BLAKE2s (kata 32-bit, 10 putaran,
blok 64 byte) dalam satu inti berparameter, lengkap dengan mode
berkunci (MAC bawaan), salt, dan personalisasi lewat blok parameter
— persis seperti yang dispesifikasikan RFC 7693.

Bagian dari seri *build-your-own-x* (build ke-43).

## Isi

- `blake2ku.py` — implementasinya: kelas streaming `Blake2b` /
  `Blake2s` bergaya hashlib, plus fungsi sekali jalan `blake2b()` /
  `blake2s()`.
- `uji_irisan1.py` — BLAKE2b vs jejak resmi Appendix A RFC, termasuk
  keadaan internal v/h per putaran.
- `uji_irisan2.py` — BLAKE2s vs jejak Appendix B + mode berkunci,
  salt, dan person.
- `uji_irisan3.py` — diferensial acak vs `hashlib` (OpenSSL).
- `CATATAN.md` — konsep inti dan temuan.
- `RENCANA.md` — rencana irisan dan pagar selesai.

## Bukti

- **24 cek, semua lulus** — termasuk digest "abc" kedua varian
  byte-exact terhadap jejak resmi RFC 7693 Appendix A/B, dan 205
  perbandingan diferensial melawan `hashlib.blake2b/blake2s`
  (panjang tepi blok, semua ukuran digest, kunci acak) dengan nol
  perbedaan.

## Menjalankan uji

```
python3 uji_irisan1.py
python3 uji_irisan2.py
python3 uji_irisan3.py
```

## Contoh pakai

```
from blake2ku import blake2b, blake2s, Blake2b

blake2b(b"abc").hex()          # ba80a53f... (BLAKE2b-512 resmi)
blake2s(b"abc").hex()          # 508c5e8c... (BLAKE2s-256 resmi)
blake2b(b"data", panjang_digest=32, kunci=b"rahasia")   # MAC bawaan

h = Blake2b(person=b"aplikasiku")
h.update(b"potongan ")
h.update(b"demi potongan")
h.hexdigest()
```

Kode pendidikan: bukan konstanta-waktu; untuk produksi pakai
`hashlib.blake2b` / `hashlib.blake2s`.
