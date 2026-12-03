# Rencana — Build 43: BLAKE2 (RFC 7693)

Seri build-your-own-x, build ke-43. Panduan = RFC 7693 itu sendiri
(teks resmi diunduh utuh sebelum menulis kode). Fungsi hash BLAKE2b
(kata 64-bit, 12 putaran) dan BLAKE2s (kata 32-bit, 10 putaran) dari
definisinya: blok parameter, fungsi kompresi G dengan permutasi sigma,
mode berkunci (MAC bawaan), salt & personalisasi.

## Irisan

1. **BLAKE2b tanpa kunci + jejak Appendix A** — inti kompresi;
   digest "abc" byte-exact, keadaan internal v/h cocok jejak resmi
   RFC per putaran; masukan kosong; streaming.
2. **BLAKE2s + mode berkunci** — jejak Appendix B byte-exact;
   kunci, salt, personalisasi lewat blok parameter.
3. **Diferensial vs hashlib** — ratusan kasus acak (panjang tepi
   blok, semua ukuran digest, kunci) vs `hashlib.blake2b/blake2s`
   (OpenSSL) — nol beda.

## Pagar selesai

- [x] Irisan 1 lulus uji
- [x] Irisan 2 lulus uji
- [x] Irisan 3 lulus uji
- [x] README + CATATAN lengkap
- [x] Total 24 cek (8+12+4), semua lulus — irisan 3 mencakup 205
      perbandingan diferensial di dalam 4 ceknya
