# Catatan — Build 43: BLAKE2 (RFC 7693)

## Konsep inti

- **Satu inti, dua varian.** BLAKE2b dan BLAKE2s hanya berbeda pada
  ukuran kata (64/32), rotasi G (32,24,16,63) vs (16,12,8,7),
  putaran (12/10), ukuran blok (128/64), dan IV (SHA-512/SHA-256).
  Satu kelas berparameter melayani keduanya; putaran ekstra BLAKE2b
  mengulang dua baris pertama tabel sigma.
- **Blok parameter dilipat ke h[0..7], bukan diumpankan sebagai
  data.** Panjang digest, panjang kunci, salt, dan person di-XOR ke
  keadaan awal — itulah sebabnya BLAKE2b-256 *bukan* potongan
  BLAKE2b-512: nn yang berbeda menghasilkan rantai yang sama sekali
  berbeda sejak blok pertama (dibuktikan irisan 2).
- **Kunci adalah blok pertama yang ter-padding**, dihitung dalam
  penghitung byte t sebagai satu blok penuh tetapi tidak pernah
  menjadi blok "terakhir" — detail yang menentukan digest berkunci.
- **Penghitung t menghitung byte yang benar-benar dikompresi**
  (termasuk blok kunci dan blok terakhir sebagian), dan bendera
  terakhir membalik semua bit v[14]. Jejak Appendix A membuktikan
  ketiganya sebelum digest akhir dicocokkan.

## Temuan

- Appendix A/B RFC 7693 adalah *jejak perhitungan* (seperti
  Appendix B FIPS-197 pada build 20), bukan daftar vektor panjang:
  v[16] dicetak sesudah setiap putaran. Menguji keadaan internal —
  bukan hanya digest akhir — menangkap kesalahan parameter lebih
  awal dan lebih tepat.
- `hashlib` membatasi salt/person sampai 8 byte untuk kedua varian,
  padahal RFC mengizinkan 16 byte pada BLAKE2b. Implementasi ini
  menerima penuh 16 byte; cakupan diferensial salt/person berhenti
  di batas wasit (8 byte) dan dicatat terbuka di sini.
- Rangkaian uji kunci resmi BLAKE2 (KAT) tidak tinggal di dalam RFC;
  wasit diferensialnya adalah OpenSSL lewat `hashlib` — implementasi
  independen yang sama-sama harus cocok dengan jejak RFC.

## Di luar lingkup

- Mode pohon (tree hashing) selain mode sekuensial fanout=1 —
  parameternya diterima spek tetapi tidak dipakai mode standar.
- BLAKE2X / BLAKE3 — keluarga berbeda, bukan bagian RFC 7693.
