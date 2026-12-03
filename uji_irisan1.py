"""Irisan 1: BLAKE2b tanpa kunci — digest & jejak resmi RFC 7693
Appendix A (BLAKE2b-512 atas "abc", termasuk keadaan internal)."""
import blake2ku
from blake2ku import Blake2b, blake2b

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1
    print("  ok:", pesan)


# 1. Digest resmi Appendix A.
cek(blake2b(b"abc").hex() ==
    "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
    "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
    "BLAKE2b-512('abc') byte-exact Appendix A")

# 2. Jejak internal: v awal, v sesudah putaran 0, h akhir.
h = Blake2b()
jejak = []
blok = b"abc".ljust(128, b"\x00")
h._kompres(blok, 3, True, jejak)
cek(jejak[0][0] == 0x6A09E667F2BDC948,
    "v[0] awal cocok jejak (h[0] XOR blok parameter)")
cek(jejak[0][12] == 0x510E527FADE682D2,
    "v[12] awal = IV[4] XOR t=3")
cek(jejak[0][14] == 0xE07C265404BE4294,
    "v[14] awal = IV[6] XOR semua-satu (bendera terakhir)")
cek(jejak[1][0] == 0x86B7C1568029BB79 and
    jejak[1][8] == 0xBEC3AE837EAC4887,
    "v sesudah putaran 0 cocok jejak (i=1)")
cek(h._h[0] == 0x0D4D1C983FA580BA,
    "h[0] akhir cocok jejak Appendix A")

# 3. Masukan kosong (digest resmi yang juga dipakai OpenSSL evp).
cek(blake2b(b"").hex() ==
    "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419"
    "d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce",
    "BLAKE2b-512('') byte-exact")

# 4. Streaming per potongan == sekali jalan, termasuk tepi blok.
data = bytes(range(256)) * 3
acuan = blake2b(data)
h = Blake2b()
for i in range(0, len(data), 7):
    h.update(data[i:i + 7])
cek(h.digest() == acuan, "streaming potongan 7 byte == sekali jalan")

print(f"IRISAN 1 LULUS: {lulus} cek")
