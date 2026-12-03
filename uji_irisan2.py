"""Irisan 2: BLAKE2s (jejak Appendix B) + mode berkunci/salt/person
yang dilipat lewat blok parameter."""
import hashlib

from blake2ku import Blake2s, blake2b, blake2s

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1
    print("  ok:", pesan)


# 1. Digest + jejak akhir Appendix B.
cek(blake2s(b"abc").hex() ==
    "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982",
    "BLAKE2s-256('abc') byte-exact Appendix B")
h = Blake2s()
h._kompres(b"abc".ljust(64, b"\x00"), 3, True)
cek(h._h[0] == 0x8C5E8C50 and h._h[1] == 0xE2147C32,
    "h[0..1] akhir cocok jejak Appendix B")

# 2. Panjang digest variabel BUKAN awalan digest penuh (parameter nn
#    masuk blok parameter) — sifat yang ditegaskan RFC.
cek(blake2b(b"abc", panjang_digest=32).hex() ==
    "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319",
    "BLAKE2b-256('abc') = vektor resmi, bukan potongan 512")
cek(blake2b(b"abc", panjang_digest=32) != blake2b(b"abc")[:32],
    "digest 32 byte berbeda dari 32 byte pertama digest 64")

# 3. Mode berkunci = MAC bawaan; cocok hashlib (OpenSSL).
kunci = bytes(range(64))
cek(blake2b(b"pesan rahasia", kunci=kunci) ==
    hashlib.blake2b(b"pesan rahasia", key=kunci).digest(),
    "BLAKE2b berkunci 64 byte == hashlib")
cek(blake2s(b"pesan", kunci=b"kunci-pendek") ==
    hashlib.blake2s(b"pesan", key=b"kunci-pendek").digest(),
    "BLAKE2s berkunci == hashlib")
cek(blake2b(b"pesan", kunci=kunci) != blake2b(b"pesan"),
    "digest berkunci berbeda dari tanpa kunci")

# 4. Salt & person (dalam batas 8 byte yang didukung hashlib).
cek(blake2b(b"data", garam=b"12345678", person=b"aplikasi") ==
    hashlib.blake2b(b"data", salt=b"12345678",
                    person=b"aplikasi").digest(),
    "salt+person 8 byte == hashlib")

# 5. Penolakan parameter di luar RFC.
for kw in (dict(panjang_digest=0), dict(panjang_digest=65),
           dict(kunci=b"x" * 65), dict(garam=b"x" * 17)):
    try:
        blake2b(b"", **kw)
        cek(False, f"parameter {list(kw)} harus ditolak")
    except ValueError:
        cek(True, f"parameter {list(kw)} ditolak")

print(f"IRISAN 2 LULUS: {lulus} cek")
