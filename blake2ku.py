"""BLAKE2 dari nol mengikuti RFC 7693 — build 43 seri build-your-own-x.

Dua varian dalam satu inti berparameter:

- BLAKE2b: kata 64-bit, blok 128 byte, 12 putaran, digest 1..64 byte.
- BLAKE2s: kata 32-bit, blok 64 byte, 10 putaran, digest 1..32 byte.

Keduanya mendukung hashing berkunci (MAC bawaan), salt, dan
personalisasi lewat blok parameter — mode sekuensial RFC 7693
(fanout=1, depth=1). IV adalah IV SHA-512 (b) / SHA-256 (s) persis
seperti ditetapkan RFC.

PERINGATAN: kode pendidikan. Bukan konstanta-waktu dan bukan untuk
data produksi — pakai `hashlib.blake2b` untuk itu.
"""

import struct

__all__ = ["GalatBlake2", "Blake2b", "Blake2s", "blake2b", "blake2s"]


class GalatBlake2(ValueError):
    """Parameter atau pemakaian di luar RFC 7693."""


# Permutasi pesan, RFC 7693 Tabel 2. Putaran 10 dan 11 (khusus b)
# mengulang dua baris pertama.
_SIGMA = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
    (14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
    (11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4),
    (7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
    (9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13),
    (2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
    (12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11),
    (13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
    (6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5),
    (10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0),
)

# IV SHA-512 (untuk b) dan SHA-256 (untuk s): akar kuadrat prima,
# persis seperti yang dicetak RFC 7693 Bagian 3.3/3.4.
_IV_B = (
    0x6A09E667F3BCC908, 0xBB67AE8584CAA73B,
    0x3C6EF372FE94F82B, 0xA54FF53A5F1D36F1,
    0x510E527FADE682D1, 0x9B05688C2B3E6C1F,
    0x1F83D9ABFB41BD6B, 0x5BE0CD19137E2179,
)
_IV_S = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)


class _Blake2:
    """Inti bersama; subkelas menetapkan ukuran kata & rotasi."""

    _BITS = 64
    _PUTARAN = 12
    _BLOK = 128
    _DIGEST_MAKS = 64
    _KUNCI_MAKS = 64
    _GARAM = 16          # ukuran salt/person dalam kata varian ini
    _IV = _IV_B
    _ROT = (32, 24, 16, 63)
    _FMT = "<16Q"

    def __init__(self, data=b"", *, panjang_digest=None, kunci=b"",
                 garam=b"", person=b""):
        maks = self._DIGEST_MAKS
        if panjang_digest is None:
            panjang_digest = maks
        if not 1 <= panjang_digest <= maks:
            raise GalatBlake2(
                f"panjang digest harus 1..{maks}, dapat {panjang_digest}")
        if len(kunci) > self._KUNCI_MAKS:
            raise GalatBlake2("kunci terlalu panjang")
        if len(garam) > self._GARAM:
            raise GalatBlake2("salt terlalu panjang")
        if len(person) > self._GARAM:
            raise GalatBlake2("person terlalu panjang")
        self._nn = panjang_digest
        mask = (1 << self._BITS) - 1
        self._mask = mask
        # Blok parameter (mode sekuensial) dilipat ke h awal.
        h = list(self._IV)
        h[0] ^= 0x01010000 ^ (len(kunci) << 8) ^ panjang_digest
        g = garam.ljust(self._GARAM, b"\x00")
        p = person.ljust(self._GARAM, b"\x00")
        kata = self._BITS // 8
        for i in range(self._GARAM // kata):
            h[4 + i] ^= int.from_bytes(
                g[i * kata:(i + 1) * kata], "little")
            h[6 + i] ^= int.from_bytes(
                p[i * kata:(i + 1) * kata], "little")
        self._h = [x & mask for x in h]
        self._buf = b""
        self._t = 0                    # byte yang sudah dikompresi
        self._selesai = False
        if kunci:
            # Blok kunci ter-padding adalah blok pertama yang diumpankan
            # tetapi TIDAK dihitung sebagai blok terakhir.
            self._buf = kunci.ljust(self._BLOK, b"\x00")
        if data:
            self.update(data)

    # -- kompresi ---------------------------------------------------
    def _kompres(self, blok, t, terakhir, jejak=None):
        m = struct.unpack(self._FMT, blok)
        h = self._h
        v = h + list(self._IV)
        mask = self._mask
        v[12] ^= t & mask
        v[13] ^= (t >> self._BITS) & mask
        if terakhir:
            v[14] ^= mask
        if jejak is not None:
            jejak.append(tuple(v))
        r1, r2, r3, r4 = self._ROT

        def rotr(x, n):
            return ((x >> n) | (x << (self._BITS - n))) & mask

        def G(a, b, c, d, x, y):
            v[a] = (v[a] + v[b] + x) & mask
            v[d] = rotr(v[d] ^ v[a], r1)
            v[c] = (v[c] + v[d]) & mask
            v[b] = rotr(v[b] ^ v[c], r2)
            v[a] = (v[a] + v[b] + y) & mask
            v[d] = rotr(v[d] ^ v[a], r3)
            v[c] = (v[c] + v[d]) & mask
            v[b] = rotr(v[b] ^ v[c], r4)

        for r in range(self._PUTARAN):
            s = _SIGMA[r % 10]
            G(0, 4, 8, 12, m[s[0]], m[s[1]])
            G(1, 5, 9, 13, m[s[2]], m[s[3]])
            G(2, 6, 10, 14, m[s[4]], m[s[5]])
            G(3, 7, 11, 15, m[s[6]], m[s[7]])
            G(0, 5, 10, 15, m[s[8]], m[s[9]])
            G(1, 6, 11, 12, m[s[10]], m[s[11]])
            G(2, 7, 8, 13, m[s[12]], m[s[13]])
            G(3, 4, 9, 14, m[s[14]], m[s[15]])
            if jejak is not None:
                jejak.append(tuple(v))
        self._h = [(h[i] ^ v[i] ^ v[i + 8]) & mask for i in range(8)]

    # -- API streaming ala hashlib ----------------------------------
    def update(self, data):
        if self._selesai:
            raise GalatBlake2("update sesudah digest()")
        data = bytes(data)
        if not data:
            return
        gabung = self._buf + data
        # Sisakan maksimal satu blok penuh untuk blok terakhir.
        while len(gabung) > self._BLOK:
            blok, gabung = gabung[:self._BLOK], gabung[self._BLOK:]
            self._t += self._BLOK
            self._kompres(blok, self._t, False)
        self._buf = gabung

    def digest(self):
        self._selesai = True
        blok = self._buf.ljust(self._BLOK, b"\x00")
        self._t += len(self._buf)
        self._kompres(blok, self._t, True)
        kata = self._BITS // 8
        mentah = b"".join(x.to_bytes(kata, "little") for x in self._h)
        return mentah[:self._nn]

    def hexdigest(self):
        return self.digest().hex()


class Blake2b(_Blake2):
    """BLAKE2b: kata 64-bit, 12 putaran, blok 128 byte."""

    _BITS = 64
    _PUTARAN = 12
    _BLOK = 128
    _DIGEST_MAKS = 64
    _KUNCI_MAKS = 64
    _GARAM = 16
    _IV = _IV_B
    _ROT = (32, 24, 16, 63)
    _FMT = "<16Q"


class Blake2s(_Blake2):
    """BLAKE2s: kata 32-bit, 10 putaran, blok 64 byte."""

    _BITS = 32
    _PUTARAN = 10
    _BLOK = 64
    _DIGEST_MAKS = 32
    _KUNCI_MAKS = 32
    _GARAM = 8
    _IV = _IV_S
    _ROT = (16, 12, 8, 7)
    _FMT = "<16I"


def blake2b(data=b"", **kw):
    """Sekali jalan: digest BLAKE2b dari `data`."""
    return Blake2b(data, **kw).digest()


def blake2s(data=b"", **kw):
    """Sekali jalan: digest BLAKE2s dari `data`."""
    return Blake2s(data, **kw).digest()
