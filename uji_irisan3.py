"""Irisan 3: diferensial acak vs hashlib (OpenSSL) — panjang tepi
blok, semua ukuran digest, kunci beragam, kedua varian."""
import hashlib
import random

from blake2ku import blake2b, blake2s

lulus = 0


def cek(kondisi, pesan):
    global lulus
    assert kondisi, pesan
    lulus += 1
    print("  ok:", pesan)


rng = random.Random(7693)
PANJANG = [0, 1, 2, 3, 63, 64, 65, 127, 128, 129, 191, 255, 256,
           257, 511, 1000]

# 1. BLAKE2b: sapuan panjang x ukuran digest.
beda = 0
for n in PANJANG:
    data = rng.randbytes(n)
    for nn in (1, 16, 32, 48, 64):
        if blake2b(data, panjang_digest=nn) != \
                hashlib.blake2b(data, digest_size=nn).digest():
            beda += 1
cek(beda == 0, f"BLAKE2b {len(PANJANG) * 5} pasangan panjangxdigest "
               "identik hashlib")

# 2. BLAKE2s: sapuan yang sama pada blok 64 byte.
beda = 0
for n in PANJANG:
    data = rng.randbytes(n)
    for nn in (1, 16, 20, 32):
        if blake2s(data, panjang_digest=nn) != \
                hashlib.blake2s(data, digest_size=nn).digest():
            beda += 1
cek(beda == 0, f"BLAKE2s {len(PANJANG) * 4} pasangan identik hashlib")

# 3. Kunci acak kedua varian.
beda = 0
for _ in range(30):
    data = rng.randbytes(rng.randrange(0, 300))
    kb = rng.randbytes(rng.randrange(1, 65))
    ks = rng.randbytes(rng.randrange(1, 33))
    if blake2b(data, kunci=kb) != hashlib.blake2b(data, key=kb).digest():
        beda += 1
    if blake2s(data, kunci=ks) != hashlib.blake2s(data, key=ks).digest():
        beda += 1
cek(beda == 0, "60 kasus berkunci acak identik hashlib")

# 4. Streaming acak vs sekali jalan pada data multi-blok berkunci.
from blake2ku import Blake2b as B2b
data = rng.randbytes(5000)
h = B2b(kunci=b"k")
pos = 0
while pos < len(data):
    langkah = rng.randrange(1, 200)
    h.update(data[pos:pos + langkah])
    pos += langkah
cek(h.digest() == hashlib.blake2b(data, key=b"k").digest(),
    "streaming berkunci 5000 byte identik hashlib")

print(f"IRISAN 3 LULUS: {lulus} cek")
