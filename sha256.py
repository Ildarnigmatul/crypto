# SHA-256 (FIPS 180-4) written from scratch for study purposes.
# The initial hash values and round constants are computed from prime roots
# at import time instead of being typed in as tables.

import math

WORD = 0xFFFFFFFF  # 32-bit mask


def _first_primes(count):
    found = []
    n = 2
    while len(found) < count:
        if all(n % q for q in found if q * q <= n):
            found.append(n)
        n += 1
    return found


def _integer_cube_root(n):
    lo, hi = 0, 1 << ((n.bit_length() // 3) + 2)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** 3 <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo


_PRIMES = _first_primes(64)
# fractional part of sqrt(p) / cbrt(p), first 32 bits
INIT_STATE = [math.isqrt(p << 64) & WORD for p in _PRIMES[:8]]
ROUND_K = [_integer_cube_root(p << 96) & WORD for p in _PRIMES]


def ror(value, shift):
    return ((value >> shift) | (value << (32 - shift))) & WORD


def choose(x, y, z):
    return (x & y) ^ ((~x & WORD) & z)


def majority(x, y, z):
    return (x & y) ^ (x & z) ^ (y & z)


def sigma_upper0(x):
    return ror(x, 2) ^ ror(x, 13) ^ ror(x, 22)


def sigma_upper1(x):
    return ror(x, 6) ^ ror(x, 11) ^ ror(x, 25)


def sigma_lower0(x):
    return ror(x, 7) ^ ror(x, 18) ^ (x >> 3)


def sigma_lower1(x):
    return ror(x, 17) ^ ror(x, 19) ^ (x >> 10)


def add_padding(data):
    """Append 0x80, zeros up to 56 mod 64, then the bit length (64-bit big-endian)."""
    bit_length = 8 * len(data)
    zeros = (55 - len(data)) % 64
    return data + b"\x80" + bytes(zeros) + bit_length.to_bytes(8, "big")


def compress(state, chunk):
    schedule = list(__import__("struct").unpack(">16I", chunk))
    for t in range(16, 64):
        schedule.append((sigma_lower1(schedule[t - 2]) + schedule[t - 7]
                         + sigma_lower0(schedule[t - 15]) + schedule[t - 16]) & WORD)

    a, b, c, d, e, f, g, h = state
    for t in range(64):
        t1 = (h + sigma_upper1(e) + choose(e, f, g) + ROUND_K[t] + schedule[t]) & WORD
        t2 = (sigma_upper0(a) + majority(a, b, c)) & WORD
        h, g, f = g, f, e
        e = (d + t1) & WORD
        d, c, b = c, b, a
        a = (t1 + t2) & WORD

    return [(old + new) & WORD for old, new in zip(state, (a, b, c, d, e, f, g, h))]


def sha256(message):
    """Return the SHA-256 digest of `message` (bytes) as a hex string."""
    padded = add_padding(message)
    state = list(INIT_STATE)
    for start in range(0, len(padded), 64):
        state = compress(state, padded[start:start + 64])
    return "".join("%08x" % w for w in state)


def main():
    menu = "\n1. Hash text\n2. Hash file\n3. Exit"
    while True:
        print(menu)
        option = input("Choose an option: ")
        if option == "1":
            print("\nSHA-256:")
            print(sha256(input("Enter text: ").encode()))
        elif option == "2":
            path = input("Enter file path: ")
            try:
                with open(path, "rb") as fh:
                    content = fh.read()
            except OSError:
                print("Cannot read file.")
                continue
            print("\nSHA-256:")
            print(sha256(content))
        elif option == "3":
            return
        else:
            print("Invalid option.")


if __name__ == "__main__":
    main()
