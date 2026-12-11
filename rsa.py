# RSA key generation, raw RSA operations and RSAES-PKCS1-v1_5 encryption (RFC 8017).
# For learning only.

import math
import secrets

PUBLIC_EXPONENT = 65537
MODULUS_BITS = 2048

PUB_FILE = "public_key.txt"
PRIV_FILE = "private_key.txt"

# odd primes below 2000, used to reject most candidates quickly
_LOW_PRIMES = [q for q in range(3, 2000, 2)
               if all(q % r for r in range(3, math.isqrt(q) + 1, 2))]


def is_prime(n, rounds=40):
    """Trial division followed by Miller-Rabin."""
    if n < 2:
        return False
    if n % 2 == 0:
        return n == 2
    for q in _LOW_PRIMES:
        if n % q == 0:
            return n == q

    odd, twos = n - 1, 0
    while odd % 2 == 0:
        odd //= 2
        twos += 1

    for _ in range(rounds):
        base = 2 + secrets.randbelow(n - 3)
        y = pow(base, odd, n)
        if y in (1, n - 1):
            continue
        for _ in range(twos - 1):
            y = y * y % n
            if y == n - 1:
                break
        else:
            return False
    return True


def random_prime(bits):
    top_two = 3 << (bits - 2)
    while True:
        cand = secrets.randbits(bits) | top_two | 1
        if cand % PUBLIC_EXPONENT != 1 and is_prime(cand):
            return cand


def egcd(a, b):
    """Return (g, x, y) such that a*x + b*y = g = gcd(a, b)."""
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r:
        q = old_r // r
        old_r, r = r, old_r - q * r
        old_s, s = s, old_s - q * s
        old_t, t = t, old_t - q * t
    return old_r, old_s, old_t


def inverse_mod(a, m):
    g, x, _ = egcd(a, m)
    if g != 1:
        raise ValueError("inverse does not exist")
    return x % m


def new_keypair(bits=MODULUS_BITS):
    half = bits // 2
    min_gap = 1 << max(half - 100, 0)
    while True:
        p = random_prime(half)
        q = random_prime(half)
        if abs(p - q) <= min_gap:
            continue
        lam = (p - 1) * (q - 1) // math.gcd(p - 1, q - 1)
        d = inverse_mod(PUBLIC_EXPONENT, lam)
        if d > 1 << half:
            break

    n = p * q
    pub = {"n": n, "e": PUBLIC_EXPONENT}
    priv = {
        "n": n, "e": PUBLIC_EXPONENT, "d": d, "p": p, "q": q,
        "dp": d % (p - 1), "dq": d % (q - 1), "qinv": inverse_mod(q, p),
    }
    return pub, priv


def write_key(key, path):
    with open(path, "w") as fh:
        for field, number in key.items():
            fh.write("%s = %x\n" % (field, number))


def read_key(path):
    key = {}
    with open(path) as fh:
        for row in fh:
            if "=" in row:
                field, number = row.split("=")
                key[field.strip()] = int(number.strip(), 16)
    return key


def i2osp(x, length):
    return x.to_bytes(length, "big")


def os2ip(data):
    return int.from_bytes(data, "big")


def byte_length(n):
    return (n.bit_length() + 7) // 8


def public_op(x, pub):
    if not 0 <= x < pub["n"]:
        raise ValueError("representative out of range")
    return pow(x, pub["e"], pub["n"])


def private_op(x, priv):
    """x^d mod n via the Chinese Remainder Theorem."""
    if not 0 <= x < priv["n"]:
        raise ValueError("representative out of range")
    p, q = priv["p"], priv["q"]
    part_p = pow(x, priv["dp"], p)
    part_q = pow(x, priv["dq"], q)
    h = priv["qinv"] * (part_p - part_q) % p
    return part_q + h * q


def encrypt(message, pub):
    size = byte_length(pub["n"])
    if len(message) > size - 11:
        raise ValueError("message too long (at most %d bytes)" % (size - 11))
    pad_len = size - len(message) - 3
    padding = bytes(1 + secrets.randbelow(255) for _ in range(pad_len))
    block = b"\x00\x02" + padding + b"\x00" + message
    return i2osp(public_op(os2ip(block), pub), size)


def decrypt(ciphertext, priv):
    size = byte_length(priv["n"])
    if len(ciphertext) != size:
        raise ValueError("decryption error")
    value = os2ip(ciphertext)
    if value >= priv["n"]:
        raise ValueError("decryption error")
    block = i2osp(private_op(value, priv), size)
    sep = block.find(b"\x00", 2)
    if block[0] != 0 or block[1] != 2 or sep < 10:
        raise ValueError("decryption error")
    return block[sep + 1:]


def main():
    while True:
        print("\n1. Generate key pair\n2. Encrypt text\n3. Decrypt text\n4. Exit")
        option = input("Choose an option: ")

        if option == "1":
            print("Generating a %d-bit key pair..." % MODULUS_BITS)
            pub, priv = new_keypair()
            write_key(pub, PUB_FILE)
            write_key(priv, PRIV_FILE)
            print("Public key saved to " + PUB_FILE)
            print("Private key saved to " + PRIV_FILE)

        elif option == "2":
            try:
                pub = read_key(PUB_FILE)
            except OSError:
                print("Cannot read public key. Generate a key pair first.")
                continue
            try:
                result = encrypt(input("Enter text: ").encode(), pub)
            except ValueError as err:
                print("Error:", err)
                continue
            print("\nCiphertext (hex):")
            print(result.hex())

        elif option == "3":
            try:
                priv = read_key(PRIV_FILE)
            except OSError:
                print("Cannot read private key. Generate a key pair first.")
                continue
            try:
                raw = bytes.fromhex(input("Enter ciphertext (hex): ").strip())
                plain = decrypt(raw, priv)
            except ValueError:
                print("Decryption error.")
                continue
            print("\nPlaintext:")
            print(plain.decode(errors="replace"))

        elif option == "4":
            return
        else:
            print("Invalid option.")


if __name__ == "__main__":
    main()
