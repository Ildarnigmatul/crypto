# ChaCha20 stream cipher (RFC 8439), educational version.

import secrets
import struct

KEY_LEN = 32
NONCE_LEN = 12
BLOCK_LEN = 64
DOUBLE_ROUNDS = 10          # 10 double rounds = 20 rounds
FIRST_COUNTER = 1
KEY_PATH = "chacha20_key.txt"
M32 = 0xFFFFFFFF

# "expand 32-byte k" as four little-endian words
MAGIC = struct.unpack("<4I", b"expand 32-byte k")


def rol(x, n):
    return ((x << n) | (x >> (32 - n))) & M32


def mix(s, a, b, c, d):
    """ChaCha quarter round applied in place to s[a], s[b], s[c], s[d]."""
    s[a] = (s[a] + s[b]) & M32; s[d] = rol(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M32; s[b] = rol(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & M32; s[d] = rol(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & M32; s[b] = rol(s[b] ^ s[c], 7)


COLUMNS = [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15)]
DIAGONALS = [(0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]


def keystream_block(key, counter, nonce):
    start = [*MAGIC, *struct.unpack("<8I", key), counter, *struct.unpack("<3I", nonce)]
    work = start[:]
    for _ in range(DOUBLE_ROUNDS):
        for quad in COLUMNS:
            mix(work, *quad)
        for quad in DIAGONALS:
            mix(work, *quad)
    return struct.pack("<16I", *[(w + s) & M32 for w, s in zip(work, start)])


def apply_keystream(data, key, nonce, counter=FIRST_COUNTER):
    if len(key) != KEY_LEN:
        raise ValueError("key must be %d bytes" % KEY_LEN)
    if len(nonce) != NONCE_LEN:
        raise ValueError("nonce must be %d bytes" % NONCE_LEN)
    n_blocks = -(-len(data) // BLOCK_LEN)
    if counter < 0 or counter + n_blocks > 1 << 32:
        raise ValueError("block counter out of range")

    out = bytearray()
    for index in range(n_blocks):
        stream = keystream_block(key, counter + index, nonce)
        piece = data[index * BLOCK_LEN:(index + 1) * BLOCK_LEN]
        out.extend(a ^ b for a, b in zip(piece, stream))
    return bytes(out)


def encrypt(message, key):
    nonce = secrets.token_bytes(NONCE_LEN)
    return nonce + apply_keystream(message, key, nonce)


def decrypt(blob, key):
    if len(blob) < NONCE_LEN:
        raise ValueError("ciphertext too short")
    return apply_keystream(blob[NONCE_LEN:], key, blob[:NONCE_LEN])


def store_key(key, path):
    with open(path, "w") as fh:
        fh.write(key.hex() + "\n")


def fetch_key(path):
    with open(path) as fh:
        key = bytes.fromhex(fh.read().strip())
    if len(key) != KEY_LEN:
        raise ValueError("key must be %d bytes" % KEY_LEN)
    return key


def main():
    while True:
        print("\n1. Generate key\n2. Encrypt text\n3. Decrypt text\n4. Exit")
        option = input("Choose an option: ")

        if option == "1":
            store_key(secrets.token_bytes(KEY_LEN), KEY_PATH)
            print("Key saved to " + KEY_PATH)

        elif option in ("2", "3"):
            try:
                key = fetch_key(KEY_PATH)
            except (OSError, ValueError):
                print("Cannot read key. Generate a key first.")
                continue
            if option == "2":
                print("\nCiphertext (hex, nonce first):")
                print(encrypt(input("Enter text: ").encode(), key).hex())
            else:
                try:
                    blob = bytes.fromhex(input("Enter ciphertext (hex): ").strip())
                    plain = decrypt(blob, key)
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
