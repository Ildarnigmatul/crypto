# 128-bit Feistel block cipher (12 rounds), AES S-box, CBC mode with random IV,
# PKCS#7 padding, Base64(IV + ciphertext) output. Educational only.

import base64
import os

ROUNDS = 12
BLOCK = 16
HALF = BLOCK // 2

def build_sbox():
    """Generate the AES S-box: multiplicative inverse in GF(2^8) + affine map."""
    box = [0] * 256
    p = q = 1
    while True:
        # p *= 3 in GF(2^8)
        p = p ^ ((p << 1) & 0xFF) ^ (0x1B if p & 0x80 else 0)
        # q /= 3 in GF(2^8)
        q ^= (q << 1) & 0xFF
        q ^= (q << 2) & 0xFF
        q ^= (q << 4) & 0xFF
        if q & 0x80:
            q ^= 0x09
        mixed = q
        for shift in (1, 2, 3, 4):
            mixed ^= ((q << shift) | (q >> (8 - shift))) & 0xFF
        box[p] = mixed ^ 0x63
        if p == 1:
            break
    box[0] = 0x63
    return box


SBOX = build_sbox()


def xor(a, b):
    return bytes(i ^ j for i, j in zip(a, b))


def sub_bytes(data):
    return bytes(map(SBOX.__getitem__, data))


def round_function(half, subkey):
    """key XOR -> S-box -> rotate bytes left by 3."""
    mixed = sub_bytes(xor(half, subkey))
    return mixed[3:] + mixed[:3]


def derive_subkeys(key):
    subkeys = []
    state = xor(key[:HALF], key[HALF:])
    for n in range(1, ROUNDS + 1):
        state = bytearray(sub_bytes(state[1:] + state[:1]))
        state[0] ^= n
        state = bytes(state)
        subkeys.append(state)
    return subkeys


def feistel(block, subkeys):
    left, right = block[:HALF], block[HALF:]
    for sk in subkeys:
        left, right = right, xor(left, round_function(right, sk))
    return right + left


def encrypt_block(block, subkeys):
    return feistel(block, subkeys)


def decrypt_block(block, subkeys):
    return feistel(block, subkeys[::-1])


def add_pad(data):
    count = BLOCK - len(data) % BLOCK
    return data + bytes([count]) * count


def strip_pad(data):
    count = data[-1]
    if not 1 <= count <= BLOCK or data[-count:] != bytes([count]) * count:
        raise ValueError("Invalid padding")
    return data[:-count]


def encrypt_message(message, key):
    subkeys = derive_subkeys(key)
    padded = add_pad(message)
    iv = os.urandom(BLOCK)
    chain = iv
    out = [iv]
    for i in range(0, len(padded), BLOCK):
        chain = encrypt_block(xor(padded[i:i + BLOCK], chain), subkeys)
        out.append(chain)
    return base64.b64encode(b"".join(out)).decode()


def decrypt_message(encoded, key):
    raw = base64.b64decode(encoded)
    if len(raw) < 2 * BLOCK or len(raw) % BLOCK:
        raise ValueError("Invalid ciphertext length")
    subkeys = derive_subkeys(key)
    chain = raw[:BLOCK]
    plain = []
    for i in range(BLOCK, len(raw), BLOCK):
        block = raw[i:i + BLOCK]
        plain.append(xor(decrypt_block(block, subkeys), chain))
        chain = block
    return strip_pad(b"".join(plain)).decode()


def ask_key():
    while True:
        key = input("Enter a 16-character key: ").encode()
        if len(key) == BLOCK:
            return key
        print("The key must contain exactly 16 ASCII characters.")


def main():
    while True:
        print("\n1. Encrypt\n2. Decrypt\n3. Exit")
        option = input("Choose an option: ")
        if option == "1":
            key = ask_key()
            text = input("Enter plaintext: ").encode()
            print("\nEncrypted text:")
            print(encrypt_message(text, key))
        elif option == "2":
            key = ask_key()
            token = input("Enter encrypted text: ")
            try:
                print("\nDecrypted text:")
                print(decrypt_message(token, key))
            except Exception:
                print("Decryption failed.")
        elif option == "3":
            return
        else:
            print("Invalid option.")


if __name__ == "__main__":
    main()
