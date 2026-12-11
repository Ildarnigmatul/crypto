# Substitution-permutation network (10 rounds, 128-bit block), AES S-box,
# ECB mode, PKCS#7 padding, Base64 output. Educational only.

import base64

BLOCK = 16
ROUNDS = 10
BIT_MULT = 7       # bit i -> (7 * i) mod 128
BIT_MULT_INV = 55  # 7 * 55 = 385 = 3 * 128 + 1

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
INV_SBOX = [0] * 256
for idx, val in enumerate(SBOX):
    INV_SBOX[val] = idx


def derive_keys(key):
    """Round key r: key rotated left by r bytes, every byte XORed with r."""
    keys = []
    for r in range(ROUNDS + 1):
        shift = r % BLOCK
        keys.append(bytes(b ^ r for b in key[shift:] + key[:shift]))
    return keys


def xor(a, b):
    return bytes(i ^ j for i, j in zip(a, b))


def apply_box(data, box):
    return bytes(box[b] for b in data)


def shuffle_bits(block, mult):
    value = int.from_bytes(block, "big")
    moved = 0
    for pos in range(128):
        if value >> pos & 1:
            moved |= 1 << (pos * mult % 128)
    return moved.to_bytes(BLOCK, "big")


def encrypt_block(block, keys):
    for r in range(ROUNDS):
        block = shuffle_bits(apply_box(xor(block, keys[r]), SBOX), BIT_MULT)
    return xor(block, keys[ROUNDS])


def decrypt_block(block, keys):
    block = xor(block, keys[ROUNDS])
    for r in range(ROUNDS - 1, -1, -1):
        block = xor(apply_box(shuffle_bits(block, BIT_MULT_INV), INV_SBOX), keys[r])
    return block


def add_pad(data):
    count = BLOCK - len(data) % BLOCK
    return data + bytes([count]) * count


def strip_pad(data):
    count = data[-1]
    if not 1 <= count <= BLOCK or data[-count:] != bytes([count]) * count:
        raise ValueError("bad padding (wrong key or corrupted data)")
    return data[:-count]


def encrypt_message(text, key):
    keys = derive_keys(key)
    padded = add_pad(text.encode("utf-8"))
    cipher = b"".join(encrypt_block(padded[i:i + BLOCK], keys)
                      for i in range(0, len(padded), BLOCK))
    return base64.b64encode(cipher).decode()


def decrypt_message(text, key):
    keys = derive_keys(key)
    raw = base64.b64decode(text)
    if not raw or len(raw) % BLOCK:
        raise ValueError("ciphertext length must be a multiple of 16 bytes")
    plain = b"".join(decrypt_block(raw[i:i + BLOCK], keys)
                     for i in range(0, len(raw), BLOCK))
    return strip_pad(plain).decode("utf-8")


def ask_key():
    while True:
        key = input("Key (exactly 16 characters = 128 bits): ").encode("utf-8")
        if len(key) == BLOCK:
            return key
        print("Key is %d bits, need exactly 128 bits (16 bytes). Try again." % (len(key) * 8))


def main():
    while True:
        print("\n1) Encrypt  2) Decrypt  3) Exit")
        option = input("Choose: ").strip()
        if option == "3":
            return
        if option not in ("1", "2"):
            print("Please type 1, 2 or 3.")
            continue
        key = ask_key()
        try:
            if option == "1":
                print("Ciphertext (Base64):", encrypt_message(input("Message: "), key))
            else:
                print("Plaintext:", decrypt_message(input("Ciphertext (Base64): ").strip(), key))
        except Exception as err:
            print("Error:", err)


if __name__ == "__main__":
    main()
