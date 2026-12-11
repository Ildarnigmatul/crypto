# RSA signatures: RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017).
# Depends on rsa.py (keys, RSA primitives) and sha256.py (hash).

from rsa import (MODULUS_BITS, byte_length, i2osp, os2ip, private_op,
                 public_op, new_keypair, read_key, write_key)
from sha256 import sha256

# separate key files: a signing key must not double as an encryption key
SIGN_PUB_FILE = "sign_public_key.txt"
SIGN_PRIV_FILE = "sign_private_key.txt"

# ASN.1 DigestInfo prefix identifying SHA-256 (RFC 8017, section 9.2, note 1)
DIGEST_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")


def encode_message(message, length):
    """EM = 00 01 FF..FF 00 || DigestInfo || hash."""
    suffix = DIGEST_PREFIX + bytes.fromhex(sha256(message))
    if length < len(suffix) + 11:
        raise ValueError("intended encoded message length too short")
    filler = b"\xff" * (length - len(suffix) - 3)
    return b"\x00\x01" + filler + b"\x00" + suffix


def sign(message, priv):
    size = byte_length(priv["n"])
    encoded = encode_message(message, size)
    return i2osp(private_op(os2ip(encoded), priv), size)


def verify(message, signature, pub):
    size = byte_length(pub["n"])
    if len(signature) != size:
        return False
    number = os2ip(signature)
    if number >= pub["n"]:
        return False
    recovered = i2osp(public_op(number, pub), size)
    return recovered == encode_message(message, size)


def load_bytes(path):
    with open(path, "rb") as fh:
        return fh.read()


def main():
    while True:
        print("\n1. Generate signing key pair\n2. Sign file\n3. Verify signature\n4. Exit")
        option = input("Choose an option: ")

        if option == "1":
            print("Generating a %d-bit key pair..." % MODULUS_BITS)
            pub, priv = new_keypair()
            write_key(pub, SIGN_PUB_FILE)
            write_key(priv, SIGN_PRIV_FILE)
            print("Public key saved to " + SIGN_PUB_FILE)
            print("Private key saved to " + SIGN_PRIV_FILE)

        elif option == "2":
            try:
                priv = read_key(SIGN_PRIV_FILE)
            except OSError:
                print("Cannot read private key. Generate a key pair first.")
                continue
            path = input("Enter file path: ")
            try:
                content = load_bytes(path)
            except OSError:
                print("Cannot read file.")
                continue
            sig_hex = sign(content, priv).hex()
            with open(path + ".sig", "w") as fh:
                fh.write(sig_hex)
            print("\nSignature saved to %s.sig" % path)
            print(sig_hex)

        elif option == "3":
            try:
                pub = read_key(SIGN_PUB_FILE)
            except OSError:
                print("Cannot read public key.")
                continue
            path = input("Enter file path: ")
            sig_path = input("Enter signature path [%s.sig]: " % path) or path + ".sig"
            try:
                content = load_bytes(path)
                signature = bytes.fromhex(load_bytes(sig_path).decode().strip())
            except (OSError, ValueError):
                print("Cannot read file or signature.")
                continue
            print("\nSignature is VALID." if verify(content, signature, pub)
                  else "\nSignature is INVALID.")

        elif option == "4":
            return
        else:
            print("Invalid option.")


if __name__ == "__main__":
    main()
