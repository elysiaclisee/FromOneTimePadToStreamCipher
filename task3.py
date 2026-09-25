import nacl.utils
from nacl.secret import SecretBox

def strxor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

def G(key: bytes, nonce: bytes, n: int) -> bytes:
    box = SecretBox(key)
    return box.encrypt(bytes(n), nonce).ciphertext[16:16 + n]

def encrypt(key: bytes, nonce: bytes, msg: bytes) -> bytes:
    return nonce + strxor(msg, G(key, nonce, len(msg)))

def decrypt(key: bytes, ciphertext: bytes) -> bytes:
    nonce = ciphertext[:24]
    body = ciphertext[24:]
    return strxor(body, G(key, nonce, len(body)))

def main():
    key = nacl.utils.random(32)
    nonce = nacl.utils.random(24)
    print(key.hex())
    print(nonce.hex())
    print(G(key, nonce, 64)[:32].hex())

    m1 = b"Send the final report to the dean before Friday noon."
    m2 = b"The exam for the course starts at eight in room D9."

    c1 = encrypt(key, nacl.utils.random(24), m1)
    c2 = encrypt(key, nacl.utils.random(24), m1)
    print(c1.hex())
    print(c2.hex())
    print(decrypt(key, c1).decode("utf-8"))

    fixed_nonce = nacl.utils.random(24)
    pad = G(key, fixed_nonce, max(len(m1), len(m2)))
    c1_fixed = strxor(m1, pad[:len(m1)])
    c2_fixed = strxor(m2, pad[:len(m2)])
    print(strxor(c1_fixed, c2_fixed) == strxor(m1, m2))

if __name__ == "__main__":
    main()