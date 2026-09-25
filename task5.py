import nacl.utils
from nacl.secret import SecretBox
from nacl.exceptions import CryptoError

#reuse from task 3
def strxor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

def G(key, nonce, n):
    box = SecretBox(key)
    encrypted = box.encrypt(bytes(n), nonce)
    return encrypted.ciphertext[16:]

def encrypt(key, nonce, msg):
    pad = G(key, nonce, len(msg))
    return nonce + strxor(pad, msg)

def decrypt(key, ciphertext):
    nonce = ciphertext[:24]
    body = ciphertext[24:]
    pad = G(key, nonce, len(body))
    return strxor(pad, body)

def main():
    key = nacl.utils.random(32) #SecretBox uses XSalsa20-Poly1305 -> strictly 32 byte key
    nonce = nacl.utils.random(24)

    msg = b"PAY BOB 0100 USD"
    target = b"PAY BOB 9900 USD"

    c = encrypt(key, nonce, msg)
    print("Original ciphertext: " + c.hex())

    #find diff betw original and target message
    dif = strxor(msg, target)

    c_forged = bytearray(c)
    for i in range(len(dif)):
        c_forged[24 + i] ^= dif[i] #skip 24 byte nonce
    c_forged = bytes(c_forged)

    print("Forged ciphertext: " + c_forged.hex())
    print("Forged plaintext: " + decrypt(key, c_forged).decode("utf-8"))

    #attempt on a real SecretBox ciphertext (box.encrypt(msg), layout: nonce 24 B, tag 16 B, body)
    box = SecretBox(key)
    real_c = bytearray(box.encrypt(msg, nonce))
    for i in range(len(dif)):
        real_c[24 + 16 + i] ^= dif[i]

    try:
        box.decrypt(bytes(real_c))
    except CryptoError as e:
        print(e)

if __name__ == "__main__":
    main()