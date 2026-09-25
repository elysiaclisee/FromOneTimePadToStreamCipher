import os
MSGS = [
    b"Send the final report to the dean before Friday noon.",
    b"The exam for the course starts at eight in room D9.",
    b"Lunch will be served in the main hall at half past twelve.",
]
def random(size=16):
    return os.urandom(size)

def strxor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b)) #zip create tuple to xor for each pair of bytes string a, b

def encrypt(key: bytes, msg: bytes) -> bytes:
    if len(msg) > len(key):
        raise ValueError("Message longer than key")
    return strxor(key[:len(msg)], msg) #take key of same length as msg bcs they r compared bitwise (xor)

def decrypt(key: bytes, ciphertext: bytes) -> bytes:
    return strxor(key[:len(ciphertext)], ciphertext) #xor again w the key decrypt

def main():
    key = random(1024)
    print("Key: " + key[:32].hex())
    print()
    ciphertexts = []
    for msg in MSGS:
        c = encrypt(key, msg)
        ciphertexts.append(c)
        print("Encrypted: " + c.hex())
        print("Plaintext: " + decrypt(key, c).decode("utf-8"))
        print()

    with open("ciphertexts.txt", "w") as f:
        for c in ciphertexts:
            f.write(c.hex() + "\n")

    long_msg = b"A" * 1500
    print(len(strxor(key, long_msg)))
    try:
        encrypt(key, long_msg)
    except ValueError as e:
        print(e)

if __name__ == "__main__":
    main()