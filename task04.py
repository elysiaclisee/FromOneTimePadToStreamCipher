from nacl.secret import SecretBox
import os
import time
import hashlib
import nacl.utils

CHUNK = 1024 * 1024 #1MiB 

def G(key, nonce, n):
    box = SecretBox(key)

    encrypted = box.encrypt(bytes(n), nonce)
    return encrypted.ciphertext[16:]

def fast_xor(a, b):
    length = len(a)
    a_int = int.from_bytes(a, "little")
    b_int = int.from_bytes(b, "little")
    return (a_int ^ b_int).to_bytes(length, "little")

def sha_256(filepath):
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(CHUNK):
            h.update(chunk)

    return h.hexdigest()

def encrypted_file(in_path, out_path, key, buggy_counter = False):
    start_time = time.time()
    prefix = os.urandom(16)

    with open(in_path, "rb") as fin, open(out_path, "wb") as fout:
        fout.write(prefix)
        i = 0
        while chunk := fin.read(CHUNK):
            counter = 0 if buggy_counter else i
            nonce = prefix + counter.to_bytes(8, "little")
            pad = G(key, nonce, len(chunk))
            fout.write(fast_xor(pad, chunk))

            i += 1

    end_time = time.time()
    return end_time - start_time

def decrypted_file(in_path, out_path, key, buggy_counter = False):
    with open(in_path, "rb") as fin, open(out_path, "wb") as fout:
        prefix = fin.read(16)
        i = 0 
        while chunk := fin.read(CHUNK):
            counter = 0 if buggy_counter else i
            nonce = prefix + counter.to_bytes(8, "little")
            pad = G(key, nonce, len(chunk))
            fout.write(fast_xor(pad, chunk))

            i += 1

def main():
    if not os.path.exists("book.pdf"):
        print("Cannot find book.pdf")
        return

    key = nacl.utils.random(32)
    prefix = nacl.utils.random(16)

    enc_time = encrypted_file("book.pdf", "book.enc", key)
    decrypted_file("book.enc", "book.pdf", key)

    origin_size = os.path.getsize("book.pdf")
    enc_size = os.path.getsize("book.enc")

    pdf_book_sha256 = sha_256("book.pdf")
    enc_book_sha256 = sha_256("book.enc")

    with open("book.pdf", "rb") as f:
        p_first_16 = f.read(16)

    with open("book.enc", "rb") as f:
        f.seek(16)
        c_first_16 = f.read(16)

    print(f"Key: {key.hex()}")
    print(f"Key size: {len(key)}")
    print("----------------")
    print(f"Size of book.pdf: {origin_size}")
    print(f"Size of book.enc: {enc_size}")
    print("----------------")
    print(f"First 16 bytes of plaintext: {p_first_16.hex()}")
    print(f"First 16 bytes of ciphertext: {c_first_16.hex()}")
    print("----------------")
    print(f"SHA-256 of book.pdf: {pdf_book_sha256}")
    print(f"SHA-256 of book.enc: {enc_book_sha256}")
    print(f"SHA-256 match: {enc_book_sha256 == pdf_book_sha256}")
    print("----------------")
    print(f"Encryption time: {enc_time}")
    print()


    #Bugger version: Fogotten counter
    encrypted_file("book.pdf", "book_buggy.enc", key, buggy_counter=True)

    # First 2 chunks in pt and ct
    with open("book.pdf", "rb") as f:
        m0 = f.read(CHUNK)
        m1 = f.read(CHUNK)
    min_len = min(len(m0), len(m1))
    m0, m1 = m0[:min_len], m1[:min_len]
    m0_xor_m1 = fast_xor(m0, m1)

    #Normal version
    with open("book_buggy.enc", "rb") as f:
        f.seek(16)
        c0_norm = f.read(CHUNK)
        c1_norm = f.read(CHUNK)
    print(f"Buggy - Is c0 ^ c1 == m0 ^ m1: {fast_xor(c0_norm, c1_norm) == m0_xor_m1}")


main()

