def strxor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

def main():
    with open("ciphertexts.txt", "r") as f:
        lines = [bytes.fromhex(line.strip()) for line in f if line.strip()] #exclude empty string
    c1, c2 = lines[0], lines[1]

    c1_xor_c2 = strxor(c1, c2)
    print("c1 XOR c2: " + c1_xor_c2.hex())

    m1 = b"Send the final report to the dean before Friday noon."
    m2 = b"The exam for the course starts at eight in room D9."
    print("Matches m1 XOR m2:", end=" ")
    print(c1_xor_c2 == strxor(m1, m2))

    print("Position cribbed:")
    crib = b"the"
    for pos in range(len(c1_xor_c2) - len(crib) + 1): #crib wont go off array
        segment = c1_xor_c2[pos:pos + len(crib)]
        dragged = strxor(segment, crib)
        if all(chr(b).islower() or chr(b) == " " for b in dragged):
            print(pos, dragged.decode("latin1"), end=" ")

    print()
    target_m = b"Nothing to see here.".ljust(len(c1), b" ")
    k_prime = strxor(c1, target_m)
    print("First 32 bit of k: " + k_prime[:32].hex())
    print("Decryption under k: " + strxor(c1, k_prime).decode("utf-8"))

if __name__ == "__main__":
    main()