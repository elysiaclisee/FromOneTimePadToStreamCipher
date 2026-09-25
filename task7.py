def lfsr_step(state: int, n: int, taps: list) -> tuple:
    out_bit = state & 1
    feedback = 0
    for t in taps:
        feedback ^= (state >> t) & 1
    next_state = (state >> 1) | (feedback << (n - 1))
    return out_bit, next_state

def lfsr_bytes_gen(seed: int, n: int, taps: list, length: int) -> tuple:
    state = seed
    output = bytearray(length)
    for byte_idx in range(length):
        b = 0
        for bit_idx in range(8):
            out_bit, state = lfsr_step(state, n, taps) 
            b |= (out_bit << bit_idx)
        output[byte_idx] = b
    return bytes(output), state

def berlekamp_massey(stream_bits):
    n = len(stream_bits)
    c = [0] * (n + 1)
    b = [0] * (n + 1)
    c[0] = 1
    b[0] = 1
    l = 0
    m = 1

    for i in range(n):
        d = stream_bits[i]
        for j in range(1, l + 1):
            d ^= c[j] & stream_bits[i - j]

        if d == 1:
            temp = list(c)
            for j in range(n + 1 - m):
                c[j + m] ^= b[j]
            if 2 * l <= i:
                l = i + 1 - l
                b = temp
                m = 1
            else:
                m += 1
        else:
            m += 1

    taps = [
        (l - j) for j in range(1, l + 1) if c[j] == 1 and (l - j) != 0
    ]
    taps.append(0)
    return l, sorted(taps)

def main():
    cipherhex = (
        "3d5cae3331120fe78d2359b8998d846d5230dc78741f3880d0e36e3fb4659796"
        "4a5841c015c4e29f25bbdcb0f946993cd2af3984176325a9688ab8ab6d07dfda"
        "f2f680eee88923ccc31738ce4c3c9962a5b92873b3064e64a69054def9c71331"
    )
    ciphertext = bytes.fromhex(cipherhex)

    known_prefix = b"From: ex"

    known_keystream = bytes(c ^ m for c, m in zip(ciphertext[:8], known_prefix))

    seed = int.from_bytes(known_keystream[:4], "little")
    print(f"Seed: {seed:08x}")

    n = 32
    btaps = [0, 10, 30, 31]
    fullkey, _ = lfsr_bytes_gen(seed, n, btaps, len(ciphertext))
    plaintext = bytes(c ^ k for c, k in zip(ciphertext, fullkey))

    print("Decrypted message:")
    print(plaintext.decode("utf-8", errors="replace"))

    known_bits = []
    for byte in known_keystream:
        for bit_i in range(8):
            known_bits.append((byte >> bit_i) & 1)

    l, btaps = berlekamp_massey(known_bits)
    print(f"Berlekamp-Massey determined register length: {l}")
    print(f"Taps: {btaps}")

main()