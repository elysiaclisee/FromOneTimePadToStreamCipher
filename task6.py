import os

def lfsr_step(state: int, n: int, taps: list) -> tuple:
    out_bit = state & 1
    feedback = 0
    for t in taps:
        feedback ^= (state >> t) & 1
    next_state = (state >> 1) | (feedback << (n - 1))
    return out_bit, next_state

def get_period(n: int, taps: list, seed: int) -> int:
    initial = seed
    state = seed
    steps = 0
    while True:
        _, state = lfsr_step(state, n, taps)
        steps += 1
        if state == initial:
            return steps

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

def main():
    state = 9
    bits = []
    for _ in range(16):
        b, state = lfsr_step(state, 4, [0, 1])
        bits.append(str(b))
    print("First 16 output bits with n = 4, taps {0, 1}, seed 1001: " + "".join(bits))

    print(f"Steps for n = 4, taps {{0, 1}}, seed 1001: {get_period(4, [0, 1], 9)}")
    print(f"Steps for n = 16, taps {{0, 2, 3, 5}}, seed 1: {get_period(16, [0, 2, 3, 5], 1)}")
    print(f"Steps for n = 16, taps {{0, 8}}, seed 1: {get_period(16, [0, 8], 1)}")

    msg = b"From: exam-office@example.edu\nSubject: final exam \nRoom B1-401, 8:00 on Monday."
    seed32 = int.from_bytes(os.urandom(4), "little") or 1

    pad, _ = lfsr_bytes_gen(seed32, 32, [0, 10, 30, 31], len(msg))
    ciphertext = bytes(a ^ b for a, b in zip(msg, pad))
    print("Seed: " + f"{seed32:08x}")
    print("Ciphertext: " + ciphertext.hex())

    sample, _ = lfsr_bytes_gen(seed32, 32, [0, 10, 30, 31], 65536)
    ones = sum(bin(b).count("1") for b in sample)
    print("Fraction of 1‑bits in 64 KiB of output: ", end = "")
    print(f"{ones / (65536 * 8):.6f}")

if __name__ == "__main__":
    main()