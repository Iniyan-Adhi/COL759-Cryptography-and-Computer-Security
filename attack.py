"""
attack.py

Bleichenbacher's 1998 adaptive-chosen-ciphertext ("million message") attack
on PKCS#1 v1.5 padding, run against the toy RSA implementation in rsa.py.

rsa.check_padding() expects a list of byte values (the same format
rsa.encryption() returns), not a raw integer -- every oracle call below
converts the candidate ciphertext integer to a MODULUS_SIZE-byte list
before calling it.
"""

import random

from rsa import check_padding, MODULUS_SIZE


def ceil_div(a, b):
    return -(-a // b)  # equivalent to math.ceil(a / b) for ints


def int_to_bytes(x, k):
    return list(x.to_bytes(k, byteorder='big'))


def attack(cipher_text, N, e, k=MODULUS_SIZE, verbose=False):
    """
    Recover the PKCS#1-padded plaintext of `cipher_text` using only
    check_padding() as an oracle.

    cipher_text : the ciphertext, as an integer (0 <= cipher_text < N)
    N, e        : the RSA public key
    k           : modulus size in bytes (defaults to rsa.MODULUS_SIZE)
    verbose     : print progress (interval count/width) each round

    Returns the recovered plaintext as a list of ints -- the full
    k-byte PKCS#1 block: [0x00, 0x02, <PS...>, 0x00, <message...>].
    """

    def oracle(c_int):
        return check_padding(int_to_bytes(c_int % N, k))

    B = 2 ** (8 * (k - 2))

    # --- Step 1: Blinding ---
    # Find s0 such that c0 = cipher_text * s0^e mod N is itself PKCS
    # conforming. If cipher_text is already conforming, s0 = 1 works.
    s0 = 1
    matched = oracle(cipher_text)
    while not matched:
        s0 = random.randint(1, N - 1)
        mul = pow(s0, e, N)
        matched = oracle((mul * cipher_text) % N)

    c0 = (pow(s0, e, N) * cipher_text) % N

    intervals = [(2 * B, 3 * B - 1)]
    i = 1
    s = None

    while True:
        # --- Step 2: find the next s ---
        if i == 1:
            # 2a: initial search, starting at ceil(N / 3B)
            s = ceil_div(N, 3 * B)
            while True:
                mul = pow(s, e, N)
                if oracle((mul * c0) % N):
                    break
                s += 1

        elif len(intervals) > 1:
            # 2b: more than one interval remains -- plain linear search
            s += 1
            while True:
                mul = pow(s, e, N)
                if oracle((mul * c0) % N):
                    break
                s += 1

        else:
            # 2c: exactly one interval remains -- narrow, targeted search
            a, b = intervals[0]
            r = ceil_div(2 * (b * s - 2 * B), N)
            found = False
            while not found:
                s_lo = ceil_div(2 * B + r * N, b)
                s_hi = (3 * B - 1 + r * N) // a
                for cand in range(s_lo, s_hi + 1):
                    mul = pow(cand, e, N)
                    if oracle((mul * c0) % N):
                        s = cand
                        found = True
                        break
                if not found:
                    r += 1

        # --- Step 3: narrow the set of intervals using the new s ---
        new_intervals = set()
        for (a, b) in intervals:
            r_min = ceil_div(a * s - 3 * B + 1, N)
            r_max = (b * s - 2 * B) // N
            for r in range(r_min, r_max + 1):
                new_a = max(a, ceil_div(2 * B + r * N, s))
                new_b = min(b, (3 * B - 1 + r * N) // s)
                if new_a <= new_b:
                    new_intervals.add((new_a, new_b))

        intervals = sorted(new_intervals)

        if verbose:
            width = sum(b - a for a, b in intervals)
            print(f"  round {i:4d}: s={s}, intervals={len(intervals)}, "
                  f"width ~2^{width.bit_length()}")

        # --- Step 4: termination ---
        if len(intervals) == 1 and intervals[0][0] == intervals[0][1]:
            a = intervals[0][0]
            m = (a * pow(s0, -1, N)) % N  # undo blinding
            return int_to_bytes(m, k)

        i += 1


def extract_message(padded_bytes):
    """Strip the 0x00 0x02 <PS> 0x00 prefix, returning just the message."""
    sep_index = padded_bytes.index(0x00, 2)
    return padded_bytes[sep_index + 1:]


if __name__ == '__main__':
    import time
    import rsa

    message = b'Hello, Bleichenbacher!'
    print(f"Target public key (e, n): {rsa.pub_key[0]}, "
          f"{rsa.pub_key[1].bit_length()}-bit n")
    print(f"Original message: {message!r}\n")

    padded = rsa.pad(list(message))
    cipher_list = rsa.encryption(padded)
    cipher_int = int.from_bytes(bytes(cipher_list), byteorder='big')

    e, N = rsa.pub_key

    print("Running attack...")
    start = time.time()
    recovered_block = attack(cipher_int, N, e, verbose=False)
    elapsed = time.time() - start

    recovered_message = bytes(extract_message(recovered_block))

    print(f"\nRecovered message: {recovered_message!r}")
    print(f"Time elapsed: {elapsed:.2f}s")
    print("PASS" if recovered_message == message else "FAIL")
