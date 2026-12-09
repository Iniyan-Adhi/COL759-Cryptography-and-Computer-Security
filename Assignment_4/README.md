# Bleichenbacher's PKCS#1 v1.5 Padding Oracle Attack

A from-scratch Python implementation of Daniel Bleichenbacher's 1998
adaptive chosen-ciphertext attack on RSA PKCS#1 v1.5 padding — the
"million message attack." Given nothing but a toy RSA key and an
oracle that leaks whether a ciphertext decrypts to validly-padded
plaintext, this recovers the plaintext without ever learning the
private key.

## Background

PKCS#1 v1.5 encodes a message as:

```
0x00 0x02 <random non-zero padding bytes> 0x00 <message>
```

If a server decrypts a ciphertext and reveals — through an error
message, a timing difference, or any other side channel — whether the
first two decrypted bytes are `0x00 0x02`, an attacker can use that
single bit of information, repeated adaptively against a ciphertext
derived from the one they want to decrypt, to recover the full
plaintext. No private key required. This is the original CVE-class
bug behind "Bleichenbacher oracles" / "ROBOT" style attacks that still
turn up in real TLS implementations today.

The attack works in four steps, repeated until the plaintext is
uniquely determined:

1. **Blinding** — find a multiplier `s0` such that `c0 = c * s0^e mod N`
   is itself conforming (used in case the given ciphertext isn't
   conforming to begin with).
2. **Search for the next `s`** such that `c0 * s^e mod N` is
   conforming — handled differently depending on how many candidate
   plaintext intervals currently remain (steps 2a/2b/2c in the paper).
3. **Narrow the interval(s)** of possible plaintext values using the
   newly found `s`.
4. **Terminate** once a single interval has collapsed to one integer —
   that integer, after undoing the blinding, is the plaintext.

## Files

- **`rsa.py`** — a minimal RSA implementation (key generation,
  encryption/decryption, PKCS#1 v1.5 padding) plus `check_padding()`,
  the padding oracle the attack queries. A keypair is generated once
  and cached in `key.pkl`.
- **`attack.py`** — the attack itself. Run directly to see it recover
  a demo message end-to-end.

## Usage

```bash
pip install pycryptodome
python3 attack.py
```

Example output:

```
Target public key (e, n): 3, 768-bit n
Original message: b'Hello, Bleichenbacher!'

Running attack...

Recovered message: b'Hello, Bleichenbacher!'
Time elapsed: 10.16s
PASS
```

To use the attack against a different ciphertext/key, call it
directly:

```python
from attack import attack, extract_message
import rsa

padded = rsa.pad(list(b'some message'))
cipher = rsa.encryption(padded)
cipher_int = int.from_bytes(bytes(cipher), 'big')

e, N = rsa.pub_key
recovered = attack(cipher_int, N, e, verbose=True)  # verbose prints each round
print(bytes(extract_message(recovered)))
```

## Notes on performance

- The demo key is 768 bits with `e = 3` so the attack completes in
  seconds to tens of seconds rather than the hours a realistic 2048-bit
  key would take — the algorithm itself is unchanged, only the
  modulus size differs.
- `check_padding()` here only inspects the first two decrypted bytes
  (`0x00 0x02`), matching the oracle assumed in Bleichenbacher's
  original paper. Some real-world implementations check more of the
  padding structure, which changes the oracle's exact leakage but not
  the overall attack strategy.
- Query counts and timing vary significantly run to run (roughly
  10–60+ seconds observed), since both the random RSA key and the
  blinding value `s0` are randomized.

## Why this exists / scope

This is an educational implementation for understanding and testing
padding-oracle vulnerabilities — e.g., verifying that your own
server-side RSA/PKCS#1 code does not leak a distinguishable oracle.
`check_padding()` here is a local, in-process function standing in for
what would otherwise be a live oracle; this code does not target or
attempt to attack any external system, and shouldn't be pointed at one
you don't own or have explicit authorization to test.

## References

- D. Bleichenbacher, *"Chosen Ciphertext Attacks Against Protocols
  Based on the RSA Encryption Standard PKCS #1"*, CRYPTO 1998.
- [RFC 2313 — PKCS #1: RSA Encryption](https://www.rfc-editor.org/rfc/rfc2313)
