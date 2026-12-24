"""Reproduce the public Falcon-512 test vectors with the Round-3 reference."""

import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from gen_wire_negatives import keccak256


ARCHIVE_SHA256 = "d9f982bd825b9903b57b686d6d26018dac173a1dff09f224cc39302f9d85a595"
SOURCES = "codec common falcon fft fpr keygen rng shake sign vrfy"

# Private keys never leave this process. All seeds are public test data.
DRIVER = r"""
#include "falcon.h"
#include <stdio.h>

int main(void) {
    unsigned char sk[FALCON_PRIVKEY_SIZE(9)], pk[FALCON_PUBKEY_SIZE(9)];
    unsigned char tmp[FALCON_TMPSIZE_SIGNDYN(9)], sig[FALCON_SIG_PADDED_SIZE(9)];
    unsigned char seed[48], msg[500];
    shake256_context rng;
    if (fread(seed, 1, sizeof seed, stdin) != sizeof seed) return 1;
    shake256_init_prng_from_seed(&rng, seed, sizeof seed);
    if (falcon_keygen_make(&rng, 9, sk, sizeof sk, pk, sizeof pk, tmp, sizeof tmp)) return 2;
    if (fwrite(pk, 1, sizeof pk, stdout) != sizeof pk) return 3;
    size_t n = fread(seed, 1, sizeof seed, stdin);
    if (!n && feof(stdin)) return 0;
    if (n != sizeof seed) return 4;
    shake256_init_prng_from_seed(&rng, seed, sizeof seed);
    size_t len = fread(msg, 1, sizeof msg, stdin), size = sizeof sig;
    if (fgetc(stdin) != EOF || ferror(stdin)) return 5;
    if (falcon_sign_dyn(&rng, sig, &size, FALCON_SIG_PADDED, sk, sizeof sk,
                        msg, len, tmp, sizeof tmp) || size != sizeof sig) return 6;
    if (falcon_verify(sig, size, FALCON_SIG_PADDED, pk, sizeof pk,
                      msg, len, tmp, sizeof tmp)) return 7;
    return fwrite(sig, 1, size, stdout) != size;
}
"""


def digest(keys, roster, threshold):
    nodes = [bytes(32)] * 128
    for index, member in roster.items():
        nodes[index] = keccak256(b"\x00" + keys[member])
    while len(nodes) > 1:
        nodes = [keccak256(a + b) for a, b in zip(nodes[::2], nodes[1::2])]
    tag = keccak256(b"glaux.quorum.direct.falcon512.action.v1")
    policy = (0x01000710 << 224) | (threshold << 160) | (1 << 96)
    return keccak256(tag + nodes[0] + policy.to_bytes(32, "big") + keccak256(b"example action hash"))


def generate(driver):
    def reference(member, message=None):
        # Domain-separated test randomness. Never use these keys outside tests.
        label = b"direct-falcon512/v1/" + bytes([member])
        data = hashlib.shake_256(label + b"key").digest(48)
        if message is not None:
            data += hashlib.shake_256(label + b"sign" + message).digest(48) + message
        return subprocess.check_output([driver], input=data)

    keys = [reference(i) for i in range(3)]
    rows = [key.hex() for key in keys]

    def sign(member, message):
        result = reference(member, message)
        if result[:897] != keys[member] or len(result) != 897 + 666:
            raise ValueError("unexpected reference output")
        rows.append(f"{member} 0x{message.hex()} 0x{result[897:].hex()}")

    normal = {0: 0, 1: 1, 2: 2}
    duplicate = {**normal, 5: 0}
    for roster, threshold, signers in (
        (normal, 1, [0]),
        (normal, 2, [0, 1, 2]),
        ({0: 0, 1: 1, 127: 2}, 2, [0, 2]),
        (duplicate, 1, [0]),
        (duplicate, 2, [0, 1]),
    ):
        message = digest(keys, roster, threshold)
        for member in signers:
            sign(member, message)

    # Additional direct-verifier cases around SHAKE256 rate boundaries.
    for i, length in enumerate((0, 1, 32, 95, 96, 97, 231, 232, 500)):
        sign(i % 3, bytes((j * 151 + i + 1) % 256 for j in range(length)))
    return "\n".join(rows) + "\n"


def main(archive):
    if hashlib.sha256(archive.read_bytes()).hexdigest() != ARCHIVE_SHA256:
        raise ValueError("expected Falcon-impl-20211101.zip")
    with tempfile.TemporaryDirectory() as tmp:
        with ZipFile(archive) as source:
            source.extractall(tmp)
        driver = Path(tmp) / "reference"
        subprocess.run(
            ["cc", "-O2", "-DFALCON_FPEMU=1", "-o", driver,
             *(name + ".c" for name in SOURCES.split()), "-x", "c", "-", "-lm"],
            cwd=Path(tmp) / "Falcon-impl-20211101", input=DRIVER, text=True, check=True,
        )
        sys.stdout.write(generate(driver))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: generate_falcon512_vectors.py Falcon-impl-20211101.zip")
    main(Path(sys.argv[1]))
