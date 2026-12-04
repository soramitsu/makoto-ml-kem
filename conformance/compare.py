"""Compare the native ML-KEM-768 entry points with published answers and stock Rust."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", required=True, type=Path)
    parser.add_argument("--reference", type=Path, help="reference.rs linked with the current Iroha Cargo artifacts")
    args = parser.parse_args()
    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    if args.reference is None:
        subprocess.run(["cargo", "build", "--quiet", "--locked", "--manifest-path", HERE / "Cargo.toml"], check=True)
    native = HERE / "target/debug/kem_vectors"
    rust = args.reference.resolve() if args.reference is not None else HERE / "target/debug/reference"
    cases = []

    def reference(op, data):
        return subprocess.check_output([rust], input=bytes([op]) + data)

    def add(label, op, data, expected=None):
        result = reference(op, data)
        if expected is not None and result != expected:
            raise ValueError(f"stock Rust differs from {label}")
        cases.append((label, bytes([op]) + data + result))
        return result

    for row in json.loads((HERE / "known_answers.json").read_bytes()):
        add(row["case"], row["op"], bytes.fromhex(row["input"]), bytes.fromhex(row["expected"]))
    fixed = len(cases)
    for index in range(12):
        seed = hashlib.shake_256(f"ML-KEM-768 seed {index}".encode()).digest(64)
        msg = hashlib.shake_256(f"encapsulation {index}".encode()).digest(32)
        pk = add(f"public {index}", 1, seed)
        encoded = add(f"encapsulate {index}", 2, pk + msg)
        assert len(encoded) == 1121 and encoded[0] == 1
        ct, shared = encoded[1:-32], encoded[-32:]
        add(f"valid decapsulation {index}", 3, seed + ct, shared)
        for position in (0, (113 * index + 59) % len(ct), len(ct) - 1):
            altered = bytearray(ct)
            altered[position] ^= 1 << (index % 8)
            rejected = hashlib.shake_256(seed[32:] + altered).digest(32)
            add(f"rejection {index}:{position}", 3, seed + altered, rejected)
        # z contributes only to implicit rejection, independently of key generation.
        other = seed[:32] + hashlib.sha3_256(seed[32:]).digest()
        add(f"same d, different z {index}", 1, other, pk)
        add(f"other z valid {index}", 3, other + ct, shared)
        add(f"other z rejected {index}", 3, other + altered, hashlib.shake_256(other[32:] + altered).digest(32))
        invalid = bytearray(pk)
        offset = 3 * ((83 * index) % 384)
        invalid[offset] = 255
        invalid[offset + 1] |= 15
        add(f"invalid coefficient {index}", 2, invalid + msg, b"\0")
    result = subprocess.run([native], input=b"".join(data for _, data in cases), stdout=subprocess.PIPE)
    if result.returncode:
        ordinal = int(result.stdout.strip()) if result.stdout.strip() else None
        raise RuntimeError(f"native mismatch at {cases[ordinal][0] if ordinal is not None else 'unknown case'}")
    print(f"{len(cases)} native comparisons passed, including {fixed} published answers and "
          f"{len(cases)-fixed} deterministic Rust comparisons.")


if __name__ == "__main__":
    main()
