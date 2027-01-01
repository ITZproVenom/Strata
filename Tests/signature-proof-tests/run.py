#!/usr/bin/env python3
"""Portable fixture tests for the host-only Mach-O/CMS parser; not an iOS/sandbox test.

Requires Python 3, a C compiler, OpenSSL 3.x headers/libcrypto and openssl CLI.
All certificates and executable bytes are synthetic and generated in a temp dir.
Run: python3 Tests/signature-proof-tests/run.py
"""
import ctypes
import hashlib
import os
import pathlib
import random
import struct
import subprocess
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
U8 = ctypes.c_ubyte
PTR = ctypes.POINTER(U8)
BE = ">"
LE = "<"


def ints(*x, endian=BE):
    return struct.pack(endian + "I" * len(x), *x)


def blob(magic, content):
    return ints(magic, len(content) + 8) + content


def superblob(items):
    cursor = 12 + 8 * len(items)
    indexes, contents = [], []
    for tag, data in items:
        indexes.append(ints(tag, cursor))
        contents.append(data)
        cursor += len(data)
    return ints(0xFADE0CC0, cursor, len(items)) + b"".join(indexes + contents)


XML = b'<?xml version="1.0"?><plist version="1.0"><dict><key>application-identifier</key><string>TEST.fixture</string></dict></plist>'
DER = b"\x30\x05\x0c\x03abc"
IMAGE_LENGTH = 4096
SIGNATURE_LENGTH = 16384


def fixture_base(subtype, decoy):
    header = ints(0xFEEDFACF, 0x0100000C, subtype, 2, 1, 16, 0, 0, endian=LE)
    command = ints(0x1D, 16, IMAGE_LENGTH, SIGNATURE_LENGTH, endian=LE)
    body = header + command + decoy
    assert len(body) < IMAGE_LENGTH
    return body.ljust(IMAGE_LENGTH, b"\x00")


def code_directory(image, xml, der, hash_type):
    algo, digest_size = {1: (hashlib.sha1, 20), 2: (hashlib.sha256, 32), 3: (hashlib.sha256, 20), 4: (hashlib.sha384, 48)}[hash_type]

    def digest(data):
        return algo(data).digest()[:digest_size]

    identity = b"TEST.fixture\x00"
    special = digest(der) + b"\x00" * digest_size + digest(xml) + b"\x00" * digest_size * 4
    code = digest(image)
    header_size = 88
    hash_off = header_size + len(identity) + len(special)
    length = hash_off + len(code)
    cd = ints(0xFADE0C02, length, 0x20400, 0, hash_off, header_size, 7, 1, IMAGE_LENGTH)
    cd += bytes((digest_size, hash_type, 0, 12))
    cd = cd.ljust(header_size, b"\x00") + identity + special + code
    assert len(cd) == length
    return cd


def fat(images, subtypes):
    cursor = 4096
    parts = []
    for image, subtype in zip(images, subtypes):
        parts.append((0x0100000C, subtype, cursor, len(image), 12))
        cursor += ((len(image) + 4095) // 4096) * 4096
    binary = bytearray(cursor)
    table = ints(0xCAFEBABE, len(images)) + b"".join(ints(*p) for p in parts)
    binary[:len(table)] = table
    for image, p in zip(images, parts):
        binary[p[2]:p[2]+len(image)] = image
    return bytes(binary)


def changed(data, offset, value):
    result = bytearray(data)
    result[offset:offset + len(value)] = value
    return bytes(result)


def main():
    with tempfile.TemporaryDirectory(prefix="strata-signature-tests-") as work:
        work = pathlib.Path(work)
        lib = work / ("proof.dylib" if os.uname().sysname == "Darwin" else "proof.so")
        subprocess.run([
            os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wpedantic",
            "-fPIC", "-shared", *os.environ.get("STRATA_OPENSSL_CFLAGS", "").split(),
            str(ROOT / "ZSign/StrataSignatureProof.c"), *os.environ.get("STRATA_OPENSSL_LDFLAGS", "").split(),
            "-lcrypto", "-o", str(lib)], check=True)

        def command(*args):
            subprocess.run(["openssl", *args], cwd=work, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=True)

        for name, serial in (("actual", "11"), ("decoy", "22"), ("second", "33")):
            command("req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=" + name, "-set_serial", serial,
                    "-keyout", name + ".key", "-out", name + ".pem")
            command("x509", "-in", name + ".pem", "-outform", "DER", "-out", name + ".der")

        actual = (work / "actual.der").read_bytes()
        decoy = (work / "decoy.der").read_bytes()

        def cms(cd, signer="actual", detached=True, multiple=False):
            (work / "cd").write_bytes(cd)
            args = ["cms", "-sign", "-binary", "-in", "cd", "-signer", signer + ".pem",
                    "-inkey", signer + ".key", "-certfile", "decoy.pem", "-outform", "DER", "-out", "cms"]
            if not detached:
                args.append("-nodetach")
            if multiple:
                args += ["-signer", "second.pem", "-inkey", "second.key"]
            command(*args)
            return (work / "cms").read_bytes()

        def prepare(subtype=0, hash_type=2, signer="actual", detached=True, multiple=False, xml=XML):
            image = fixture_base(subtype, decoy)
            xml_blob, der_blob = blob(0xFADE7171, xml), blob(0xFADE7172, DER)
            cd = code_directory(image, xml_blob, der_blob, hash_type)
            cms_bytes = cms(cd, signer, detached, multiple)
            items = [(0, cd), (5, xml_blob), (7, der_blob), (0x10000, blob(0xFADE0B01, cms_bytes))]
            return image, items

        def mach(image, items):
            signature = superblob(items)
            assert len(signature) < SIGNATURE_LENGTH
            return image + signature.ljust(SIGNATURE_LENGTH, b"\x00")

        library = ctypes.CDLL(str(lib))
        verify = library.StrataCopyVerifiedMachOIdentity
        verify.argtypes = [PTR, ctypes.c_size_t, ctypes.POINTER(PTR), ctypes.POINTER(ctypes.c_size_t),
                           ctypes.POINTER(PTR), ctypes.POINTER(ctypes.c_size_t)]
        verify.restype = ctypes.c_int
        libc = ctypes.CDLL(None)
        libc.free.argtypes = [ctypes.c_void_p]
        libc.free.restype = None
        tested = 0

        def check(data, accept=False, certificate=actual, expected_xml=XML):
            nonlocal tested
            cert, xml = PTR(), PTR()
            cert_len, xml_len = ctypes.c_size_t(), ctypes.c_size_t()
            storage = (U8 * len(data)).from_buffer_copy(data)
            result = verify(storage, len(data), ctypes.byref(cert), ctypes.byref(cert_len), ctypes.byref(xml), ctypes.byref(xml_len))
            assert bool(result) == accept, (tested, bool(result), accept)
            if accept:
                assert ctypes.string_at(cert, cert_len.value) == certificate
                assert ctypes.string_at(xml, xml_len.value) == expected_xml
                libc.free(cert)
                libc.free(xml)
            else:
                assert not cert and not xml and cert_len.value == 0 and xml_len.value == 0
            tested += 1

        image, items = prepare()
        good = mach(image, items)
        check(good, True)  # The executable contains an unrelated DER certificate.
        for ht in (1, 3, 4):
            check(mach(*prepare(hash_type=ht)), True)
        check(mach(*prepare(subtype=2)), True)
        check(mach(*prepare(signer="second")), True, (work / "second.der").read_bytes())
        check(mach(*prepare(detached=False)))
        check(mach(*prepare(multiple=True)))

        # Cert list contents are not proof: tamper only with signed CMS bytes.
        cms_slot = items[-1][1]
        check(mach(image, items[:-1] + [(0x10000, cms_slot[:-1] + bytes([cms_slot[-1] ^ 1]))]))
        check(mach(image, items[:-1] + [(0x10000, blob(0xFADE0B01, b""))]))
        check(mach(image, items[:-1]))
        check(mach(image, items + [items[1]]))
        check(mach(image, [items[0], *items[2:]]))
        check(mach(image, [items[0], items[1], items[3]]))
        check(mach(image, [items[0], (5, blob(0xFADE7171, XML + b"tampered")), items[2], items[3]]))
        check(mach(image, [items[0], items[1], (7, blob(0xFADE7172, b"changed")), items[3]]))
        check(mach(changed(image, 3000, b"changed code"), items))
        # Correctly recalculate the page hashes but retain the old signature.
        changed_image = changed(image, 3000, b"changed code")
        new_cd = code_directory(changed_image, items[1][1], items[2][1], 2)
        check(mach(changed_image, [(0, new_cd), *items[1:]]))
        check(mach(image, [(0, changed(items[0][1], 16, ints(0xFFFFFFF0))), *items[1:]]))
        check(changed(good, 36, ints(0xFFFFFFF0, endian=LE)))
        check(changed(good, 40, ints(0xFFFFFFF0, endian=LE)))
        check(changed(good, 44, ints(0xFFFFFFF0, endian=LE)))
        check(changed(good, IMAGE_LENGTH + 4, ints(0xFFFFFFF0)))
        check(changed(good, IMAGE_LENGTH + 8, ints(0xFFFFFFF0)))
        check(changed(good, IMAGE_LENGTH + 16, ints(0xFFFFFFF0)))
        check(changed(good, IMAGE_LENGTH + 24, good[IMAGE_LENGTH+16:IMAGE_LENGTH+20])) # overlapping slots
        check(good + b"unsigned append")

        good_e = mach(*prepare(subtype=2))
        check(fat([good, good_e], [0, 2]), True)
        check(fat([good, good_e], [0, 2])[:-SIGNATURE_LENGTH])
        check(fat([good, good_e], [0, 3]))
        check(fat([good, good], [0, 0]))
        check(fat([good, mach(*prepare(subtype=2, signer="second"))], [0, 2]))
        check(fat([good, mach(*prepare(subtype=2, xml=XML.replace(b"TEST.fixture", b"TEST.modified")))], [0, 2]))
        check(changed(fat([good, good_e], [0, 2]), 36, ints(4096))) # overlapping slices

        for limit in (0, 1, 4, 12, 16, 31, 32, 47, 48, 4095, 4096, 4107, 4120, len(good)-1):
            check(good[:limit])
        # Deterministic malformed offset/count/load-command mutation smoke tests.
        rng = random.Random(1729)
        for _ in range(250):
            offset = rng.randrange(0, IMAGE_LENGTH)
            check(changed(good, offset, bytes([good[offset] ^ 0x80])))

        print(f"PASS: {tested} generated Mach-O/CMS proof checks")


if __name__ == "__main__":
    main()
