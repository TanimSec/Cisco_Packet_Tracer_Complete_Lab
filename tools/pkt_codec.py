"""Encode/decode Cisco Packet Tracer 8.x .pkt files (XML <-> .pkt).

Format: obfuscation layer (reverse + XOR) over Twofish-EAX over qCompress(zlib) XML.
Needs: `pip install twofish` (+ compiled _twofish). Python >= 3.12 lacks `imp`, shimmed below.
"""
import importlib.machinery
import struct
import sys
import types
import zlib

# --- shim for removed `imp` module used by the `twofish` package ---
if "imp" not in sys.modules:
    imp = types.ModuleType("imp")

    def _find_module(name):
        spec = importlib.machinery.PathFinder.find_spec(name)
        if spec is None:
            raise ImportError(name)
        return (None, spec.origin, None)

    imp.find_module = _find_module
    sys.modules["imp"] = imp
import twofish  # noqa: E402

KEY = bytes([137]) * 16
IV = bytes([16]) * 16
BS = 16


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def _dbl(b):
    n = int.from_bytes(b, "big") << 1
    if n >> 128:
        n = (n & ((1 << 128) - 1)) ^ 0x87
    return n.to_bytes(16, "big")


def _omac(tf, t, data):
    L = tf.encrypt(bytes(16))
    k1 = _dbl(L)
    k2 = _dbl(k1)
    msg = bytes(15) + bytes([t]) + data
    blocks = [msg[i:i + BS] for i in range(0, len(msg), BS)]
    last = blocks[-1]
    if len(last) == BS:
        last = _xor(last, k1)
    else:
        last = _xor(last + b"\x80" + bytes(BS - len(last) - 1), k2)
    x = bytes(16)
    for b in blocks[:-1]:
        x = tf.encrypt(_xor(x, b))
    return tf.encrypt(_xor(x, last))


def _ctr(tf, nonce, data):
    ctr = int.from_bytes(nonce, "big")
    out = bytearray()
    for i in range(0, len(data), BS):
        ks = tf.encrypt(((ctr + i // BS) & ((1 << 128) - 1)).to_bytes(16, "big"))
        out += _xor(data[i:i + BS], ks)
    return bytes(out)


def _tag(tf, ct):
    n = _omac(tf, 0, IV)
    h = _omac(tf, 1, b"")
    c = _omac(tf, 2, ct)
    return n, bytes(a ^ b ^ d for a, b, d in zip(n, h, c))


def eax_decrypt(data):
    tf = twofish.Twofish(KEY)
    ct, tag = data[:-16], data[-16:]
    n, calc = _tag(tf, ct)
    if calc != tag:
        raise ValueError("EAX tag mismatch (wrong key/iv or corrupt file)")
    return _ctr(tf, n, ct)


def eax_encrypt(data):
    tf = twofish.Twofish(KEY)
    n = _omac(tf, 0, IV)
    ct = _ctr(tf, n, data)
    _, tag = _tag(tf, ct)
    return ct + tag


def _stage3(b):
    """Self-inverse XOR layer applied around the compressed payload."""
    n = len(b)
    return bytes(b[i] ^ ((n - i) & 0xFF) for i in range(n))


def decode_pkt(raw):
    n = len(raw)
    stage1 = bytes((raw[n - 1 - i] ^ ((n - i * n) & 0xFF)) for i in range(n))
    dec = eax_decrypt(stage1)
    comp = _stage3(dec)
    size = struct.unpack(">I", comp[:4])[0]
    xml = zlib.decompress(comp[4:])
    if len(xml) != size:
        raise ValueError("size mismatch %d != %d" % (len(xml), size))
    return xml


def encode_pkt(xml):
    comp = struct.pack(">I", len(xml)) + zlib.compress(xml, 9)
    enc = eax_encrypt(_stage3(comp))
    n = len(enc)
    raw = bytearray(n)
    for i in range(n):  # inverse of the decode obfuscation
        raw[n - 1 - i] = enc[i] ^ ((n - i * n) & 0xFF)
    return bytes(raw)


if __name__ == "__main__":
    cmd, src, dst = sys.argv[1:4]
    data = open(src, "rb").read()
    open(dst, "wb").write(decode_pkt(data) if cmd == "decode" else encode_pkt(data))
