"""Compare reversible Gaussian codings on signed public ANH1 payment frames."""
import argparse
from bisect import bisect_right
import csv
from hashlib import sha256
from itertools import accumulate
import json
from pathlib import Path
import struct
import subprocess
import sys
import zipfile

ANS_LOWER = 1 << 23
MAX_FRAME = 131072 + 64
SUITES = ("original", "bounded", "adaptive")
TABLES = json.loads(Path(__file__).with_name("tables.json").read_text())


def check(test, message):
    if not test:
        raise ValueError(message)


class Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def get(self, count):
        check(0 <= count <= 32 and self.pos + count <= len(self.data)*8, "truncated bits")
        start, shift = divmod(self.pos, 8)
        self.pos += count
        span = (shift + count + 7)//8
        return (int.from_bytes(self.data[start:start+span], "little") >> shift) % (1 << count)

    def skip(self, count):
        check(0 <= count <= len(self.data)*8-self.pos, "truncated prefix")
        self.pos += count

    def rice(self, width):
        quotient = 0
        while self.get(1):
            quotient += 1
            check(quotient <= 48, "Rice quotient out of bounds")
        magnitude = (quotient << width) | self.get(width)
        return -magnitude if magnitude and self.get(1) else magnitude

    def finish(self):
        leftover = len(self.data)*8-self.pos
        check(leftover < 8 and self.get(leftover) == 0, "unconsumed or nonzero padding bits")


class Writer:
    def __init__(self):
        self.out = bytearray()
        self.pending = 0
        self.bits = 0

    def put(self, value, width):
        check(0 <= value < 1 << width, "literal outside byte format")
        self.pending |= value << self.bits
        self.bits += width
        while self.bits >= 8:
            self.out.append(self.pending & 255)
            self.pending >>= 8
            self.bits -= 8

    def finish(self):
        return bytes(self.out) + (bytes([self.pending]) if self.bits else b"")


def read_blobs(frame, k, m):
    check(68 <= len(frame) <= MAX_FRAME and frame[64:68] == b"ANH1", "expected a tag + ANH1")
    reader = Reader(frame)
    # Skip tag, marker, and fixed-width public polynomials before z3.
    reader.skip(68*8 + 21*64*26 + 5*64*32)
    z3_width = ((337*(m*64+k+2)).bit_length()-1)//2
    for _ in range(256):
        reader.rice(z3_width)
    reader.skip((k*64 + 4*64 + 4*62 + 2*64)*32 + 32*8)
    result = []
    for _ in range(4):
        size = reader.get(32)
        check(size <= (len(frame)*8-reader.pos)//8, "invalid blob length")
        result.append(bytes(reader.get(8) for _ in range(size)))
    for _ in range(21*64):
        check(-16 <= reader.rice(1) <= 16, "invalid hint")
    reader.finish()
    return result


class Gaussian:
    def __init__(self, width, frequencies, precision, escape_bits, native_width):
        self.width = width
        self.freq = frequencies
        self.cdf = list(accumulate(frequencies, initial=0))
        self.precision = precision
        self.escape = len(frequencies)-1
        self.escape_bits = escape_bits
        self.native_width = native_width
        check(self.cdf[-1] == 1 << precision and min(self.freq) > 0, "invalid codebook")

    def encode(self, coefficients):
        literals = Writer()
        symbols = []
        for x in coefficients:
            magnitude = abs(x)
            check(magnitude >> self.native_width <= 48, "native magnitude bound")
            bucket = magnitude >> self.width
            symbols.append(min(self.escape, bucket))
            if bucket >= self.escape:
                literals.put(bucket, self.escape_bits)
            literals.put(magnitude % (1 << self.width), self.width)
            if magnitude:
                literals.put(int(x < 0), 1)
        state = ANS_LOWER
        reverse = bytearray()
        for symbol in reversed(symbols):
            f = self.freq[symbol]
            limit = ((ANS_LOWER >> self.precision) << 8)*f
            while state >= limit:
                reverse.append(state & 255)
                state >>= 8
            state = ((state//f) << self.precision) + state%f + self.cdf[symbol]
        return struct.pack("<I", state) + reverse[::-1], literals.finish()

    def decode(self, count, high, low):
        check(len(high) >= 4, "truncated initial state")
        state = struct.unpack_from("<I", high)[0]
        check(ANS_LOWER <= state < ANS_LOWER << 8, "invalid initial state")
        position = 4
        literals = Reader(low)
        out = []
        for _ in range(count):
            slot = state % (1 << self.precision)
            symbol = bisect_right(self.cdf, slot)-1
            state = self.freq[symbol]*(state >> self.precision) + slot-self.cdf[symbol]
            while state < ANS_LOWER:
                check(position < len(high), "truncated renormalization")
                state = (state << 8) | high[position]
                position += 1
            bucket = symbol
            if symbol == self.escape:
                bucket = literals.get(self.escape_bits)
                check(bucket >= self.escape, "noncanonical escape")
            magnitude = (bucket << self.width) | literals.get(self.width)
            check(magnitude >> self.native_width <= 48, "native magnitude bound")
            out.append(-magnitude if magnitude and literals.get(1) else magnitude)
        literals.finish()
        check(state == ANS_LOWER and position == len(high), "noncanonical Gaussian stream")
        return out


def codecs(m, k, vector):
    n = m*64+k+1 if vector == 1 else (61+k)*64
    squared_width = 168**2*n
    width = (squared_width.bit_length()-1)//2
    idx = max(i for i in range(8) if squared_width*64 >= (1 << (2*width))*(8+i)**2)
    native = Gaussian(width-3, TABLES["native"][idx], 12, 9, width)
    cfg = TABLES["finer"][f"{m},{k},{vector}"]
    finer = Gaussian(cfg["lo"], cfg["freq"], 16, 16, width)
    return native, finer


def framed(streams):
    return sum(len(b) + max(1, (len(b).bit_length()+6)//7) for b in streams)


def zstd_size(data):
    process = subprocess.run(["zstd","-19","-qc"], input=data, capture_output=True, check=True)
    return len(process.stdout)


def measure(frame, suite, k, name):
    m = {"original":131, "bounded":124, "adaptive":123+int(255 in frame[:64])}[suite]
    blobs = read_blobs(frame, k, m)
    native_sizes, new_sizes = [], []
    for index, count in enumerate(((m+k+1)*64, (61+k-21)*64)):
        native, new = codecs(m, k, index+1)
        original = tuple(blobs[index*2:index*2+2])
        coeff = native.decode(count, *original)
        encoded = new.encode(coeff)
        recovered = new.decode(count, *encoded)
        check(recovered == coeff and native.encode(recovered) == original, "roundtrip mismatch")
        native_sizes.append(framed(original))
        new_sizes.append(framed(encoded))
    gain = sum(native_sizes)-sum(new_sizes)
    zstd_delta = sum(zstd_size(b)-len(b) for b in blobs)
    return [suite, k, name, sha256(frame).hexdigest(), m, *native_sizes, sum(native_sizes),
            *new_sizes, sum(new_sizes), gain, zstd_delta, 1]


def read_source(source, suites):
    def entries():
        for suite in suites:
            for world in range(2):
                for slot in range(2):
                    name = f"world{world}-slot{slot}.proof"
                    yield suite, name, f"frames/{suite}/legacy/{name}"
    if source.is_dir():
        for suite, name, relative in entries():
            path = source / relative
            check(path.stat().st_size <= MAX_FRAME, "oversize input")
            yield suite, name, path.read_bytes()
    else:
        with zipfile.ZipFile(source) as archive:
            sentinel = f"frames/{suites[0]}/legacy/world0-slot0.proof"
            matches = [p for p in archive.namelist() if p.endswith(sentinel)]
            check(len(matches) == 1, "expected a single frame collection")
            prefix = matches[0][:-len(sentinel)]
            for suite, name, relative in entries():
                entry = archive.getinfo(prefix+relative)
                check(entry.file_size <= MAX_FRAME, "oversize input")
                yield suite, name, archive.read(entry)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="public Actions ZIP or extracted artifact")
    parser.add_argument("--k", required=True, type=int, choices=range(7))
    parser.add_argument("--suite", nargs="+", choices=SUITES, default=["original","bounded"])
    args = parser.parse_args()
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(("suite","k","proof","proof_sha256","m","current_z1_B","current_z2_B",
                     "current_response_B","finer_z1_B","finer_z2_B","finer_response_B",
                     "saved_B","zstd_extra_B","native_reencoded_exact"))
    for suite, name, frame in read_source(args.source, args.suite):
        writer.writerow(measure(frame, suite, args.k, name))


if __name__ == "__main__":
    main()
