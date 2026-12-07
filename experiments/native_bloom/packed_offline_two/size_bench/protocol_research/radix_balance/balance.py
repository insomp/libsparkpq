#!/usr/bin/env python3
"""Reference linear constraints for exact 64-bit, multi-note payment balance."""

from dataclasses import dataclass
from random import Random

P = 65_437
RADIX = 256
MAX_AMOUNT = (1 << 64) - 1
MAX_INPUTS = 100
MAX_OUTPUTS = 16
SEED = 2_026_1208


def uint64(value):
    if type(value) is not int or not 0 <= value <= MAX_AMOUNT:
        raise ValueError("amount outside unsigned 64-bit range")
    return value


def public_amount(fee, transparent_outputs):
    # Accumulate in arbitrary-precision arithmetic, then check the total.
    return uint64(uint64(fee) + sum(uint64(v) for v in transparent_outputs))


def digit(value, limb):
    return (value >> (8 * limb)) & 255


@dataclass(frozen=True)
class Constraint:
    terms: tuple  # (coefficient index, signed field coefficient)
    offset: int   # constant on RHS before adding the public limb

    def residual(self, assignment, public_digit=0):
        return sum(weight * assignment[index] for index, weight in self.terms) - self.offset - public_digit


class BalanceGate:
    def __init__(self, inputs, outputs):
        if not (1 <= inputs <= MAX_INPUTS and 1 <= outputs <= MAX_OUTPUTS):
            raise ValueError("unsupported input or private output count")
        self.inputs = inputs
        self.outputs = outputs
        self.carry_base = 64 * (inputs + outputs)
        self.rows = tuple(self.make_limb_row(j) for j in range(8))
        self.padding = Constraint(tuple((self.carry_base + 56 + b, 1 << b) for b in range(8)), 0)

    def make_limb_row(self, j):
        terms = []
        for note in range(self.inputs + self.outputs):
            sign = 1 if note < self.inputs else -1
            terms.extend((64 * note + 8 * j + b, sign * (1 << b)) for b in range(8))
        if j > 0:
            terms.extend((self.carry_base + 8 * (j - 1) + b, 1 << b) for b in range(8))
        if j < 7:
            terms.extend((self.carry_base + 8 * j + b, -RADIX * (1 << b)) for b in range(8))
        offset = (128 if j > 0 else 0) - (RADIX * 128 if j < 7 else 0)
        return Constraint(tuple(terms), offset)

    def field_rows(self, public):
        """Yield (index/coefficient pairs, RHS) in native LinearConstraint format."""
        uint64(public)
        for j, row in enumerate((*self.rows, self.padding)):
            rhs = row.offset + (digit(public, j) if j < 8 else 0)
            yield tuple((index, weight % P) for index, weight in row.terms), rhs % P

    def assignment(self, inputs, outputs, carries):
        if (len(inputs), len(outputs), len(carries)) != (self.inputs, self.outputs, 7):
            raise ValueError("incorrect opening shape")
        bits = bytearray()
        for amount in [*inputs, *outputs]:
            uint64(amount)
            bits.extend((amount >> b) & 1 for b in range(64))
        for carry in carries:
            if type(carry) is not int or not -128 <= carry <= 127:
                raise ValueError("carry outside signed byte")
            bits.extend(((carry + 128) >> b) & 1 for b in range(8))
        bits.extend(bytes(8))
        return bits

    def residuals(self, bits, public):
        uint64(public)
        return tuple(row.residual(bits, digit(public, j)) for j, row in enumerate(self.rows))

    def accepts(self, bits, public):
        if len(bits) != self.carry_base + 64 or any(v not in (0, 1) for v in bits):
            return False
        return self.padding.residual(bits) % P == 0 and all(r % P == 0 for r in self.residuals(bits, public))


def honest_carries(inputs, outputs, public):
    carry = 0
    internal = []
    for j in range(8):
        column = carry + sum(digit(v, j) for v in inputs) - sum(digit(v, j) for v in outputs) - digit(public, j)
        carry, remainder = divmod(column, RADIX)
        if remainder or not -len(outputs) <= carry < len(inputs):
            raise ValueError("unbalanced limb")
        if j < 7:
            internal.append(carry)
    if carry:
        raise ValueError("nonzero final carry")
    return internal


def bounded_partition(total, count, rng):
    values = []
    for remaining in reversed(range(count)):
        low = max(0, total - remaining * MAX_AMOUNT)
        v = rng.randint(low, min(MAX_AMOUNT, total))
        total -= v
        values.append(v)
    rng.shuffle(values)
    return values


def selftest():
    rng = Random(SEED)
    accepted = mutations = forged = 0
    min_residual = -128 - MAX_OUTPUTS * 255 - 255 - RADIX * 127
    max_residual = 127 + MAX_INPUTS * 255 + RADIX * 128
    assert (min_residual, max_residual) == (-36_975, 58_395)
    assert -P < min_residual <= max_residual < P

    for s in range(1, MAX_INPUTS + 1):
        for t in range(1, MAX_OUTPUTS + 1):
            gate = BalanceGate(s, t)
            assert sum(len(row.terms) for row in gate.rows) == 64 * (s + t) + 112
            total = rng.randint(0, min(s, t + 1) * MAX_AMOUNT)
            ins = bounded_partition(total, s, rng)
            outs = bounded_partition(total, t + 1, rng)
            public = outs.pop()
            carries = honest_carries(ins, outs, public)
            bits = gate.assignment(ins, outs, carries)
            assert sum(ins) == sum(outs) + public and gate.accepts(bits, public)
            accepted += 1
            note_bit = rng.randrange(gate.carry_base)
            bits[note_bit] ^= 1
            assert not gate.accepts(bits, public)
            bits[note_bit] ^= 1
            mutations += 1
            carry_bit = gate.carry_base + rng.randrange(56)
            bits[carry_bit] ^= 1
            assert not gate.accepts(bits, public)
            bits[carry_bit] ^= 1
            forged += 1

    edge_cases = [
        ([0], [0], 0), ([MAX_AMOUNT], [MAX_AMOUNT], 0),
        ([MAX_AMOUNT], [0], MAX_AMOUNT), ([256], [255], 1),
        ([255, 1], [256], 0), ([MAX_AMOUNT] * 17, [MAX_AMOUNT] * 16, MAX_AMOUNT),
        ([255] * 100, [25_500], 0), ([4_080], [255] * 16, 0),
    ]
    for ins, outs, public in edge_cases:
        gate = BalanceGate(len(ins), len(outs))
        assert gate.accepts(gate.assignment(ins, outs, honest_carries(ins, outs, public)), public)
    # These valid examples attain both bounds across the supported shapes.
    assert honest_carries([255] * 100, [25_500], 0)[0] == 99
    assert honest_carries([4_080], [255] * 16, 0)[0] == -15
    assert honest_carries([4_352], [255] * 16, 272)[0] == -16

    # The full signed residual range, including malicious but binary carries, is attainable.
    gate = BalanceGate(MAX_INPUTS, MAX_OUTPUTS)
    lo = gate.assignment([0] * MAX_INPUTS, [MAX_AMOUNT] * MAX_OUTPUTS, [-128, 127] + [0] * 5)
    hi = gate.assignment([MAX_AMOUNT] * MAX_INPUTS, [0] * MAX_OUTPUTS, [127, -128] + [0] * 5)
    assert gate.residuals(lo, MAX_AMOUNT)[1] == min_residual
    assert gate.residuals(hi, 0)[1] == max_residual
    assert not gate.accepts(lo, MAX_AMOUNT) and not gate.accepts(hi, 0)

    # Re-evaluate the exported native-style coefficient lists independently.
    for s, t in [(1, 1), (2, 2), (100, 16)]:
        gate = BalanceGate(s, t)
        for _ in range(8):
            ins = [rng.getrandbits(64) for _ in range(s)]
            outs = [rng.getrandbits(64) for _ in range(t)]
            carries = [rng.randrange(-128, 128) for _ in range(7)]
            public = rng.getrandbits(64)
            bits = gate.assignment(ins, outs, carries)
            direct = []
            endpoints = [0, *carries, 0]
            for j in range(8):
                d = endpoints[j] - 256 * endpoints[j + 1] - digit(public, j)
                d += sum(digit(v, j) for v in ins) - sum(digit(v, j) for v in outs)
                direct.append(d)
            rows = tuple(gate.field_rows(public))
            assert len(rows) == 9
            for (terms, rhs), expected in zip(rows, [*direct, 0]):
                assert 0 <= rhs < P and all(0 <= weight < P for _, weight in terms)
                assert (sum(weight * bits[index] for index, weight in terms) - rhs) % P == expected % P
                assert min_residual <= expected <= max_residual

    mod_p_aliases = [([P], [0], 0), ([0], [P], 0), ([2 * P + 7], [7], 0)]
    word_aliases = [([MAX_AMOUNT, 1], [0], 0), ([0], [MAX_AMOUNT], 1)]
    for ins, outs, public in mod_p_aliases + word_aliases:
        delta = sum(ins) - sum(outs) - public
        assert delta != 0
        modulus = P if (ins, outs, public) in mod_p_aliases else 1 << 64
        assert delta % modulus == 0
        gate = BalanceGate(len(ins), len(outs))
        # Produce the best possible low limbs, including any wrap at the top.
        trial_carries = []
        carry = 0
        for j in range(7):
            carry = (carry + sum(digit(v, j) for v in ins) - sum(digit(v, j) for v in outs) - digit(public, j)) // RADIX
            trial_carries.append(carry)
        bits = gate.assignment(ins, outs, trial_carries)
        assert not gate.accepts(bits, public)
        if modulus == 1 << 64:
            residuals = gate.residuals(bits, public)
            assert residuals[:7] == (0,) * 7 and abs(residuals[7]) == RADIX

    gate = BalanceGate(1, 1)
    bits = gate.assignment([9], [5], [0] * 7)
    assert gate.accepts(bits, 4)
    for b in range(8):
        bits[gate.carry_base + 56 + b] = 1
        assert not gate.accepts(bits, 4)
        bits[gate.carry_base + 56 + b] = 0
    bits[gate.carry_base] = 2
    assert not gate.accepts(bits, 4)
    assert public_amount(3, [4, 5]) == 12
    for fee, outputs in [(MAX_AMOUNT, [1]), (-1, []), (0, [1 << 64])]:
        try:
            public_amount(fee, outputs)
        except ValueError:
            continue
        raise AssertionError("unchecked public total")

    print(f"PASS deterministic seed {SEED}")
    print(f"PASS {accepted} balanced cases, all supported (inputs, private outputs) shapes")
    print(f"PASS {mutations} single-note-bit mutations and {forged} forged carry-bit mutations rejected")
    print(f"PASS {len(edge_cases)} balance edge cases, honest carry extrema -16 and 99 exercised")
    print(f"PASS integer limb residual extrema {min_residual} and {max_residual} attained, field modulus {P}")
    print("PASS all 216 exported field rows cross-checked against independent digit equations")
    print(f"PASS {len(mod_p_aliases)} scalar-mod-p aliases and {len(word_aliases)} unsigned-word wrap aliases rejected")
    print("PASS 8 padding-bit mutations, 1 nonbinary assignment and 3 invalid public totals rejected")
    print("GATE 8 balance rows, 1 zero-padding row, 56 binary carries in one 64-coefficient polynomial")
    print("TERMS 64*(inputs+private_outputs)+112 balance terms, 8 padding terms")


if __name__ == '__main__':
    selftest()
