"""Minimal EVM bytecode disassembler.

Not a full symbolic executor. Extracts:
  - Function selectors (from the standard dispatcher pattern:
    PUSH4 <selector> EQ PUSH2/PUSH1 <dest> JUMPI)
  - PUSH20 immediates (candidate hardcoded addresses)
  - PUSH32 immediates (candidate 32-byte constants — hashes, salts,
    curve constants, storage slots)
  - JUMPDEST offsets
  - Opcode histogram (used for control-flow signatures)

Enough surface to answer the pattern-based rug detectors in patterns.py
without pulling in a dependency like pyevmasm.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

log = logging.getLogger("omen.bytecode")


# EVM opcodes we care about — full table would be 256 entries, we keep
# names for the important ones and let the rest print as UNK_XX.
OPCODES: dict[int, tuple[str, int]] = {
    0x00: ("STOP", 0), 0x01: ("ADD", 0), 0x02: ("MUL", 0), 0x03: ("SUB", 0),
    0x04: ("DIV", 0), 0x05: ("SDIV", 0), 0x06: ("MOD", 0), 0x07: ("SMOD", 0),
    0x0A: ("EXP", 0),
    0x10: ("LT", 0), 0x11: ("GT", 0), 0x12: ("SLT", 0), 0x13: ("SGT", 0),
    0x14: ("EQ", 0), 0x15: ("ISZERO", 0), 0x16: ("AND", 0), 0x17: ("OR", 0),
    0x18: ("XOR", 0), 0x19: ("NOT", 0), 0x1A: ("BYTE", 0),
    0x1B: ("SHL", 0), 0x1C: ("SHR", 0), 0x1D: ("SAR", 0),
    0x20: ("KECCAK256", 0),
    0x30: ("ADDRESS", 0), 0x31: ("BALANCE", 0), 0x32: ("ORIGIN", 0),
    0x33: ("CALLER", 0), 0x34: ("CALLVALUE", 0), 0x35: ("CALLDATALOAD", 0),
    0x36: ("CALLDATASIZE", 0), 0x37: ("CALLDATACOPY", 0), 0x38: ("CODESIZE", 0),
    0x39: ("CODECOPY", 0), 0x3A: ("GASPRICE", 0), 0x3B: ("EXTCODESIZE", 0),
    0x3D: ("RETURNDATASIZE", 0), 0x3E: ("RETURNDATACOPY", 0),
    0x40: ("BLOCKHASH", 0), 0x41: ("COINBASE", 0), 0x42: ("TIMESTAMP", 0),
    0x43: ("NUMBER", 0), 0x44: ("DIFFICULTY", 0), 0x45: ("GASLIMIT", 0),
    0x46: ("CHAINID", 0), 0x47: ("SELFBALANCE", 0),
    0x50: ("POP", 0), 0x51: ("MLOAD", 0), 0x52: ("MSTORE", 0),
    0x53: ("MSTORE8", 0), 0x54: ("SLOAD", 0), 0x55: ("SSTORE", 0),
    0x56: ("JUMP", 0), 0x57: ("JUMPI", 0), 0x58: ("PC", 0), 0x59: ("MSIZE", 0),
    0x5A: ("GAS", 0), 0x5B: ("JUMPDEST", 0),
    0xF0: ("CREATE", 0), 0xF1: ("CALL", 0), 0xF2: ("CALLCODE", 0),
    0xF3: ("RETURN", 0), 0xF4: ("DELEGATECALL", 0), 0xF5: ("CREATE2", 0),
    0xFA: ("STATICCALL", 0), 0xFD: ("REVERT", 0), 0xFE: ("INVALID", 0),
    0xFF: ("SELFDESTRUCT", 0),
}
# PUSHn 0x60..0x7F
for i in range(1, 33):
    OPCODES[0x5F + i] = (f"PUSH{i}", i)
# DUPn 0x80..0x8F
for i in range(1, 17):
    OPCODES[0x7F + i] = (f"DUP{i}", 0)
# SWAPn 0x90..0x9F
for i in range(1, 17):
    OPCODES[0x8F + i] = (f"SWAP{i}", 0)
# LOGn 0xA0..0xA4
for i in range(0, 5):
    OPCODES[0xA0 + i] = (f"LOG{i}", 0)


@dataclass
class Instruction:
    pc: int
    op: int
    name: str
    push_data: bytes = b""      # empty for non-PUSH opcodes


@dataclass
class Disassembly:
    length: int
    instructions: list[Instruction] = field(default_factory=list)
    selectors: list[str] = field(default_factory=list)   # 4-byte hex, no 0x
    push20_addresses: list[str] = field(default_factory=list)  # lower-case hex
    push32_constants: list[str] = field(default_factory=list)  # lower-case hex
    jumpdests: list[int] = field(default_factory=list)
    opcode_histogram: dict[str, int] = field(default_factory=dict)
    has_delegatecall: bool = False
    has_selfdestruct: bool = False
    has_create2: bool = False


def disassemble(bytecode: bytes) -> Disassembly:
    disc = Disassembly(length=len(bytecode))
    pc = 0
    while pc < len(bytecode):
        op = bytecode[pc]
        if op in OPCODES:
            name, push_len = OPCODES[op]
        else:
            name, push_len = f"UNK_{op:02x}", 0
        push_data = b""
        if push_len:
            push_data = bytecode[pc + 1 : pc + 1 + push_len]
        disc.instructions.append(Instruction(pc=pc, op=op, name=name, push_data=push_data))
        disc.opcode_histogram[name] = disc.opcode_histogram.get(name, 0) + 1

        if name == "PUSH20" and len(push_data) == 20:
            disc.push20_addresses.append(push_data.hex())
        elif name == "PUSH32" and len(push_data) == 32:
            disc.push32_constants.append(push_data.hex())
        elif name == "JUMPDEST":
            disc.jumpdests.append(pc)
        elif name == "DELEGATECALL":
            disc.has_delegatecall = True
        elif name == "SELFDESTRUCT":
            disc.has_selfdestruct = True
        elif name == "CREATE2":
            disc.has_create2 = True

        pc += 1 + push_len

    # Selector extraction pattern:
    #   PUSH4 <selector> EQ PUSH2/PUSH1 <dest> JUMPI
    for i in range(len(disc.instructions) - 2):
        a = disc.instructions[i]
        b = disc.instructions[i + 1]
        if a.name == "PUSH4" and b.name == "EQ" and len(a.push_data) == 4:
            disc.selectors.append(a.push_data.hex())
    disc.selectors = sorted(set(disc.selectors))
    return disc


def render_short(disc: Disassembly, max_instructions: int = 40) -> str:
    lines = []
    for ins in disc.instructions[:max_instructions]:
        push = f" 0x{ins.push_data.hex()}" if ins.push_data else ""
        lines.append(f"{ins.pc:5d}  {ins.name}{push}")
    if len(disc.instructions) > max_instructions:
        lines.append(f"... {len(disc.instructions) - max_instructions} more")
    return "\n".join(lines)
