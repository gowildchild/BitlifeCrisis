"""   "Saving the planet at 100%, 
       mostly by refusing to install node_modules!"
▄▄▄▄▄▄  ▄▄▄▄▄ ▄▄▄▄▄▄▄ ▄▄▄     ▄▄▄▄▄ ▄▄▄▄▄▄▄ ▄▄▄▄▄▄▄  
█ ▄▄ █▄ █▄ ▄█ █▄▄ ▄▄█ █ █     █▄ ▄█ █ ▄▄▄▄█ █ ▄▄▄▄█  
█ ▄▄▄ █ ▄█ █▄   █ █   █ █▄▄▄▄ ▄█ █▄ █ ▄▄█   █ ▄▄▄█▄  
█▄▄▄▄▄█ █▄▄▄█   █▄█   █▄▄▄▄▄█ █▄▄▄█ █▄█     █▄▄▄▄▄█ 
     ▄▄▄▄▄▄▄ ▄▄▄▄▄▄▄ ▄▄▄▄▄ ▄▄▄▄▄▄▄ ▄▄▄▄▄ ▄▄▄▄▄▄▄
     █ ▄▄▄▄█ █ ▄▄▄ █ █▄ ▄█ █ ▄▄▄▄█ █▄ ▄█ █ ▄▄▄▄█  BitlifeCrisis (btlc)
     █ █▄▄▄▄ █ ▄ ▄▄█ ▄█ █▄ █▄▄▄▄ █ ▄█ █▄ █▄▄▄▄ █  (c)2009-2026 by Gunther Voet
     █▄▄▄▄▄█ █▄█▄▄▄█ █▄▄▄█ █▄▄▄▄▄█ █▄▄▄█ █▄▄▄▄▄█  All Rights Reserved
     github.com/gowildchild/BitlifeCrisis/

Dynamic Multi-Register Bank

Zero hardcoded field roles. Currently supports >= 4 dynamic 32-bit registers (R0..Rn),
sub-slice bit widths (BOOL, NIBBLE, BYTE, WORD, DOUBLE), and 64-bit QWORD_MERGED pairs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Optional

MASK_32 = 0xFFFFFFFF
MASK_64 = 0xFFFFFFFFFFFFFFFF

SLICE_WIDTHS: Dict[str, int] = {
    "BOOL": 1,
    "NIBBLE": 4,
    "BYTE": 8,
    "WORD": 16,
    "DOUBLE": 32,
    "QWORD_MERGED": 64,
}


@dataclass
class SlotSpec:
    alias: str
    register_index: int
    datasize: str = "DOUBLE"
    slice_index: int = 0
    bit_offset: Optional[int] = None
    bit_mask: Optional[int] = None
    register_span: int = 1
    source: str = "WIRE_PAYLOAD"
    context_key: Optional[str] = None
    immediate: Optional[int] = None
    pillar: str = "META"

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "SlotSpec":
        reg_str = str(raw["register"]).upper().strip()
        if not reg_str.startswith("R") or not reg_str[1:].isdigit():
            raise ValueError(f"Invalid register name '{reg_str}'; expected R0..Rn.")
        reg_idx = int(reg_str[1:])

        datasize = str(raw.get("datasize", "DOUBLE")).upper().strip()
        if datasize not in SLICE_WIDTHS:
            raise ValueError(f"Unsupported datasize '{datasize}'.")

        raw_mask = raw.get("bit_mask")
        parsed_mask: Optional[int] = None
        if raw_mask is not None:
            parsed_mask = int(raw_mask, 16) if isinstance(raw_mask, str) else int(raw_mask)

        span = int(raw.get("register_span", 2 if datasize == "QWORD_MERGED" else 1))

        return cls(
            alias=str(raw["alias"]),
            register_index=reg_idx,
            datasize=datasize,
            slice_index=int(raw.get("slice_index", 0)),
            bit_offset=int(raw["bit_offset"]) if raw.get("bit_offset") is not None else None,
            bit_mask=parsed_mask,
            register_span=span,
            source=str(raw.get("source", "WIRE_PAYLOAD")),
            context_key=raw.get("context_key"),
            immediate=int(raw["immediate"]) if raw.get("immediate") is not None else None,
            pillar=str(raw.get("pillar", "META")),
        )


@dataclass
class RegisterBank:
    """
    Dynamic bank of 32-bit unsigned registers (R0..Rn, n >= 3).
    All arithmetic is masked to 32-bit (or 64-bit for merged pairs) for exact cross-language ABI parity.
    """

    count: int = 16
    regs: list[int] = field(init=False)
    slots: Dict[str, SlotSpec] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.count < 4:
            raise ValueError(f"RegisterBank requires at least 4 registers; got {self.count}.")
        self.regs = [0] * self.count

    @classmethod
    def from_profile(cls, profile: Dict[str, Any]) -> "RegisterBank":
        reg_map = profile.get("register_map", {})
        count = max(4, int(reg_map.get("register_count", 16)))
        bank = cls(count=count)
        for slot_raw in reg_map.get("slots", []):
            slot = SlotSpec.from_dict(slot_raw)
            if slot.register_index + slot.register_span > bank.count:
                raise ValueError(
                    f"Slot '{slot.alias}' exceeds register_count ({bank.count})."
                )
            bank.slots[slot.alias] = slot
            if slot.source == "CONSTANT" and slot.immediate is not None:
                bank.write_alias(slot.alias, slot.immediate)
        return bank

    def read_reg(self, index: int) -> int:
        return self.regs[index] & MASK_32

    def write_reg(self, index: int, value: int) -> None:
        self.regs[index] = int(value) & MASK_32

    def read_slice(self, reg_idx: int, datasize: str, slice_index: int = 0) -> int:
        ds = datasize.upper()
        if ds == "QWORD_MERGED":
            hi = self.read_reg(reg_idx)
            lo = self.read_reg(reg_idx + 1)
            return ((hi << 32) | lo) & MASK_64
        width = SLICE_WIDTHS[ds]
        max_slices = 32 // width
        if slice_index < 0 or slice_index >= max_slices:
            raise ValueError(f"slice_index {slice_index} out of range for {ds}.")
        shift = slice_index * width
        mask = (1 << width) - 1
        return (self.read_reg(reg_idx) >> shift) & mask

    def write_slice(self, reg_idx: int, datasize: str, slice_index: int, value: int) -> None:
        ds = datasize.upper()
        if ds == "QWORD_MERGED":
            val64 = int(value) & MASK_64
            self.write_reg(reg_idx, (val64 >> 32) & MASK_32)
            self.write_reg(reg_idx + 1, val64 & MASK_32)
            return
        width = SLICE_WIDTHS[ds]
        max_slices = 32 // width
        if slice_index < 0 or slice_index >= max_slices:
            raise ValueError(f"slice_index {slice_index} out of range for {ds}.")
        shift = slice_index * width
        mask = (1 << width) - 1
        clean = (int(value) & mask) << shift
        cleared = self.read_reg(reg_idx) & ~(mask << shift)
        self.write_reg(reg_idx, cleared | clean)

    def read_alias(self, alias: str) -> int:
        slot = self.slots[alias]
        if slot.datasize == "QWORD_MERGED" or slot.register_span == 2:
            return self.read_slice(slot.register_index, "QWORD_MERGED", 0)
        if slot.bit_mask is not None and slot.bit_offset is not None:
            raw = self.read_reg(slot.register_index)
            return (raw & slot.bit_mask) >> slot.bit_offset
        return self.read_slice(slot.register_index, slot.datasize, slot.slice_index)

    def write_alias(self, alias: str, value: int) -> None:
        slot = self.slots[alias]
        if slot.datasize == "QWORD_MERGED" or slot.register_span == 2:
            self.write_slice(slot.register_index, "QWORD_MERGED", 0, value)
            return
        if slot.bit_mask is not None and slot.bit_offset is not None:
            shifted = (int(value) << slot.bit_offset) & slot.bit_mask
            cleared = self.read_reg(slot.register_index) & ~slot.bit_mask
            self.write_reg(slot.register_index, cleared | shifted)
            return
        self.write_slice(slot.register_index, slot.datasize, slot.slice_index, value)

    def dump(self) -> Dict[str, int]:
        return {f"R{i}": self.read_reg(i) for i in range(self.count)}

    def dump_aliases(self) -> Dict[str, int]:
        return {alias: self.read_alias(alias) for alias in self.slots}
