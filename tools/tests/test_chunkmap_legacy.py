"""Verify that legacy chunk maps are found at their declared TLV boundary."""

import struct
import zlib

import pytest

from tibread.chunkmap_legacy import (
    DATA_START,
    _looks_like_inline_metadata,
    decode_inline_chunkmap,
    discover_inline_chunkmaps_legacy,
)


@pytest.mark.parametrize("count_width", [1, 2, 3])
def test_walk_accepts_observed_tlv_lengths(tmp_path, count_width):
    preamble = b"\x01" + bytes(7)
    block = zlib.compress(bytes(4096), level=0)
    tlv = b"\x02\x00\x02\x00\x02\x03\x00\x01\x08\x04\x00\x01\x40"
    tlv += b"\x06\x00" + bytes([count_width]) + (1).to_bytes(count_width, "little")
    record = struct.pack("<QI", 0, len(preamble) + len(block))
    archive = tmp_path / "legacy.tib"
    archive.write_bytes(
        bytes(DATA_START) + preamble + block
        + bytes([len(tlv)]) + tlv + zlib.compress(record, level=0)
    )

    offset = DATA_START + len(preamble) + len(block)
    assert discover_inline_chunkmaps_legacy(str(archive)) == ([offset], 64, 8)
    with archive.open("rb") as stream:
        _, records = decode_inline_chunkmap(stream, offset)
    assert records == [(0, len(preamble) + len(block))]


def test_data_block_with_tlv_length_byte_stays_a_data_block():
    head = b"\x12" + bytes(7) + b"\x78\x01" + bytes(9) + b"\x78\x01"
    assert _looks_like_inline_metadata(head, 8) == -1
