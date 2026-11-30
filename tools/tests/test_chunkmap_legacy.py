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
from tibread.chunkmap_locator import detect_format_era
from tibread.indexer import build_index, build_legacy_v2_partition_index
from tibread.reader import TibReader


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


def test_legacy_v2_partition_index_uses_twelve_byte_header(tmp_path):
    boot = bytearray(4096)
    boot[3:14] = b"NTFS    \x00\x02\x08"
    boot[510:512] = b"\x55\xaa"
    block = b"\x01" + bytes(7) + zlib.compress(boot, level=0)
    tlv = b"\x02\x00\x02\x00\x02\x03\x00\x01\x08\x04\x00\x01\x40\x06\x00\x02\x01\x00"
    chunkmap = bytes([len(tlv)]) + tlv + zlib.compress(
        struct.pack("<QI", 0, len(block)), level=0
    )
    header = b"\xb4\x6e\x68\x44" + bytes(4) + struct.pack("<I", 1)
    archive = tmp_path / "legacy-v2.tib"
    archive.write_bytes(header + block + chunkmap + b"\xb4\x31\x96\x17")
    index = tmp_path / "partition.idx"

    assert detect_format_era(str(archive)) == "legacy-v2-ntfs"
    with pytest.raises(ValueError, match="separate partition maps"):
        build_index(archive)
    build_legacy_v2_partition_index(archive, index, len(header) + len(block))
    reader = TibReader(str(archive), str(index))
    assert reader.read(0, 512) == boot[:512]
