"""Unit tests for streaming Encoder and Decoder containers, depth limits, and WireExtended."""

from __future__ import annotations

from dataclasses import make_dataclass
from typing import Any

import pytest

import omnibuf
from omnibuf import (
    MAX_CONTAINER_DEPTH,
    WIRE_ARRAY,
    WIRE_BOOL_FALSE,
    WIRE_BYTES,
    WIRE_EXTENDED,
    WIRE_SINT,
    WIRE_STRING,
    WIRE_SUB_MSG,
    WIRE_UINT,
    Decoder,
    Encoder,
    OmniBufDecodeError,
    OmniBufEncodeError,
    validate_message,
)
from omnibuf.conformance import AnnotatedPeerUpdate
from omnibuf.wire import encode_tag, encode_varint


def test_encoder_large_container_backpatch_over_16kb() -> None:
    payload_str = "x" * 20_000
    enc = Encoder()
    enc.begin_submsg(1)
    enc.write_string(2, payload_str)
    enc.end_submsg()
    pkt = enc.finish()

    dec = Decoder(pkt)
    tag = dec.read_tag()
    assert tag == (1, WIRE_SUB_MSG)
    sub = dec.read_submsg_decoder()
    assert sub.read_tag() == (2, WIRE_STRING)
    assert sub.read_string() == payload_str
    assert sub.read_tag() is None
    assert dec.read_tag() is None


def test_encoder_and_decoder_arrays_and_maps() -> None:
    enc = Encoder()
    enc.begin_array(1, WIRE_SINT, 3)
    for item in (-500, 0, 500):
        enc.write_elem_sint(item)
    enc.end_array()

    enc.begin_map(2, WIRE_STRING, WIRE_UINT, 2)
    for k, v in (("a", 1), ("b", 2)):
        enc.write_string(0, k) if False else None  # ensure untagged helpers used below
        raw_k = k.encode("utf-8")
        enc.write_varint(len(raw_k))
        enc.write_raw(raw_k)
        enc.write_elem_uint(v)
    enc.end_map()

    dec = Decoder(enc.finish())
    assert dec.read_tag() == (1, WIRE_ARRAY)
    assert dec.read_sint64_array() == [-500, 0, 500]

    assert dec.read_tag() == (2, 14)
    assert dec.read_map_str_uint() == {"a": 1, "b": 2}
    assert dec.read_tag() is None


def test_decoder_enforces_max_container_depth() -> None:
    inner = b""
    for _ in range(MAX_CONTAINER_DEPTH + 2):
        inner = encode_tag(1, WIRE_SUB_MSG) + encode_varint(len(inner)) + inner

    dec = Decoder(inner)
    with pytest.raises(OmniBufDecodeError):
        cur = dec
        for _ in range(MAX_CONTAINER_DEPTH + 2):
            assert cur.read_tag() == (1, WIRE_SUB_MSG)
            cur = cur.read_submsg_decoder()


def test_decoder_skips_valid_wire_extended_and_rejects_empty_payload() -> None:
    enc = Encoder()
    enc.write_extended(4, 0x00, b"")
    enc.write_extended(5, 0x80, b"\xaa")
    enc.write_extended(6, 0xFF, b"\x11\x22\x33")
    enc.write_uint32(7, 77)
    valid_pkt = enc.finish()

    dec = Decoder(valid_pkt)
    for expected_fnum in (4, 5, 6):
        tag = dec.read_tag()
        assert tag == (expected_fnum, WIRE_EXTENDED)
        dec.skip_field(expected_fnum, WIRE_EXTENDED)
    assert dec.read_tag() == (7, WIRE_UINT)
    assert dec.read_uint32() == 77

    with pytest.raises(OmniBufEncodeError):
        enc.write_extended(4, -1, b"")
    with pytest.raises(OmniBufEncodeError):
        enc.write_extended(4, 0x100, b"")

    empty_ext_pkt = encode_tag(4, WIRE_EXTENDED) + encode_varint(0)
    dec_bad = Decoder(empty_ext_pkt)
    bad_tag = dec_bad.read_tag()
    assert bad_tag == (4, WIRE_EXTENDED)
    with pytest.raises(OmniBufDecodeError):
        dec_bad.skip_field(4, WIRE_EXTENDED)


def test_decoder_rejects_trailing_container_bytes_and_bad_bool_byte() -> None:
    # Array claiming count=0 with 1 trailing byte inside ByteLen
    bad_arr = encode_tag(1, WIRE_ARRAY) + encode_varint(3) + bytes([WIRE_UINT, 0x01, 0xFF])
    dec = Decoder(bad_arr)
    assert dec.read_tag() == (1, WIRE_ARRAY)
    with pytest.raises(OmniBufDecodeError):
        dec.read_uint32_array()

    # Bool array with invalid byte 0x02
    bad_bool_arr = (
        encode_tag(1, WIRE_ARRAY) + encode_varint(3) + bytes([WIRE_BOOL_FALSE, 0x03, 0x02])
    )
    dec_b = Decoder(bad_bool_arr)
    assert dec_b.read_tag() == (1, WIRE_ARRAY)
    with pytest.raises(OmniBufDecodeError):
        dec_b.read_bool_array()


def test_string_rejected_for_bool_fields() -> None:
    """Passing non-bool `'false'` to a bool field or Encoder.write_bool must raise, not encode True."""
    bad_dc = AnnotatedPeerUpdate(active="false")  # type: ignore[arg-type]
    with pytest.raises((TypeError, OmniBufEncodeError)):
        omnibuf.marshal(bad_dc)

    enc = Encoder()
    with pytest.raises((TypeError, OmniBufEncodeError)):
        enc.write_bool(1, "false")  # type: ignore[arg-type]


def test_encoder_rejects_mismatched_array_element_count() -> None:
    """Encoder.end_array() / finish() must raise OmniBufEncodeError when fewer elements were written."""
    enc = Encoder()
    enc.begin_array(1, WIRE_UINT, 5)
    with pytest.raises(OmniBufEncodeError):
        enc.end_array()
        enc.finish()


def test_encoder_handles_non_byte_memoryview() -> None:
    """Encoder must use byte length (nbytes) for non-byte memoryviews (itemsize > 1)."""
    import array

    arr = array.array("I", [0x11223344, 0x55667788])
    mv = memoryview(arr)
    expected = arr.tobytes()
    assert len(mv) == 2
    assert mv.nbytes == 8

    enc = Encoder()
    enc.write_bytes(1, mv)
    enc.write_extended(2, 0x07, mv)
    enc.begin_array(3, WIRE_BYTES, 1)
    enc.write_elem_bytes(mv)
    enc.end_array()
    pkt = enc.finish()

    validate_message(pkt)
    assert omnibuf.opaque_get_bytes(pkt, 1) == expected
    assert omnibuf.opaque_get_scalar_array(pkt, 3, WIRE_BYTES, "bytes") == [expected]


def test_python_311_syntax_compatibility_all_src_files() -> None:
    """Every .py and .pyi file under src/omnibuf/ must parse under Python 3.11 syntax."""
    import ast
    import pathlib

    src_root = pathlib.Path(omnibuf.__file__).resolve().parent
    files = sorted(list(src_root.rglob("*.py")) + list(src_root.rglob("*.pyi")))
    assert files
    for path in files:
        ast.parse(path.read_text(encoding="utf-8"), filename=str(path), feature_version=(3, 11))


def test_package_version_matches_pyproject() -> None:
    """omnibuf.__version__ must match pyproject.toml project.version."""
    import pathlib
    import tomllib

    pyproject = pathlib.Path(__file__).resolve().parents[1] / "pyproject.toml"
    expected = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]["version"]
    assert omnibuf.__version__ == expected


def test_decoder_cumulative_max_elements() -> None:
    """Pure-Python Decoder must enforce max_elements cumulatively across arrays, maps, and submsgs."""
    enc = Encoder()
    enc.begin_array(1, WIRE_UINT, 3)
    for i in range(3):
        enc.write_elem_uint(i)
    enc.end_array()
    enc.begin_array(2, WIRE_UINT, 3)
    for i in range(3):
        enc.write_elem_uint(i + 10)
    enc.end_array()
    enc.begin_submsg(3)
    enc.begin_map(1, omnibuf.WIRE_STRING, WIRE_UINT, 3)
    for i in range(3):
        enc.write_elem_string(f"k{i}")
        enc.write_elem_uint(i)
    enc.end_map()
    enc.end_submsg()
    pkt = enc.finish()

    def decode_all(limit: int) -> tuple[list[int], list[int], dict[str, int]]:
        dec = Decoder(pkt, max_elements=limit)
        assert dec.read_tag() == (1, WIRE_ARRAY)
        a1 = dec.read_uint64_array()
        assert dec.read_tag() == (2, WIRE_ARRAY)
        a2 = dec.read_uint64_array()
        assert dec.read_tag() == (3, omnibuf.WIRE_SUB_MSG)
        sub = dec.read_submsg_decoder()
        assert sub.read_tag() == (1, omnibuf.WIRE_MAP)
        m = sub.read_map_str_uint()
        return a1, a2, m

    a1, a2, m = decode_all(9)
    assert a1 == [0, 1, 2]
    assert a2 == [10, 11, 12]
    assert m == {"k0": 0, "k1": 1, "k2": 2}

    with pytest.raises(OmniBufDecodeError):
        decode_all(8)
    with pytest.raises(OmniBufDecodeError):
        decode_all(5)
    with pytest.raises(OmniBufDecodeError):
        Decoder(pkt, max_elements=-1)
    with pytest.raises(OmniBufDecodeError):
        Decoder(pkt, max_elements=True)


def test_fast_slot_encode_emits_canonical_container_lengths() -> None:
    """Fast-slot encoding must emit canonical 2-byte container lengths when body <= 16,383 bytes."""
    from omnibuf import decode_tag, decode_varint, omnibuf_field, omnibuf_message

    # Build a slotted child dataclass with 60 fields (all default 0 -> tiny wire payload).
    # Previously `min_wire_reserve = 60 * 8 = 480` caused 40 children to exceed 16,383 in `arr_min`,
    # emitting a non-canonical 4-byte container length for a small WireArray.
    child_fields: list[tuple[str, Any, Any]] = [
        (f"f{i}", int, omnibuf_field(i, default=0, wire="uint32", omitempty=False))
        for i in range(1, 61)
    ]
    wide_child: Any = omnibuf_message(make_dataclass("WideChild", child_fields, slots=True))
    parent_box: Any = omnibuf_message(
        make_dataclass(
            "ParentBox",
            [("items", list[wide_child], omnibuf_field(1, default_factory=list, omitempty=False))],
            slots=True,
        )
    )

    msg = parent_box(items=[wide_child() for _ in range(40)])
    wire = omnibuf.marshal(msg)

    fnum, wt, pos = decode_tag(wire, 0)
    assert (fnum, wt) == (1, WIRE_ARRAY)
    body_len, len_width = decode_varint(wire, pos)
    assert body_len <= 16_383
    assert len_width == 2, f"expected canonical 2-byte container length, got {len_width} bytes"
    decoded: Any = omnibuf.unmarshal(wire, parent_box)
    assert len(decoded.items) == 40

    # Exercise TLS_ENCODER shrink guard after a >256 KiB encode.
    big = AnnotatedPeerUpdate(router_id="a" * (300 * 1024))
    big_wire = omnibuf.marshal(big)
    assert len(big_wire) > 300 * 1024
    small = AnnotatedPeerUpdate(router_id="ok")
    assert omnibuf.unmarshal(omnibuf.marshal(small), AnnotatedPeerUpdate).router_id == "ok"


def test_fast_rev_encode_int_string_and_tag_boundaries() -> None:
    """Verify inline PyLong 0/1/2/3-digit boundaries, compact ASCII + UTF-8, and 1/2/4/9-byte tags."""
    from omnibuf import OmniBufEncodeError, omnibuf_field, omnibuf_message

    boundary_msg: Any = omnibuf_message(
        make_dataclass(
            "BoundaryMsg",
            [
                ("b1", bool, omnibuf_field(1, default=False, omitempty=False)),
                ("b2", bool, omnibuf_field(10, default=False, omitempty=False)),
                ("b4", bool, omnibuf_field(2000, default=False, omitempty=False)),
                ("u32", int, omnibuf_field(2, default=0, wire="uint32", omitempty=False)),
                ("u64", int, omnibuf_field(3, default=0, wire="uint64", omitempty=False)),
                ("s32", int, omnibuf_field(4, default=0, wire="sint32", omitempty=False)),
                ("s64", int, omnibuf_field(5, default=0, wire="sint64", omitempty=False)),
                ("f32", int, omnibuf_field(6, default=0, wire="fixed32", omitempty=False)),
                ("sf32", int, omnibuf_field(7, default=0, wire="sfixed32", omitempty=False)),
                ("f64", int, omnibuf_field(8, default=0, wire="fixed64", omitempty=False)),
                ("sf64", int, omnibuf_field(9, default=0, wire="sfixed64", omitempty=False)),
                ("text", str, omnibuf_field(11, default="", omitempty=False)),
                (
                    "texts",
                    list[str],
                    omnibuf_field(12, default_factory=list, omitempty=False),
                ),
                (
                    "u32s",
                    list[int],
                    omnibuf_field(13, default_factory=list, elem_wire="uint32", omitempty=False),
                ),
            ],
            slots=True,
        )
    )

    u64_cases = [
        0,
        1,
        127,
        128,
        16383,
        16384,
        (1 << 30) - 1,
        1 << 30,
        (1 << 32) - 1,
        9876543210,
        (1 << 60) - 1,
        1 << 60,
        (1 << 63) - 1,
        (1 << 64) - 1,
    ]
    s64_cases = [
        0,
        1,
        -1,
        -62,
        (1 << 30) - 1,
        -((1 << 30) - 1),
        1 << 30,
        -(1 << 30),
        (1 << 31) - 1,
        -(1 << 31),
        9876543210,
        -9876543210,
        (1 << 60) - 1,
        -((1 << 60) - 1),
        1 << 60,
        -(1 << 60),
        (1 << 63) - 1,
        -(1 << 63),
    ]
    str_cases = [
        "",
        "a",
        "ab",
        "abc",
        "abcd",
        "1234567",
        "12345678",
        "x" * 15,
        "x" * 16,
        "x" * 31,
        "x" * 32,
        "x" * 33,
        "x" * 64,
        "x" * 65,
        "x" * 5000,
        "café",
        "日本語",
        "🚀🔥",
    ]

    for idx, (u64_v, s64_v) in enumerate(zip(u64_cases, s64_cases, strict=False)):
        s = str_cases[idx % len(str_cases)]
        msg = boundary_msg(
            b1=(idx % 2 == 0),
            b2=(idx % 3 == 0),
            b4=(idx % 2 == 1),
            u32=u64_v & 0xFFFFFFFF,
            u64=u64_v,
            s32=max(-(1 << 31), min((1 << 31) - 1, s64_v)),
            s64=s64_v,
            f32=u64_v & 0xFFFFFFFF,
            sf32=max(-(1 << 31), min((1 << 31) - 1, s64_v)),
            f64=u64_v,
            sf64=s64_v,
            text=s,
            texts=["", "a", "tier1", "café", "x" * 70, "🚀"],
            u32s=[0, 1, (1 << 30) - 1, 1 << 30, 3232235520, (1 << 32) - 1],
        )
        wire = omnibuf.marshal(msg)
        # Deterministic and self-describing paths must match identical payload decoding.
        wire_det = omnibuf.marshal(msg, deterministic=True)
        assert wire == wire_det
        dec: Any = omnibuf.unmarshal(wire, boundary_msg)
        assert dec == msg

    # Range errors and lone surrogates must still raise OmniBufEncodeError on fast path.
    for bad in [
        boundary_msg(u32=-1),
        boundary_msg(u32=1 << 32),
        boundary_msg(u64=-1),
        boundary_msg(u64=1 << 64),
        boundary_msg(s32=1 << 31),
        boundary_msg(s32=-(1 << 31) - 1),
        boundary_msg(s64=1 << 63),
        boundary_msg(s64=-(1 << 63) - 1),
        boundary_msg(f32=-1),
        boundary_msg(f32=1 << 32),
        boundary_msg(sf32=1 << 31),
        boundary_msg(f64=-1),
        boundary_msg(f64=1 << 64),
        boundary_msg(sf64=1 << 63),
        boundary_msg(text="\ud800"),
        boundary_msg(texts=["ok", "\ud800"]),
        boundary_msg(u32s=[1, -1]),
        boundary_msg(u32s=[1, 1 << 32]),
    ]:
        with pytest.raises(OmniBufEncodeError):
            omnibuf.marshal(bad)

    # 9-byte tag (> 33_554_431) falls back cleanly and roundtrips.
    huge_tag_msg: Any = omnibuf_message(
        make_dataclass(
            "HugeTagMsg",
            [
                ("flag", bool, omnibuf_field(40_000_000, default=False, omitempty=False)),
                ("val", int, omnibuf_field(40_000_001, default=0, wire="uint64", omitempty=False)),
            ],
            slots=True,
        )
    )
    hm = huge_tag_msg(flag=True, val=9876543210)
    assert omnibuf.unmarshal(omnibuf.marshal(hm), huge_tag_msg) == hm
