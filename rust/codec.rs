use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use omnibuf_core::field0::SchemaMeta as CoreSchemaMeta;
use omnibuf_core::wire::{
    Decoder, Encoder, MAX_NESTING_DEPTH, WIRE_BOOL_FALSE, WIRE_BOOL_TRUE, WIRE_SUB_MSG, append_tag,
    append_varint, backpatch_container_len, decode_varint, decode_zigzag, encode_zigzag,
    parse_array_header, parse_map_header, read_len_slice, read_str_slice, validate_utf8,
};
use pyo3::exceptions::{PyAttributeError, PyValueError};
use pyo3::ffi;
use pyo3::prelude::*;
use pyo3::types::{
    PyAny, PyBool, PyBytes, PyDict, PyFloat, PyList, PySequence, PyString, PyTuple, PyType,
};

use crate::{
    ByteSliceOwner, DecodeBudget, InputBytes, LeafBytes, decode_err, encode_err,
    extract_max_elements, validate_field0_slice, validate_unknown_value,
};

struct MapEncodeSpec<'a> {
    fp: &'a FieldPlan,
    key_kind: ScalarKind,
    val_plan: &'a MapValPlan,
}

#[derive(Clone, Copy)]
struct WirePtrs {
    base: *const u8,
    cur: *const u8,
    end: *const u8,
}

#[derive(Clone, Copy)]
struct FastSlotTarget<'a> {
    inner: &'a CodecInner,
    dst_ptr: *mut ffi::PyObject,
}

#[derive(Clone, Copy)]
struct FastFieldRef<'a> {
    idx: usize,
    fdf: &'a FastDecodeField,
    already_seen: bool,
}

#[derive(Clone, Copy)]
struct SliceCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

#[derive(Clone, Copy)]
struct FastArrayField<'a> {
    inner: &'a CodecInner,
    f_idx: usize,
    fdf: &'a FastDecodeField,
}

pub(crate) struct DecodeSliceOpts<'a, 'py> {
    pub out: Option<&'a Bound<'py, PyAny>>,
    pub depth: usize,
    pub merge: bool,
    pub zc_owner: Option<(&'a ByteSliceOwner, usize)>,
}

impl<'a, 'py> DecodeSliceOpts<'a, 'py> {
    #[inline]
    pub(crate) fn fresh(depth: usize) -> Self {
        Self {
            out: None,
            depth,
            merge: false,
            zc_owner: None,
        }
    }
}

const INITIAL_TLS_ENCODER_CAP: usize = 4096;
const MAX_RETAINED_TLS_ENCODER_CAP: usize = 256 * 1024;

thread_local! {
    static TLS_ENCODER: RefCell<Encoder> = RefCell::new(Encoder::new(INITIAL_TLS_ENCODER_CAP));
    // Stores Copy `(cls_ptr, codec_obj_ptr, epoch)` tuples for GIL-protected lookup.
    // Entries carry no owning Python reference and are invalidated whenever
    // `DATACLASS_CODECS` evicts an entry by advancing `DATACLASS_CACHE_EPOCH`.
    static TLS_DC_CACHE: Cell<[(usize, usize, u64); 4]> = const { Cell::new([(0, 0, 0); 4]) };
}

struct TlsEncoderTrimGuard<'a>(&'a mut Encoder);

impl Drop for TlsEncoderTrimGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        let buf = self.0.buf_mut();
        if buf.capacity() > MAX_RETAINED_TLS_ENCODER_CAP {
            buf.clear();
            buf.shrink_to(INITIAL_TLS_ENCODER_CAP);
        }
    }
}

#[cfg(not(any(Py_GIL_DISABLED, PyPy, GraalPy, Py_LIMITED_API)))]
const HAS_GIL: bool = core::mem::size_of::<ffi::PyObject>() == 2 * core::mem::size_of::<usize>();
#[cfg(any(Py_GIL_DISABLED, PyPy, GraalPy, Py_LIMITED_API))]
const HAS_GIL: bool = false;

static DATACLASS_CODECS: Mutex<Vec<(Py<PyType>, Py<CompiledCodec>)>> = Mutex::new(Vec::new());
static DATACLASS_CACHE_EPOCH: AtomicU64 = AtomicU64::new(1);
static DATACLASS_RESOLVER: OnceLock<Py<PyAny>> = OnceLock::new();

#[inline(always)]
fn decode_varint_slice(tail: &[u8]) -> Option<(u64, usize)> {
    let &b0 = tail.first()?;
    if (b0 & 1) != 0 {
        return Some((u64::from(b0 >> 1), 1));
    }
    if (b0 & 2) != 0 {
        let head2 = tail.first_chunk::<2>()?;
        return Some((u64::from(u16::from_le_bytes(*head2) >> 2), 2));
    }
    if (b0 & 4) != 0 {
        let head4 = tail.first_chunk::<4>()?;
        return Some((u64::from(u32::from_le_bytes(*head4) >> 3), 4));
    }
    if b0 == 0 {
        let rest8 = tail.get(1..)?.first_chunk::<8>()?;
        return Some((u64::from_le_bytes(*rest8), 9));
    }
    None
}

#[inline(always)]
unsafe fn decode_varint_ptr(cur: &mut *const u8, end: *const u8) -> Option<u64> {
    let p = *cur;
    if p >= end {
        return None;
    }
    let rem = (end as usize).wrapping_sub(p as usize);
    // SAFETY: Caller guarantees `*cur <= end` within one allocation.
    let slice = unsafe { core::slice::from_raw_parts(p, rem) };
    let (v, w) = decode_varint_slice(slice)?;
    // SAFETY: `decode_varint_slice` guarantees `w <= rem`.
    *cur = unsafe { p.add(w) };
    Some(v)
}

#[inline(always)]
unsafe fn read_len_ptr(
    cur: &mut *const u8,
    end: *const u8,
    min_len: usize,
) -> Option<(*const u8, usize)> {
    let p = *cur;
    if p >= end {
        return None;
    }
    let rem = (end as usize).wrapping_sub(p as usize);
    // SAFETY: Caller guarantees `*cur <= end` within one allocation.
    let slice = unsafe { core::slice::from_raw_parts(p, rem) };
    let (len_u64, w) = decode_varint_slice(slice)?;
    let len = usize::try_from(len_u64).ok()?;
    let payload = slice.get(w..)?.get(..len)?;
    if len < min_len {
        return None;
    }
    // SAFETY: `w + len <= rem`.
    *cur = unsafe { p.add(w + len) };
    Some((payload.as_ptr(), len))
}

#[inline(always)]
unsafe fn copy_and_check_ascii(src: *const u8, dst: *mut u8, len: usize) -> bool {
    // SAFETY: Caller guarantees `src` is valid for `len` bytes, `dst` is writable for `len` bytes (`len >= 2`), and they do not overlap.
    unsafe {
        #[cfg(target_pointer_width = "64")]
        {
            const MASK64: u64 = 0x8080_8080_8080_8080u64;
            const MASK128: u128 = 0x8080_8080_8080_8080_8080_8080_8080_8080u128;
            if len <= 64 {
                if len >= 16 {
                    let last_off = len - 16;
                    let mut off = 0usize;
                    let mut acc: u128 = 0;
                    while off < last_off {
                        let v = core::ptr::read_unaligned(src.add(off).cast::<u128>());
                        core::ptr::write_unaligned(dst.add(off).cast::<u128>(), v);
                        acc |= v;
                        off += 16;
                    }
                    let v = core::ptr::read_unaligned(src.add(last_off).cast::<u128>());
                    core::ptr::write_unaligned(dst.add(last_off).cast::<u128>(), v);
                    acc |= v;
                    return (acc & MASK128) == 0;
                }
                if len >= 8 {
                    let a = core::ptr::read_unaligned(src.cast::<u64>());
                    let b = core::ptr::read_unaligned(src.add(len - 8).cast::<u64>());
                    core::ptr::write_unaligned(dst.cast::<u64>(), a);
                    core::ptr::write_unaligned(dst.add(len - 8).cast::<u64>(), b);
                    return ((a | b) & MASK64) == 0;
                }
                if len >= 4 {
                    let a = core::ptr::read_unaligned(src.cast::<u32>());
                    let b = core::ptr::read_unaligned(src.add(len - 4).cast::<u32>());
                    core::ptr::write_unaligned(dst.cast::<u32>(), a);
                    core::ptr::write_unaligned(dst.add(len - 4).cast::<u32>(), b);
                    return ((a | b) & 0x8080_8080u32) == 0;
                }
                // len is 2 or 3 (since len <= 1 is handled before calling this)
                let a = core::ptr::read_unaligned(src.cast::<u16>());
                let b = core::ptr::read_unaligned(src.add(len - 2).cast::<u16>());
                core::ptr::write_unaligned(dst.cast::<u16>(), a);
                core::ptr::write_unaligned(dst.add(len - 2).cast::<u16>(), b);
                ((a | b) & 0x8080u16) == 0
            } else {
                let slice = std::slice::from_raw_parts(src, len);
                if !slice.is_ascii() {
                    return false;
                }
                core::ptr::copy_nonoverlapping(src, dst, len);
                true
            }
        }
        #[cfg(not(target_pointer_width = "64"))]
        {
            let slice = std::slice::from_raw_parts(src, len);
            if !slice.is_ascii() {
                return false;
            }
            core::ptr::copy_nonoverlapping(src, dst, len);
            true
        }
    }
}

#[cold]
#[inline(never)]
unsafe fn py_str_from_utf8_short(
    py: Python<'_>,
    ptr: *const u8,
    len: usize,
    inner: &CodecInner,
) -> *mut ffi::PyObject {
    // SAFETY: Caller holds the GIL (`py`) and `ptr` is valid for `len` bytes (`len <= 1`).
    unsafe {
        if len == 0 {
            let empty_str = inner.empty_str.as_ptr();
            ffi::Py_INCREF(empty_str);
            return empty_str;
        }
        if *ptr < 0x80 {
            return ffi::PyUnicode_FromStringAndSize(ptr.cast::<std::os::raw::c_char>(), 1);
        }
        py_str_from_utf8_non_ascii(py, ptr, len)
    }
}

#[cold]
#[inline(never)]
unsafe fn py_str_from_utf8_non_ascii(
    py: Python<'_>,
    ptr: *const u8,
    len: usize,
) -> *mut ffi::PyObject {
    // SAFETY: Caller holds the GIL (`py`) and `ptr` is valid for `len` bytes; UTF-8 is validated before `PyUnicode_FromStringAndSize`.
    unsafe {
        let bytes = std::slice::from_raw_parts(ptr, len);
        if let Err(e) = validate_utf8(bytes) {
            decode_err(py, e.to_string()).restore(py);
            return std::ptr::null_mut();
        }
        ffi::PyUnicode_FromStringAndSize(ptr.cast::<std::os::raw::c_char>(), len as ffi::Py_ssize_t)
    }
}

#[cold]
#[inline(never)]
unsafe fn py_str_from_utf8_non_ascii_drop(
    py: Python<'_>,
    stale_obj: *mut ffi::PyObject,
    ptr: *const u8,
    len: usize,
) -> *mut ffi::PyObject {
    // SAFETY: Caller holds the GIL (`py`), owns `stale_obj`, and `ptr` is valid for `len` bytes.
    unsafe {
        ffi::Py_DECREF(stale_obj);
        py_str_from_utf8_non_ascii(py, ptr, len)
    }
}

#[cfg(not(any(Py_GIL_DISABLED, PyPy, GraalPy, Py_LIMITED_API, Py_3_15)))]
#[inline(always)]
unsafe fn py_unicode_ascii_data(obj: *mut ffi::PyObject) -> *mut u8 {
    // SAFETY: Caller passes a freshly allocated compact ASCII `PyUnicodeObject` whose 1-byte buffer immediately follows `PyASCIIObject`.
    unsafe { obj.cast::<ffi::PyASCIIObject>().add(1).cast::<u8>() }
}

#[cfg(all(any(Py_GIL_DISABLED, Py_3_15), not(any(PyPy, GraalPy, Py_LIMITED_API))))]
#[inline(always)]
unsafe fn py_unicode_ascii_data(obj: *mut ffi::PyObject) -> *mut u8 {
    // SAFETY: Caller holds the Python runtime and passes a freshly allocated compact ASCII `PyUnicodeObject`.
    unsafe { ffi::PyUnicode_1BYTE_DATA(obj) }
}

#[inline(always)]
unsafe fn py_str_from_utf8_raw(
    py: Python<'_>,
    ptr: *const u8,
    len: usize,
    inner: &CodecInner,
) -> *mut ffi::PyObject {
    // SAFETY: Caller holds the GIL (`py`), `ptr` is valid for `len` bytes, and `PyUnicode_New(len, 127)` allocates a writable `len`-byte ASCII buffer.
    unsafe {
        if len <= 1 {
            return py_str_from_utf8_short(py, ptr, len, inner);
        }
        #[cfg(any(PyPy, GraalPy, Py_LIMITED_API))]
        {
            let slice = std::slice::from_raw_parts(ptr, len);
            if slice.is_ascii() {
                return ffi::PyUnicode_FromStringAndSize(
                    ptr.cast::<std::os::raw::c_char>(),
                    len as ffi::Py_ssize_t,
                );
            }
            return py_str_from_utf8_non_ascii(py, ptr, len);
        }
        #[cfg(not(any(PyPy, GraalPy, Py_LIMITED_API)))]
        {
            if len > 64 {
                let slice = std::slice::from_raw_parts(ptr, len);
                if !slice.is_ascii() {
                    return py_str_from_utf8_non_ascii(py, ptr, len);
                }
                let obj = ffi::PyUnicode_New(len as ffi::Py_ssize_t, 127);
                if obj.is_null() {
                    return std::ptr::null_mut();
                }
                core::ptr::copy_nonoverlapping(ptr, py_unicode_ascii_data(obj), len);
                return obj;
            }
            let obj = ffi::PyUnicode_New(len as ffi::Py_ssize_t, 127);
            if obj.is_null() {
                return std::ptr::null_mut();
            }
            if copy_and_check_ascii(ptr, py_unicode_ascii_data(obj), len) {
                return obj;
            }
            py_str_from_utf8_non_ascii_drop(py, obj, ptr, len)
        }
    }
}

#[inline(always)]
unsafe fn py_long_from_u32_raw(v: u32) -> *mut ffi::PyObject {
    // SAFETY: Caller holds the GIL; CPython `PyLong_From*` returns a new owned reference or null with an exception set.
    unsafe {
        if std::mem::size_of::<std::os::raw::c_long>() >= 8 {
            ffi::PyLong_FromLong(v as std::os::raw::c_long)
        } else {
            ffi::PyLong_FromUnsignedLong(v as std::os::raw::c_ulong)
        }
    }
}

#[inline(always)]
unsafe fn py_long_from_i32_raw(v: i32) -> *mut ffi::PyObject {
    // SAFETY: Caller holds the GIL; `PyLong_FromLong` returns a new owned reference or null with an exception set.
    unsafe { ffi::PyLong_FromLong(v as std::os::raw::c_long) }
}

#[inline(always)]
unsafe fn py_long_from_u64_raw(v: u64) -> *mut ffi::PyObject {
    // SAFETY: Caller holds the GIL; CPython `PyLong_From*` returns a new owned reference or null with an exception set.
    unsafe {
        if std::mem::size_of::<std::os::raw::c_long>() >= 8 && v <= i64::MAX as u64 {
            ffi::PyLong_FromLong(v as std::os::raw::c_long)
        } else {
            ffi::PyLong_FromUnsignedLongLong(v)
        }
    }
}

#[inline(always)]
unsafe fn py_long_from_i64_raw(v: i64) -> *mut ffi::PyObject {
    // SAFETY: Caller holds the GIL; CPython `PyLong_From*` returns a new owned reference or null with an exception set.
    unsafe {
        if std::mem::size_of::<std::os::raw::c_long>() >= 8 {
            ffi::PyLong_FromLong(v as std::os::raw::c_long)
        } else {
            ffi::PyLong_FromLongLong(v)
        }
    }
}

#[cold]
#[inline(never)]
unsafe fn store_slot_replace(slot: *mut *mut ffi::PyObject, rv: *mut ffi::PyObject) {
    // SAFETY: Caller holds the GIL; `slot` points to a valid `PyObject*` slot and `rv` is a new owned reference.
    unsafe {
        let old = *slot;
        *slot = rv;
        ffi::Py_XDECREF(old);
    }
}

#[cold]
#[inline(never)]
unsafe fn fail_decref(dst_ptr: *mut ffi::PyObject) -> *mut ffi::PyObject {
    // SAFETY: Caller holds the GIL and transfers ownership of the non-null `dst_ptr` to be decref'd on error.
    unsafe {
        ffi::Py_DECREF(dst_ptr);
        std::ptr::null_mut()
    }
}

#[cold]
#[inline(never)]
unsafe fn fail_decref2(a: *mut ffi::PyObject, b: *mut ffi::PyObject) -> *mut ffi::PyObject {
    // SAFETY: Caller holds the GIL and transfers ownership of both non-null `PyObject*` pointers to be decref'd on error.
    unsafe {
        ffi::Py_DECREF(a);
        ffi::Py_DECREF(b);
        std::ptr::null_mut()
    }
}

#[cold]
#[inline(never)]
unsafe fn fail_decode_msg(
    py: Python<'_>,
    dst_ptr: *mut ffi::PyObject,
    msg: &'static str,
) -> *mut ffi::PyObject {
    // SAFETY: Caller holds the GIL (`py`) and transfers ownership of the non-null `dst_ptr` to be decref'd on error.
    unsafe {
        ffi::Py_DECREF(dst_ptr);
        decode_err(py, msg).restore(py);
        std::ptr::null_mut()
    }
}

#[cold]
#[inline(never)]
unsafe fn fail_decode_err(
    py: Python<'_>,
    dst_ptr: *mut ffi::PyObject,
    err: PyErr,
) -> *mut ffi::PyObject {
    // SAFETY: Caller holds the GIL (`py`) and transfers ownership of the non-null `dst_ptr` to be decref'd on error.
    unsafe {
        ffi::Py_DECREF(dst_ptr);
        err.restore(py);
        std::ptr::null_mut()
    }
}

#[cold]
#[inline(never)]
unsafe fn fail_decref2_msg(
    py: Python<'_>,
    a: *mut ffi::PyObject,
    b: *mut ffi::PyObject,
    msg: &'static str,
) -> *mut ffi::PyObject {
    // SAFETY: Caller holds the GIL (`py`) and transfers ownership of both non-null `PyObject*` pointers to be decref'd on error.
    unsafe {
        ffi::Py_DECREF(a);
        ffi::Py_DECREF(b);
        decode_err(py, msg).restore(py);
        std::ptr::null_mut()
    }
}

#[inline(always)]
fn decode_varint_fast(data: &[u8], pos: usize) -> Option<(u64, usize)> {
    decode_varint_slice(data.get(pos..)?)
}

#[inline(always)]
fn read_len_slice_fast(
    data: &[u8],
    pos: usize,
    min_len: usize,
) -> Result<(&[u8], usize), &'static str> {
    let tail = data
        .get(pos..)
        .ok_or("omnibuf: unexpected EOF reading length-prefixed value")?;
    let (len_u64, w) = decode_varint_slice(tail).ok_or("omnibuf: invalid length varint")?;
    let len = usize::try_from(len_u64).map_err(|_| "omnibuf: length overflow")?;
    if len < min_len {
        return Err("omnibuf: container length below minimum");
    }
    let slice = tail
        .get(w..)
        .and_then(|rest| rest.get(..len))
        .ok_or("omnibuf: unexpected EOF reading length-prefixed value")?;
    Ok((slice, pos + w + len))
}

#[inline(always)]
fn parse_array_header_fast(body: &[u8]) -> Option<(u8, usize, usize)> {
    let elem_wt = *body.first()?;
    if elem_wt >= 0x0F {
        // Defer to core parser for exact wire-type validation if needed
        return parse_array_header(body);
    }
    // Validate allowed array element wire types (all except WireBoolTrue=3, WireExtended=15, or >15)
    if elem_wt == WIRE_BOOL_TRUE {
        return None;
    }
    let (count_u64, w) = decode_varint_fast(body, 1)?;
    let count = usize::try_from(count_u64).ok()?;
    Some((elem_wt, count, 1 + w))
}

#[cfg(all(
    target_endian = "little",
    not(any(Py_GIL_DISABLED, PyPy, GraalPy, Py_LIMITED_API, Py_3_15))
))]
#[inline(always)]
unsafe fn py_unicode_compact_ascii(ptr: *mut ffi::PyObject) -> Option<(*const u8, usize)> {
    // SAFETY: Caller holds the GIL and verified `PyUnicode_CheckExact(ptr) != 0`.
    // In CPython 3.11..=3.14 (non-free-threaded, little-endian), `PyASCIIObject.state`
    // has `compact` at bit 5 (0x20) and `ascii` at bit 6 (0x40), and compact ASCII
    // bytes immediately follow `PyASCIIObject`.
    unsafe {
        let ascii = ptr.cast::<ffi::PyASCIIObject>();
        if ((*ascii).state & 0x60) == 0x60 {
            let len = (*ascii).length as usize;
            let data = ascii.add(1).cast::<u8>();
            Some((data, len))
        } else {
            None
        }
    }
}

#[cfg(all(
    not(target_endian = "little"),
    not(any(Py_GIL_DISABLED, PyPy, GraalPy, Py_LIMITED_API, Py_3_14))
))]
#[inline(always)]
unsafe fn py_unicode_compact_ascii(ptr: *mut ffi::PyObject) -> Option<(*const u8, usize)> {
    // SAFETY: Caller holds the GIL and verified `PyUnicode_CheckExact(ptr) != 0`.
    unsafe {
        if ffi::PyUnicode_IS_COMPACT_ASCII(ptr) != 0 {
            let len = ffi::PyUnicode_GET_LENGTH(ptr) as usize;
            let data = ffi::PyUnicode_1BYTE_DATA(ptr);
            Some((data, len))
        } else {
            None
        }
    }
}

#[cfg(any(
    Py_GIL_DISABLED,
    PyPy,
    GraalPy,
    Py_LIMITED_API,
    Py_3_15,
    all(not(target_endian = "little"), Py_3_14)
))]
#[inline(always)]
unsafe fn py_unicode_compact_ascii(_ptr: *mut ffi::PyObject) -> Option<(*const u8, usize)> {
    None
}

#[cold]
#[inline(never)]
unsafe fn py_unicode_as_utf8_slow(
    py: Python<'_>,
    ptr: *mut ffi::PyObject,
    field_name: &str,
) -> PyResult<(*const u8, usize)> {
    // SAFETY: Caller holds the GIL (`py`) and `ptr` is a valid `PyObject*`.
    unsafe {
        let mut size: ffi::Py_ssize_t = 0;
        let utf8_ptr = ffi::PyUnicode_AsUTF8AndSize(ptr, &mut size);
        if utf8_ptr.is_null() {
            let err = PyErr::fetch(py);
            return Err(encode_err(
                py,
                format!("omnibuf: invalid UTF-8 in field {field_name}: {err}"),
            ));
        }
        Ok((utf8_ptr.cast::<u8>(), size as usize))
    }
}

#[inline(always)]
unsafe fn py_unicode_exact_utf8(
    py: Python<'_>,
    ptr: *mut ffi::PyObject,
    field_name: &str,
) -> PyResult<(*const u8, usize)> {
    // SAFETY: Caller holds the GIL (`py`) and verified `PyUnicode_CheckExact(ptr) != 0`.
    unsafe {
        if let Some(pair) = py_unicode_compact_ascii(ptr) {
            return Ok(pair);
        }
        py_unicode_as_utf8_slow(py, ptr, field_name)
    }
}

#[cfg(all(
    Py_3_12,
    not(any(Py_3_15, Py_LIMITED_API, PyPy, GraalPy, Py_GIL_DISABLED)),
    target_pointer_width = "64"
))]
#[repr(C)]
struct PyLongHeader312 {
    ob_base: ffi::PyObject,
    lv_tag: usize,
    ob_digit0: u32,
}

#[cfg(all(
    Py_3_12,
    not(any(Py_3_15, Py_LIMITED_API, PyPy, GraalPy, Py_GIL_DISABLED)),
    target_pointer_width = "64"
))]
const _: () = {
    assert!(core::mem::size_of::<ffi::PyObject>() == 16);
    assert!(core::mem::offset_of!(PyLongHeader312, lv_tag) == 16);
    assert!(core::mem::offset_of!(PyLongHeader312, ob_digit0) == 24);
};

#[cfg(all(
    Py_3_12,
    not(any(Py_3_15, Py_LIMITED_API, PyPy, GraalPy, Py_GIL_DISABLED)),
    target_pointer_width = "64"
))]
#[inline(always)]
unsafe fn py_long_fast_i64(ptr: *mut ffi::PyObject) -> Option<i64> {
    // SAFETY: Caller holds the GIL and verified `PyLong_CheckExact(ptr) != 0`.
    // In CPython 3.12..=3.14 (64-bit, non-free-threaded, 30-bit digits),
    // `lv_tag = (ndigits << 3) | flags_and_sign` with `sign = lv_tag & 3`
    // (0 = positive, 1 = zero, 2 = negative) and 30-bit `u32` limbs in `ob_digit`.
    unsafe {
        let hdr = ptr.cast::<PyLongHeader312>();
        let tag = (*hdr).lv_tag;
        let ndigits = tag >> 3;
        if ndigits == 1 {
            let d0 = i64::from((*hdr).ob_digit0);
            return Some(if (tag & 2) == 0 { d0 } else { -d0 });
        }
        if ndigits == 0 {
            return Some(0);
        }
        if ndigits == 2 {
            let d0 = u64::from((*hdr).ob_digit0);
            let d1 = u64::from(*core::ptr::addr_of!((*hdr).ob_digit0).add(1));
            let mag = (d0 | (d1 << 30)) as i64;
            return Some(if (tag & 2) == 0 { mag } else { -mag });
        }
        None
    }
}

#[cfg(not(all(
    Py_3_12,
    not(any(Py_3_15, Py_LIMITED_API, PyPy, GraalPy, Py_GIL_DISABLED)),
    target_pointer_width = "64"
)))]
#[inline(always)]
unsafe fn py_long_fast_i64(_ptr: *mut ffi::PyObject) -> Option<i64> {
    None
}

#[cfg(all(
    Py_3_12,
    not(any(Py_3_15, Py_LIMITED_API, PyPy, GraalPy, Py_GIL_DISABLED)),
    target_pointer_width = "64"
))]
#[inline(always)]
unsafe fn py_long_fast_u64(ptr: *mut ffi::PyObject) -> Option<u64> {
    // SAFETY: Caller holds the GIL and verified `PyLong_CheckExact(ptr) != 0`.
    unsafe {
        let hdr = ptr.cast::<PyLongHeader312>();
        let tag = (*hdr).lv_tag;
        let sign = tag & 3;
        if sign == 0 {
            let ndigits = tag >> 3;
            if ndigits == 1 {
                return Some(u64::from((*hdr).ob_digit0));
            }
            if ndigits == 2 {
                let d0 = u64::from((*hdr).ob_digit0);
                let d1 = u64::from(*core::ptr::addr_of!((*hdr).ob_digit0).add(1));
                return Some(d0 | (d1 << 30));
            }
            return None;
        }
        if sign == 1 {
            return Some(0);
        }
        None
    }
}

#[cfg(not(all(
    Py_3_12,
    not(any(Py_3_15, Py_LIMITED_API, PyPy, GraalPy, Py_GIL_DISABLED)),
    target_pointer_width = "64"
)))]
#[inline(always)]
unsafe fn py_long_fast_u64(_ptr: *mut ffi::PyObject) -> Option<u64> {
    None
}

#[cold]
#[inline(never)]
unsafe fn extract_exact_long_i64_slow(
    py: Python<'_>,
    ptr: *mut ffi::PyObject,
    inner: &CodecInner,
    field_idx: u16,
) -> PyResult<i64> {
    // SAFETY: Caller holds the GIL (`py`) and verified `PyLong_CheckExact(ptr) != 0`.
    unsafe {
        let mut overflow: std::os::raw::c_int = 0;
        let v = ffi::PyLong_AsLongLongAndOverflow(ptr, &mut overflow);
        if overflow != 0 {
            let name = &inner.fields[usize::from(field_idx)].wire_name;
            return Err(encode_err(
                py,
                format!("omnibuf: field {name} integer out of range"),
            ));
        }
        Ok(v)
    }
}

#[cold]
#[inline(never)]
unsafe fn extract_exact_long_u64_slow(
    py: Python<'_>,
    ptr: *mut ffi::PyObject,
    inner: &CodecInner,
    field_idx: u16,
) -> PyResult<u64> {
    // SAFETY: Caller holds the GIL (`py`) and verified `PyLong_CheckExact(ptr) != 0`.
    unsafe {
        let mut overflow: std::os::raw::c_int = 0;
        let v = ffi::PyLong_AsLongLongAndOverflow(ptr, &mut overflow);
        if overflow == 0 && v >= 0 {
            return Ok(v as u64);
        }
        if overflow > 0 {
            let u = ffi::PyLong_AsUnsignedLongLong(ptr);
            if u == u64::MAX && !ffi::PyErr_Occurred().is_null() {
                ffi::PyErr_Clear();
            } else {
                return Ok(u);
            }
        }
        let name = &inner.fields[usize::from(field_idx)].wire_name;
        Err(encode_err(
            py,
            format!("omnibuf: field {name} uint64 out of range"),
        ))
    }
}

#[inline(always)]
unsafe fn copy_bytes_fast(src: *const u8, dst: *mut u8, len: usize) {
    // SAFETY: Caller guarantees `src` is valid for `len` bytes, `dst` is writable for `len` bytes, and they do not overlap.
    unsafe {
        if len <= 64 {
            if len >= 16 {
                if len <= 32 {
                    let a = core::ptr::read_unaligned(src.cast::<u128>());
                    let b = core::ptr::read_unaligned(src.add(len - 16).cast::<u128>());
                    core::ptr::write_unaligned(dst.cast::<u128>(), a);
                    core::ptr::write_unaligned(dst.add(len - 16).cast::<u128>(), b);
                    return;
                }
                let last = len - 16;
                let mut off = 0usize;
                while off < last {
                    let v = core::ptr::read_unaligned(src.add(off).cast::<u128>());
                    core::ptr::write_unaligned(dst.add(off).cast::<u128>(), v);
                    off += 16;
                }
                let v = core::ptr::read_unaligned(src.add(last).cast::<u128>());
                core::ptr::write_unaligned(dst.add(last).cast::<u128>(), v);
                return;
            }
            if len >= 8 {
                let a = core::ptr::read_unaligned(src.cast::<u64>());
                let b = core::ptr::read_unaligned(src.add(len - 8).cast::<u64>());
                core::ptr::write_unaligned(dst.cast::<u64>(), a);
                core::ptr::write_unaligned(dst.add(len - 8).cast::<u64>(), b);
                return;
            }
            if len >= 4 {
                let a = core::ptr::read_unaligned(src.cast::<u32>());
                let b = core::ptr::read_unaligned(src.add(len - 4).cast::<u32>());
                core::ptr::write_unaligned(dst.cast::<u32>(), a);
                core::ptr::write_unaligned(dst.add(len - 4).cast::<u32>(), b);
                return;
            }
            if len >= 2 {
                let a = core::ptr::read_unaligned(src.cast::<u16>());
                let b = core::ptr::read_unaligned(src.add(len - 2).cast::<u16>());
                core::ptr::write_unaligned(dst.cast::<u16>(), a);
                core::ptr::write_unaligned(dst.add(len - 2).cast::<u16>(), b);
                return;
            }
            if len == 1 {
                *dst = *src;
            }
            return;
        }
        core::ptr::copy_nonoverlapping(src, dst, len);
    }
}

const REV_STACK_CAP: usize = 4096;

struct RevBuf {
    base: *mut u8,
    cur: *mut u8,
    end: *mut u8,
    heap: Vec<u8>,
}

impl RevBuf {
    #[inline(always)]
    unsafe fn new_on_stack(stack: &mut [core::mem::MaybeUninit<u8>; REV_STACK_CAP]) -> Self {
        let base = stack.as_mut_ptr().cast::<u8>();
        // SAFETY: `stack` has length `REV_STACK_CAP`.
        let end = unsafe { base.add(REV_STACK_CAP) };
        Self {
            base,
            cur: end,
            end,
            heap: Vec::new(),
        }
    }

    #[inline(always)]
    fn written(&self) -> usize {
        (self.end as usize).wrapping_sub(self.cur as usize)
    }

    #[cold]
    #[inline(never)]
    fn grow_cold(&mut self, need: usize) -> bool {
        let used = self.written();
        let Some(min_cap) = used.checked_add(need).and_then(|n| n.checked_add(256)) else {
            return false;
        };
        let cur_cap = (self.end as usize).wrapping_sub(self.base as usize);
        let target_cap = min_cap
            .max(cur_cap.saturating_mul(2))
            .max(65_536)
            .checked_next_power_of_two()
            .unwrap_or(min_cap);
        let mut new_vec = Vec::<u8>::new();
        if new_vec.try_reserve_exact(target_cap).is_err() {
            return false;
        }
        let old_heap = core::mem::replace(&mut self.heap, new_vec);
        let new_base = self.heap.as_mut_ptr();
        let new_cap = self.heap.capacity();
        // SAFETY: `self.heap` has capacity `new_cap >= used + need`; `self.cur` points to `used` valid initialized bytes within either the stack buffer or `old_heap`.
        unsafe {
            let new_end = new_base.add(new_cap);
            let new_cur = new_end.sub(used);
            if used > 0 {
                core::ptr::copy_nonoverlapping(self.cur, new_cur, used);
            }
            self.base = new_base;
            self.cur = new_cur;
            self.end = new_end;
        }
        drop(old_heap);
        true
    }

    #[inline(always)]
    fn as_slice(&self) -> &[u8] {
        let len = self.written();
        if len == 0 {
            &[]
        } else {
            // SAFETY: `[self.cur .. self.end)` holds `len` initialized bytes in the active buffer.
            unsafe { core::slice::from_raw_parts(self.cur, len) }
        }
    }
}

#[inline(always)]
unsafe fn put_varint_rev(cur: &mut *mut u8, v: u64) {
    // SAFETY: Caller guarantees at least 9 bytes available below `*cur`.
    unsafe {
        if v <= 127 {
            let p = (*cur).sub(1);
            *p = ((v as u8) << 1) | 1;
            *cur = p;
        } else if v <= 16_383 {
            let p = (*cur).sub(2);
            let u = (((v as u16) << 2) | 2).to_le();
            core::ptr::write_unaligned(p.cast::<u16>(), u);
            *cur = p;
        } else if v <= 536_870_911 {
            let p = (*cur).sub(4);
            let u = (((v as u32) << 3) | 4).to_le();
            core::ptr::write_unaligned(p.cast::<u32>(), u);
            *cur = p;
        } else {
            let p = (*cur).sub(9);
            *p = 0x00;
            core::ptr::write_unaligned(p.add(1).cast::<u64>(), v.to_le());
            *cur = p;
        }
    }
}

#[inline(always)]
unsafe fn put_container_len_rev(cur: &mut *mut u8, sub_len: usize) {
    // SAFETY: Caller guarantees at least 9 bytes available below `*cur`.
    unsafe {
        if sub_len <= 16_383 {
            let p = (*cur).sub(2);
            let u = (((sub_len as u16) << 2) | 2).to_le();
            core::ptr::write_unaligned(p.cast::<u16>(), u);
            *cur = p;
        } else if sub_len <= 536_870_911 {
            let p = (*cur).sub(4);
            let u = (((sub_len as u32) << 3) | 4).to_le();
            core::ptr::write_unaligned(p.cast::<u32>(), u);
            *cur = p;
        } else {
            let p = (*cur).sub(9);
            *p = 0x00;
            core::ptr::write_unaligned(p.add(1).cast::<u64>(), (sub_len as u64).to_le());
            *cur = p;
        }
    }
}

#[inline(always)]
unsafe fn put_container_len_fwd(ptr: *mut u8, sub_len: usize) -> usize {
    // SAFETY: Caller guarantees at least 9 bytes writable at `ptr`.
    unsafe {
        if sub_len <= 16_383 {
            let u = (((sub_len as u16) << 2) | 2).to_le();
            core::ptr::write_unaligned(ptr.cast::<u16>(), u);
            2
        } else if sub_len <= 536_870_911 {
            let u = (((sub_len as u32) << 3) | 4).to_le();
            core::ptr::write_unaligned(ptr.cast::<u32>(), u);
            4
        } else {
            *ptr = 0x00;
            core::ptr::write_unaligned(ptr.add(1).cast::<u64>(), (sub_len as u64).to_le());
            9
        }
    }
}

#[inline(always)]
unsafe fn put_tag_u32_rev(cur: &mut *mut u8, tag_hi_le: u32, tag_len: u8) {
    // SAFETY: Caller guarantees at least 4 bytes available below `*cur`.
    // `tag_hi_le` stores the `tag_len` wire bytes right-aligned in the top bytes of the LE u32,
    // so writing 4 bytes at `cur - 4` places the exact tag at `[cur - tag_len .. cur)` branchlessly.
    unsafe {
        core::ptr::write_unaligned((*cur).sub(4).cast::<u32>(), tag_hi_le.to_le());
        *cur = (*cur).sub(usize::from(tag_len));
    }
}

#[inline(always)]
unsafe fn put_fixed4_rev(cur: &mut *mut u8, val: [u8; 4]) {
    // SAFETY: Caller guarantees at least 4 bytes available below `*cur`.
    unsafe {
        let p = (*cur).sub(4);
        core::ptr::write_unaligned(p.cast::<[u8; 4]>(), val);
        *cur = p;
    }
}

#[inline(always)]
unsafe fn put_fixed8_rev(cur: &mut *mut u8, val: [u8; 8]) {
    // SAFETY: Caller guarantees at least 8 bytes available below `*cur`.
    unsafe {
        let p = (*cur).sub(8);
        core::ptr::write_unaligned(p.cast::<[u8; 8]>(), val);
        *cur = p;
    }
}

const FAST_ENC_OK: i32 = 0;
const FAST_ENC_FALLBACK: i32 = 1;
const FAST_ENC_ERR: i32 = -1;

#[cold]
#[inline(never)]
fn get_const_default_ptr(inner: &CodecInner, field_idx: u16) -> *mut ffi::PyObject {
    match &inner.fields[usize::from(field_idx)].default_plan {
        DefaultPlan::Const(c) => c.as_ptr(),
        _ => std::ptr::null_mut(),
    }
}

#[cold]
#[inline(never)]
fn set_field_range_err(py: Python<'_>, inner: &CodecInner, field_idx: u16, detail: &str) -> i32 {
    let name = &inner.fields[usize::from(field_idx)].wire_name;
    encode_err(py, format!("omnibuf: field {name} {detail}")).restore(py);
    FAST_ENC_ERR
}

#[cold]
#[inline(never)]
fn set_alloc_err(py: Python<'_>) -> i32 {
    encode_err(py, "omnibuf: allocation failed").restore(py);
    FAST_ENC_ERR
}

#[cold]
#[inline(never)]
fn set_depth_err(py: Python<'_>, depth: usize, is_array: bool) -> i32 {
    let msg = if is_array {
        format!("omnibuf: array nesting depth {depth} exceeds limit {MAX_NESTING_DEPTH}")
    } else {
        format!("omnibuf: nesting depth {depth} exceeds limit {MAX_NESTING_DEPTH}")
    };
    encode_err(py, msg).restore(py);
    FAST_ENC_ERR
}

#[cold]
#[inline(never)]
fn rev_grow_or_err(py: Python<'_>, rev: &mut RevBuf, cur: *mut u8, need: usize) -> bool {
    rev.cur = cur;
    if !rev.grow_cold(need) {
        encode_err(py, "omnibuf: allocation failed").restore(py);
        return false;
    }
    true
}

#[cold]
#[inline(never)]
unsafe fn py_unicode_as_utf8_raw_slow(
    py: Python<'_>,
    ptr: *mut ffi::PyObject,
    inner: &CodecInner,
    field_idx: u16,
    out_len: &mut usize,
) -> *const u8 {
    // SAFETY: Caller holds the GIL (`py`) and verified `PyUnicode_CheckExact(ptr) != 0`.
    unsafe {
        let mut size: ffi::Py_ssize_t = 0;
        let utf8_ptr = ffi::PyUnicode_AsUTF8AndSize(ptr, &mut size);
        if utf8_ptr.is_null() {
            let err = PyErr::fetch(py);
            let name = &inner.fields[usize::from(field_idx)].wire_name;
            encode_err(py, format!("omnibuf: invalid UTF-8 in field {name}: {err}")).restore(py);
            return core::ptr::null();
        }
        *out_len = size as usize;
        utf8_ptr.cast::<u8>()
    }
}

#[cold]
#[inline(never)]
unsafe fn extract_exact_long_u64_raw_slow(
    py: Python<'_>,
    ptr: *mut ffi::PyObject,
    inner: &CodecInner,
    field_idx: u16,
    out: &mut u64,
) -> bool {
    // SAFETY: Caller holds the GIL (`py`) and verified `PyLong_CheckExact(ptr) != 0`.
    unsafe {
        match extract_exact_long_u64_slow(py, ptr, inner, field_idx) {
            Ok(v) => {
                *out = v;
                true
            }
            Err(e) => {
                e.restore(py);
                false
            }
        }
    }
}

#[cold]
#[inline(never)]
unsafe fn extract_exact_long_i64_raw_slow(
    py: Python<'_>,
    ptr: *mut ffi::PyObject,
    inner: &CodecInner,
    field_idx: u16,
    out: &mut i64,
) -> bool {
    // SAFETY: Caller holds the GIL (`py`) and verified `PyLong_CheckExact(ptr) != 0`.
    unsafe {
        match extract_exact_long_i64_slow(py, ptr, inner, field_idx) {
            Ok(v) => {
                *out = v;
                true
            }
            Err(e) => {
                e.restore(py);
                false
            }
        }
    }
}

#[cold]
#[inline(never)]
unsafe fn write_long_string_tagged_rev(
    py: Python<'_>,
    rev: &mut RevBuf,
    inner: &CodecInner,
    fef: &FastEncodeField,
    src_ptr: *const u8,
    blen: usize,
) -> i32 {
    // SAFETY: Caller holds the GIL (`py`) and `src_ptr` is valid for `blen` bytes.
    unsafe {
        let Some(need) = blen
            .checked_add(13)
            .and_then(|x| x.checked_add(usize::from(inner.fast_scalar_budget)))
        else {
            return set_field_range_err(py, inner, fef.field_idx, "buffer size overflow");
        };
        if (rev.cur as usize).wrapping_sub(rev.base as usize) < need && !rev.grow_cold(need) {
            return set_alloc_err(py);
        }
        let mut cur = rev.cur.sub(blen);
        core::ptr::copy_nonoverlapping(src_ptr, cur, blen);
        put_varint_rev(&mut cur, blen as u64);
        put_tag_u32_rev(&mut cur, fef.tag_le, fef.tag_len);
        rev.cur = cur;
        FAST_ENC_OK
    }
}

#[cold]
#[inline(never)]
unsafe fn write_long_string_elem_rev(
    py: Python<'_>,
    rev: &mut RevBuf,
    inner: &CodecInner,
    field_idx: u16,
    src_ptr: *const u8,
    blen: usize,
) -> i32 {
    // SAFETY: Caller holds the GIL (`py`) and `src_ptr` is valid for `blen` bytes.
    unsafe {
        let Some(need) = blen.checked_add(9) else {
            return set_field_range_err(py, inner, field_idx, "buffer size overflow");
        };
        if (rev.cur as usize).wrapping_sub(rev.base as usize) < need && !rev.grow_cold(need) {
            return set_alloc_err(py);
        }
        let mut cur = rev.cur.sub(blen);
        core::ptr::copy_nonoverlapping(src_ptr, cur, blen);
        put_varint_rev(&mut cur, blen as u64);
        rev.cur = cur;
        FAST_ENC_OK
    }
}

#[cold]
#[inline(never)]
unsafe fn encode_fast_array_scalar_rev_other(
    py: Python<'_>,
    rev: &mut RevBuf,
    inner: &CodecInner,
    fef: &FastEncodeField,
    list_ptr: *mut ffi::PyObject,
    n: usize,
) -> i32 {
    // SAFETY: Caller holds the GIL (`py`) and verified `PyList_CheckExact(list_ptr) != 0`.
    unsafe {
        let mut cur = rev.cur;
        let mut base = rev.base;

        macro_rules! ensure_rev {
            ($need:expr) => {{
                let need: usize = $need;
                if (cur as usize).wrapping_sub(base as usize) < need {
                    if !rev_grow_or_err(py, rev, cur, need) {
                        return FAST_ENC_ERR;
                    }
                    cur = rev.cur;
                }
            }};
        }

        match fef.elem_kind {
            ScalarKind::Uint64 => {
                let Some(need) = n.checked_mul(9).and_then(|x| x.checked_add(23)) else {
                    return set_field_range_err(py, inner, fef.field_idx, "array size overflow");
                };
                ensure_rev!(need);
                let mut i = n;
                while i > 0 {
                    i -= 1;
                    let item_ptr = ffi::PyList_GET_ITEM(list_ptr, i as ffi::Py_ssize_t);
                    if ffi::PyLong_CheckExact(item_ptr) == 0 {
                        return FAST_ENC_FALLBACK;
                    }
                    let mut u = 0u64;
                    if let Some(v) = py_long_fast_u64(item_ptr) {
                        u = v;
                    } else if !extract_exact_long_u64_raw_slow(
                        py,
                        item_ptr,
                        inner,
                        fef.field_idx,
                        &mut u,
                    ) {
                        return FAST_ENC_ERR;
                    }
                    put_varint_rev(&mut cur, u);
                }
            }
            ScalarKind::Sint32 | ScalarKind::Enum => {
                let Some(need) = n.checked_mul(9).and_then(|x| x.checked_add(23)) else {
                    return set_field_range_err(py, inner, fef.field_idx, "array size overflow");
                };
                ensure_rev!(need);
                let mut i = n;
                while i > 0 {
                    i -= 1;
                    let item_ptr = ffi::PyList_GET_ITEM(list_ptr, i as ffi::Py_ssize_t);
                    if ffi::PyLong_CheckExact(item_ptr) == 0 {
                        return FAST_ENC_FALLBACK;
                    }
                    let mut v = 0i64;
                    if let Some(x) = py_long_fast_i64(item_ptr) {
                        v = x;
                    } else if !extract_exact_long_i64_raw_slow(
                        py,
                        item_ptr,
                        inner,
                        fef.field_idx,
                        &mut v,
                    ) {
                        return FAST_ENC_ERR;
                    }
                    let Ok(v32) = i32::try_from(v) else {
                        return set_field_range_err(
                            py,
                            inner,
                            fef.field_idx,
                            "32-bit signed out of range",
                        );
                    };
                    let zz32 = u64::from(((v32 << 1) ^ (v32 >> 31)) as u32);
                    put_varint_rev(&mut cur, zz32);
                }
            }
            ScalarKind::Sint64 => {
                let Some(need) = n.checked_mul(9).and_then(|x| x.checked_add(23)) else {
                    return set_field_range_err(py, inner, fef.field_idx, "array size overflow");
                };
                ensure_rev!(need);
                let mut i = n;
                while i > 0 {
                    i -= 1;
                    let item_ptr = ffi::PyList_GET_ITEM(list_ptr, i as ffi::Py_ssize_t);
                    if ffi::PyLong_CheckExact(item_ptr) == 0 {
                        return FAST_ENC_FALLBACK;
                    }
                    let mut v = 0i64;
                    if let Some(x) = py_long_fast_i64(item_ptr) {
                        v = x;
                    } else if !extract_exact_long_i64_raw_slow(
                        py,
                        item_ptr,
                        inner,
                        fef.field_idx,
                        &mut v,
                    ) {
                        return FAST_ENC_ERR;
                    }
                    put_varint_rev(&mut cur, encode_zigzag(v));
                }
            }
            ScalarKind::Bool => {
                let Some(need) = n.checked_add(23) else {
                    return set_field_range_err(py, inner, fef.field_idx, "array size overflow");
                };
                ensure_rev!(need);
                let true_ptr = ffi::Py_True();
                let false_ptr = ffi::Py_False();
                let mut i = n;
                while i > 0 {
                    i -= 1;
                    let item_ptr = ffi::PyList_GET_ITEM(list_ptr, i as ffi::Py_ssize_t);
                    let b = if item_ptr == true_ptr {
                        1u8
                    } else if item_ptr == false_ptr {
                        0u8
                    } else {
                        return FAST_ENC_FALLBACK;
                    };
                    cur = cur.sub(1);
                    *cur = b;
                }
            }
            ScalarKind::Fixed32 => {
                let Some(need) = n.checked_mul(4).and_then(|x| x.checked_add(23)) else {
                    return set_field_range_err(py, inner, fef.field_idx, "array size overflow");
                };
                ensure_rev!(need);
                let mut i = n;
                while i > 0 {
                    i -= 1;
                    let item_ptr = ffi::PyList_GET_ITEM(list_ptr, i as ffi::Py_ssize_t);
                    if ffi::PyLong_CheckExact(item_ptr) == 0 {
                        return FAST_ENC_FALLBACK;
                    }
                    let mut u = 0u64;
                    if let Some(v) = py_long_fast_u64(item_ptr) {
                        u = v;
                    } else if !extract_exact_long_u64_raw_slow(
                        py,
                        item_ptr,
                        inner,
                        fef.field_idx,
                        &mut u,
                    ) {
                        return FAST_ENC_ERR;
                    }
                    let Ok(u32_val) = u32::try_from(u) else {
                        return set_field_range_err(
                            py,
                            inner,
                            fef.field_idx,
                            "fixed32 out of range",
                        );
                    };
                    put_fixed4_rev(&mut cur, u32_val.to_le_bytes());
                }
            }
            ScalarKind::Sfixed32 => {
                let Some(need) = n.checked_mul(4).and_then(|x| x.checked_add(23)) else {
                    return set_field_range_err(py, inner, fef.field_idx, "array size overflow");
                };
                ensure_rev!(need);
                let mut i = n;
                while i > 0 {
                    i -= 1;
                    let item_ptr = ffi::PyList_GET_ITEM(list_ptr, i as ffi::Py_ssize_t);
                    if ffi::PyLong_CheckExact(item_ptr) == 0 {
                        return FAST_ENC_FALLBACK;
                    }
                    let mut v = 0i64;
                    if let Some(x) = py_long_fast_i64(item_ptr) {
                        v = x;
                    } else if !extract_exact_long_i64_raw_slow(
                        py,
                        item_ptr,
                        inner,
                        fef.field_idx,
                        &mut v,
                    ) {
                        return FAST_ENC_ERR;
                    }
                    let Ok(i32_val) = i32::try_from(v) else {
                        return set_field_range_err(
                            py,
                            inner,
                            fef.field_idx,
                            "sfixed32 out of range",
                        );
                    };
                    put_fixed4_rev(&mut cur, i32_val.to_le_bytes());
                }
            }
            ScalarKind::Fixed64 => {
                let Some(need) = n.checked_mul(8).and_then(|x| x.checked_add(23)) else {
                    return set_field_range_err(py, inner, fef.field_idx, "array size overflow");
                };
                ensure_rev!(need);
                let mut i = n;
                while i > 0 {
                    i -= 1;
                    let item_ptr = ffi::PyList_GET_ITEM(list_ptr, i as ffi::Py_ssize_t);
                    if ffi::PyLong_CheckExact(item_ptr) == 0 {
                        return FAST_ENC_FALLBACK;
                    }
                    let mut u = 0u64;
                    if let Some(v) = py_long_fast_u64(item_ptr) {
                        u = v;
                    } else if !extract_exact_long_u64_raw_slow(
                        py,
                        item_ptr,
                        inner,
                        fef.field_idx,
                        &mut u,
                    ) {
                        return FAST_ENC_ERR;
                    }
                    put_fixed8_rev(&mut cur, u.to_le_bytes());
                }
            }
            ScalarKind::Sfixed64 => {
                let Some(need) = n.checked_mul(8).and_then(|x| x.checked_add(23)) else {
                    return set_field_range_err(py, inner, fef.field_idx, "array size overflow");
                };
                ensure_rev!(need);
                let mut i = n;
                while i > 0 {
                    i -= 1;
                    let item_ptr = ffi::PyList_GET_ITEM(list_ptr, i as ffi::Py_ssize_t);
                    if ffi::PyLong_CheckExact(item_ptr) == 0 {
                        return FAST_ENC_FALLBACK;
                    }
                    let mut v = 0i64;
                    if let Some(x) = py_long_fast_i64(item_ptr) {
                        v = x;
                    } else if !extract_exact_long_i64_raw_slow(
                        py,
                        item_ptr,
                        inner,
                        fef.field_idx,
                        &mut v,
                    ) {
                        return FAST_ENC_ERR;
                    }
                    put_fixed8_rev(&mut cur, v.to_le_bytes());
                }
            }
            ScalarKind::Float32 => {
                let Some(need) = n.checked_mul(4).and_then(|x| x.checked_add(23)) else {
                    return set_field_range_err(py, inner, fef.field_idx, "array size overflow");
                };
                ensure_rev!(need);
                let mut i = n;
                while i > 0 {
                    i -= 1;
                    let item_ptr = ffi::PyList_GET_ITEM(list_ptr, i as ffi::Py_ssize_t);
                    if ffi::PyFloat_CheckExact(item_ptr) == 0 {
                        return FAST_ENC_FALLBACK;
                    }
                    let v = ffi::PyFloat_AS_DOUBLE(item_ptr);
                    let f = v as f32;
                    if v.is_finite() && !f.is_finite() {
                        return set_field_range_err(py, inner, fef.field_idx, "float32 overflow");
                    }
                    put_fixed4_rev(&mut cur, f.to_bits().to_le_bytes());
                }
            }
            ScalarKind::Float64 => {
                let Some(need) = n.checked_mul(8).and_then(|x| x.checked_add(23)) else {
                    return set_field_range_err(py, inner, fef.field_idx, "array size overflow");
                };
                ensure_rev!(need);
                let mut i = n;
                while i > 0 {
                    i -= 1;
                    let item_ptr = ffi::PyList_GET_ITEM(list_ptr, i as ffi::Py_ssize_t);
                    if ffi::PyFloat_CheckExact(item_ptr) == 0 {
                        return FAST_ENC_FALLBACK;
                    }
                    let v = ffi::PyFloat_AS_DOUBLE(item_ptr);
                    put_fixed8_rev(&mut cur, v.to_bits().to_le_bytes());
                }
            }
            ScalarKind::Bytes | ScalarKind::BytesAsStr => {
                let check_utf8 = fef.elem_kind == ScalarKind::BytesAsStr;
                let mut i = n;
                while i > 0 {
                    i -= 1;
                    let item_ptr = ffi::PyList_GET_ITEM(list_ptr, i as ffi::Py_ssize_t);
                    if ffi::PyBytes_CheckExact(item_ptr) == 0 {
                        return FAST_ENC_FALLBACK;
                    }
                    let blen = ffi::PyBytes_Size(item_ptr) as usize;
                    let src_ptr = if blen == 0 {
                        core::ptr::NonNull::<u8>::dangling().as_ptr()
                    } else {
                        ffi::PyBytes_AS_STRING(item_ptr).cast::<u8>()
                    };
                    if check_utf8 && blen > 0 {
                        let slice = core::slice::from_raw_parts(src_ptr, blen);
                        if let Err(e) = validate_utf8(slice) {
                            encode_err(py, e.to_string()).restore(py);
                            return FAST_ENC_ERR;
                        }
                    }
                    let Some(need) = blen.checked_add(9) else {
                        return set_field_range_err(
                            py,
                            inner,
                            fef.field_idx,
                            "buffer size overflow",
                        );
                    };
                    if (cur as usize).wrapping_sub(base as usize) < need {
                        if !rev_grow_or_err(py, rev, cur, need) {
                            return FAST_ENC_ERR;
                        }
                        cur = rev.cur;
                        base = rev.base;
                    }
                    if blen > 0 {
                        cur = cur.sub(blen);
                        copy_bytes_fast(src_ptr, cur, blen);
                    }
                    put_varint_rev(&mut cur, blen as u64);
                }
            }
            ScalarKind::String | ScalarKind::StrAsBytes | ScalarKind::Uint32 => unreachable!(),
        }
        rev.cur = cur;
        FAST_ENC_OK
    }
}

#[inline]
unsafe fn encode_fast_array_scalar_rev(
    py: Python<'_>,
    rev: &mut RevBuf,
    inner: &CodecInner,
    fef: &FastEncodeField,
    list_ptr: *mut ffi::PyObject,
) -> i32 {
    // SAFETY: Caller holds the GIL (`py`) and verified `PyList_CheckExact(list_ptr) != 0`.
    unsafe {
        let n = ffi::PyList_GET_SIZE(list_ptr) as usize;
        let arr_written_before = rev.written();
        let mut cur = rev.cur;
        let mut base = rev.base;

        match fef.elem_kind {
            ScalarKind::String | ScalarKind::StrAsBytes => {
                let mut i = n;
                while i > 0 {
                    i -= 1;
                    let item_ptr = ffi::PyList_GET_ITEM(list_ptr, i as ffi::Py_ssize_t);
                    if ffi::PyUnicode_CheckExact(item_ptr) == 0 {
                        return FAST_ENC_FALLBACK;
                    }
                    let (src_ptr, blen) = if let Some(pair) = py_unicode_compact_ascii(item_ptr) {
                        pair
                    } else {
                        let mut sz = 0usize;
                        let p = py_unicode_as_utf8_raw_slow(
                            py,
                            item_ptr,
                            inner,
                            fef.field_idx,
                            &mut sz,
                        );
                        if p.is_null() {
                            return FAST_ENC_ERR;
                        }
                        (p, sz)
                    };
                    if blen <= 64 {
                        let need = blen + 1;
                        if (cur as usize).wrapping_sub(base as usize) < need {
                            if !rev_grow_or_err(py, rev, cur, need) {
                                return FAST_ENC_ERR;
                            }
                            cur = rev.cur;
                            base = rev.base;
                        }
                        if blen > 0 {
                            cur = cur.sub(blen);
                            copy_bytes_fast(src_ptr, cur, blen);
                        }
                        cur = cur.sub(1);
                        *cur = ((blen as u8) << 1) | 1;
                    } else {
                        rev.cur = cur;
                        let rc = write_long_string_elem_rev(
                            py,
                            rev,
                            inner,
                            fef.field_idx,
                            src_ptr,
                            blen,
                        );
                        if rc != FAST_ENC_OK {
                            return rc;
                        }
                        cur = rev.cur;
                        base = rev.base;
                    }
                }
            }
            ScalarKind::Uint32 => {
                let Some(need) = n.checked_mul(9).and_then(|x| x.checked_add(23)) else {
                    return set_field_range_err(py, inner, fef.field_idx, "array size overflow");
                };
                if (cur as usize).wrapping_sub(base as usize) < need {
                    if !rev_grow_or_err(py, rev, cur, need) {
                        return FAST_ENC_ERR;
                    }
                    cur = rev.cur;
                    base = rev.base;
                }
                let mut i = n;
                while i > 0 {
                    i -= 1;
                    let item_ptr = ffi::PyList_GET_ITEM(list_ptr, i as ffi::Py_ssize_t);
                    if ffi::PyLong_CheckExact(item_ptr) == 0 {
                        return FAST_ENC_FALLBACK;
                    }
                    let mut u = 0u64;
                    if let Some(v) = py_long_fast_u64(item_ptr) {
                        u = v;
                    } else if !extract_exact_long_u64_raw_slow(
                        py,
                        item_ptr,
                        inner,
                        fef.field_idx,
                        &mut u,
                    ) {
                        return FAST_ENC_ERR;
                    }
                    if u > u64::from(u32::MAX) {
                        return set_field_range_err(
                            py,
                            inner,
                            fef.field_idx,
                            "uint32 out of range",
                        );
                    }
                    put_varint_rev(&mut cur, u);
                }
            }
            _ => {
                rev.cur = cur;
                let rc = encode_fast_array_scalar_rev_other(py, rev, inner, fef, list_ptr, n);
                if rc != FAST_ENC_OK {
                    return rc;
                }
                cur = rev.cur;
                base = rev.base;
            }
        }

        let tail_need = 23usize + usize::from(inner.fast_scalar_budget);
        if (cur as usize).wrapping_sub(base as usize) < tail_need {
            if !rev_grow_or_err(py, rev, cur, tail_need) {
                return FAST_ENC_ERR;
            }
            cur = rev.cur;
        }
        put_varint_rev(&mut cur, n as u64);
        cur = cur.sub(1);
        *cur = fef.elem_wt;
        let body_len = (rev.end as usize)
            .wrapping_sub(cur as usize)
            .wrapping_sub(arr_written_before);
        put_container_len_rev(&mut cur, body_len);
        put_tag_u32_rev(&mut cur, fef.tag_le, fef.tag_len);
        rev.cur = cur;
        FAST_ENC_OK
    }
}

#[cold]
#[inline(never)]
unsafe fn encode_fast_scalar_cold_rev(
    py: Python<'_>,
    rev: &mut RevBuf,
    inner: &CodecInner,
    fef: &FastEncodeField,
    val_ptr: *mut ffi::PyObject,
) -> i32 {
    // SAFETY: Caller holds the GIL (`py`) and `val_ptr` is a non-null `PyObject*`.
    unsafe {
        let mut cur = rev.cur;
        let base = rev.base;
        match fef.kind {
            FastEncKind::Sint64 => {
                if ffi::PyLong_CheckExact(val_ptr) == 0 {
                    return FAST_ENC_FALLBACK;
                }
                let mut v = 0i64;
                if let Some(x) = py_long_fast_i64(val_ptr) {
                    v = x;
                } else if !extract_exact_long_i64_raw_slow(
                    py,
                    val_ptr,
                    inner,
                    fef.field_idx,
                    &mut v,
                ) {
                    return FAST_ENC_ERR;
                }
                if (cur as usize).wrapping_sub(base as usize) < 13 {
                    if !rev_grow_or_err(py, rev, cur, 13) {
                        return FAST_ENC_ERR;
                    }
                    cur = rev.cur;
                }
                put_varint_rev(&mut cur, encode_zigzag(v));
                put_tag_u32_rev(&mut cur, fef.tag_le, fef.tag_len);
            }
            FastEncKind::Fixed32 => {
                if ffi::PyLong_CheckExact(val_ptr) == 0 {
                    return FAST_ENC_FALLBACK;
                }
                let mut u = 0u64;
                if let Some(x) = py_long_fast_u64(val_ptr) {
                    u = x;
                } else if !extract_exact_long_u64_raw_slow(
                    py,
                    val_ptr,
                    inner,
                    fef.field_idx,
                    &mut u,
                ) {
                    return FAST_ENC_ERR;
                }
                let Ok(u32_val) = u32::try_from(u) else {
                    return set_field_range_err(py, inner, fef.field_idx, "fixed32 out of range");
                };
                if (cur as usize).wrapping_sub(base as usize) < 8 {
                    if !rev_grow_or_err(py, rev, cur, 8) {
                        return FAST_ENC_ERR;
                    }
                    cur = rev.cur;
                }
                put_fixed4_rev(&mut cur, u32_val.to_le_bytes());
                put_tag_u32_rev(&mut cur, fef.tag_le, fef.tag_len);
            }
            FastEncKind::Sfixed32 => {
                if ffi::PyLong_CheckExact(val_ptr) == 0 {
                    return FAST_ENC_FALLBACK;
                }
                let mut v = 0i64;
                if let Some(x) = py_long_fast_i64(val_ptr) {
                    v = x;
                } else if !extract_exact_long_i64_raw_slow(
                    py,
                    val_ptr,
                    inner,
                    fef.field_idx,
                    &mut v,
                ) {
                    return FAST_ENC_ERR;
                }
                let Ok(i32_val) = i32::try_from(v) else {
                    return set_field_range_err(py, inner, fef.field_idx, "sfixed32 out of range");
                };
                if (cur as usize).wrapping_sub(base as usize) < 8 {
                    if !rev_grow_or_err(py, rev, cur, 8) {
                        return FAST_ENC_ERR;
                    }
                    cur = rev.cur;
                }
                put_fixed4_rev(&mut cur, i32_val.to_le_bytes());
                put_tag_u32_rev(&mut cur, fef.tag_le, fef.tag_len);
            }
            FastEncKind::Fixed64 => {
                if ffi::PyLong_CheckExact(val_ptr) == 0 {
                    return FAST_ENC_FALLBACK;
                }
                let mut u = 0u64;
                if let Some(x) = py_long_fast_u64(val_ptr) {
                    u = x;
                } else if !extract_exact_long_u64_raw_slow(
                    py,
                    val_ptr,
                    inner,
                    fef.field_idx,
                    &mut u,
                ) {
                    return FAST_ENC_ERR;
                }
                if (cur as usize).wrapping_sub(base as usize) < 12 {
                    if !rev_grow_or_err(py, rev, cur, 12) {
                        return FAST_ENC_ERR;
                    }
                    cur = rev.cur;
                }
                put_fixed8_rev(&mut cur, u.to_le_bytes());
                put_tag_u32_rev(&mut cur, fef.tag_le, fef.tag_len);
            }
            FastEncKind::Sfixed64 => {
                if ffi::PyLong_CheckExact(val_ptr) == 0 {
                    return FAST_ENC_FALLBACK;
                }
                let mut v = 0i64;
                if let Some(x) = py_long_fast_i64(val_ptr) {
                    v = x;
                } else if !extract_exact_long_i64_raw_slow(
                    py,
                    val_ptr,
                    inner,
                    fef.field_idx,
                    &mut v,
                ) {
                    return FAST_ENC_ERR;
                }
                if (cur as usize).wrapping_sub(base as usize) < 12 {
                    if !rev_grow_or_err(py, rev, cur, 12) {
                        return FAST_ENC_ERR;
                    }
                    cur = rev.cur;
                }
                put_fixed8_rev(&mut cur, v.to_le_bytes());
                put_tag_u32_rev(&mut cur, fef.tag_le, fef.tag_len);
            }
            FastEncKind::Bytes | FastEncKind::BytesAsStr => {
                if ffi::PyBytes_CheckExact(val_ptr) == 0 {
                    return FAST_ENC_FALLBACK;
                }
                let blen = ffi::PyBytes_Size(val_ptr) as usize;
                let src_ptr = if blen == 0 {
                    core::ptr::NonNull::<u8>::dangling().as_ptr()
                } else {
                    ffi::PyBytes_AS_STRING(val_ptr).cast::<u8>()
                };
                if fef.kind == FastEncKind::BytesAsStr && blen > 0 {
                    let slice = core::slice::from_raw_parts(src_ptr, blen);
                    if let Err(e) = validate_utf8(slice) {
                        encode_err(py, e.to_string()).restore(py);
                        return FAST_ENC_ERR;
                    }
                }
                let Some(need) = blen
                    .checked_add(13)
                    .and_then(|x| x.checked_add(usize::from(inner.fast_scalar_budget)))
                else {
                    return set_field_range_err(py, inner, fef.field_idx, "buffer size overflow");
                };
                if (cur as usize).wrapping_sub(base as usize) < need {
                    if !rev_grow_or_err(py, rev, cur, need) {
                        return FAST_ENC_ERR;
                    }
                    cur = rev.cur;
                }
                if blen > 0 {
                    cur = cur.sub(blen);
                    copy_bytes_fast(src_ptr, cur, blen);
                }
                put_varint_rev(&mut cur, blen as u64);
                put_tag_u32_rev(&mut cur, fef.tag_le, fef.tag_len);
            }
            _ => unreachable!(),
        }
        rev.cur = cur;
        FAST_ENC_OK
    }
}

#[cold]
#[inline(never)]
unsafe fn handle_none_slot_rev(
    py: Python<'_>,
    rev: &mut RevBuf,
    inner: &CodecInner,
    fef: &FastEncodeField,
    depth: usize,
    out_val: &mut *mut ffi::PyObject,
) -> i32 {
    // Returns: 0 = continue (skipped or empty list emitted), 2 = encode `*out_val`,
    //          FAST_ENC_FALLBACK (1) = fallback, FAST_ENC_ERR (-1) = error set.
    unsafe {
        if (fef.flags & FEF_DEFAULT_EMPTY_LIST) != 0 {
            if depth + 1 > MAX_NESTING_DEPTH {
                return set_depth_err(py, depth + 1, true);
            }
            let need = 8usize + usize::from(inner.fast_scalar_budget);
            if (rev.cur as usize).wrapping_sub(rev.base as usize) < need && !rev.grow_cold(need) {
                return set_alloc_err(py);
            }
            let ew = if fef.kind == FastEncKind::ArraySubMsg {
                WIRE_SUB_MSG
            } else {
                fef.elem_wt
            };
            let mut cur = rev.cur.sub(4);
            core::ptr::write_unaligned(cur.cast::<u16>(), 0x000Au16.to_le());
            *cur.add(2) = ew;
            *cur.add(3) = 0x01;
            put_tag_u32_rev(&mut cur, fef.tag_le, fef.tag_len);
            rev.cur = cur;
            return FAST_ENC_OK;
        }
        if (fef.flags & FEF_DEFAULT_CONST) != 0 {
            let cp = get_const_default_ptr(inner, fef.field_idx);
            if cp.is_null() || cp == ffi::Py_None() {
                return FAST_ENC_FALLBACK;
            }
            *out_val = cp;
            return 2;
        }
        if (fef.flags & FEF_DEFAULT_PBPY_SKIP) != 0 {
            return FAST_ENC_OK;
        }
        FAST_ENC_FALLBACK
    }
}

unsafe fn encode_fast_slots_rev(
    py: Python<'_>,
    rev: &mut RevBuf,
    inner: &CodecInner,
    obj_ptr: *mut ffi::PyObject,
    depth: usize,
) -> i32 {
    if depth > MAX_NESTING_DEPTH {
        return set_depth_err(py, depth, false);
    }
    // SAFETY: Caller holds the GIL (`py`) and `inner.fast_slot_encode` is true; `Py_IS_TYPE` confirms exact class match before reading verified slot offsets.
    unsafe {
        if obj_ptr.is_null() || ffi::Py_IS_TYPE(obj_ptr, inner.cls_ptr) == 0 {
            return FAST_ENC_FALLBACK;
        }
        let none_ptr = ffi::Py_None();
        let budget = usize::from(inner.fast_scalar_budget);
        let mut cur = rev.cur;
        let mut base = rev.base;

        macro_rules! ensure_rev {
            ($need:expr) => {{
                let need: usize = $need;
                if (cur as usize).wrapping_sub(base as usize) < need {
                    if !rev_grow_or_err(py, rev, cur, need) {
                        return FAST_ENC_ERR;
                    }
                    cur = rev.cur;
                    base = rev.base;
                }
            }};
        }

        ensure_rev!(budget);

        for fef in inner.fast_encode_fields.iter() {
            let mut val_ptr = *obj_ptr
                .byte_add(usize::from(fef.slot_offset))
                .cast::<*mut ffi::PyObject>();
            if val_ptr.is_null() {
                return FAST_ENC_FALLBACK;
            }
            if val_ptr == none_ptr {
                if (fef.flags & FEF_SKIP_IF_NONE) != 0 {
                    continue;
                }
                rev.cur = cur;
                let rc = handle_none_slot_rev(py, rev, inner, fef, depth, &mut val_ptr);
                cur = rev.cur;
                base = rev.base;
                if rc == FAST_ENC_OK {
                    continue;
                }
                if rc != 2 {
                    return rc;
                }
            }

            match fef.kind {
                FastEncKind::Bool => {
                    let tag_le = if val_ptr == ffi::Py_True() {
                        fef.tag_le | ((u32::from(fef.tag_len) << 1) << ((4 - fef.tag_len) << 3))
                    } else if val_ptr == ffi::Py_False() {
                        fef.tag_le
                    } else {
                        return FAST_ENC_FALLBACK;
                    };
                    put_tag_u32_rev(&mut cur, tag_le, fef.tag_len);
                }
                FastEncKind::Uint32 => {
                    if ffi::PyLong_CheckExact(val_ptr) == 0 {
                        return FAST_ENC_FALLBACK;
                    }
                    let mut u = 0u64;
                    if let Some(v) = py_long_fast_u64(val_ptr) {
                        u = v;
                    } else if !extract_exact_long_u64_raw_slow(
                        py,
                        val_ptr,
                        inner,
                        fef.field_idx,
                        &mut u,
                    ) {
                        return FAST_ENC_ERR;
                    }
                    if u > u64::from(u32::MAX) {
                        return set_field_range_err(
                            py,
                            inner,
                            fef.field_idx,
                            "uint32 out of range",
                        );
                    }
                    put_varint_rev(&mut cur, u);
                    put_tag_u32_rev(&mut cur, fef.tag_le, fef.tag_len);
                }
                FastEncKind::Uint64 => {
                    if ffi::PyLong_CheckExact(val_ptr) == 0 {
                        return FAST_ENC_FALLBACK;
                    }
                    let mut u = 0u64;
                    if let Some(v) = py_long_fast_u64(val_ptr) {
                        u = v;
                    } else if !extract_exact_long_u64_raw_slow(
                        py,
                        val_ptr,
                        inner,
                        fef.field_idx,
                        &mut u,
                    ) {
                        return FAST_ENC_ERR;
                    }
                    put_varint_rev(&mut cur, u);
                    put_tag_u32_rev(&mut cur, fef.tag_le, fef.tag_len);
                }
                FastEncKind::Sint32 | FastEncKind::Enum => {
                    if ffi::PyLong_CheckExact(val_ptr) == 0 {
                        return FAST_ENC_FALLBACK;
                    }
                    let mut v = 0i64;
                    if let Some(x) = py_long_fast_i64(val_ptr) {
                        v = x;
                    } else if !extract_exact_long_i64_raw_slow(
                        py,
                        val_ptr,
                        inner,
                        fef.field_idx,
                        &mut v,
                    ) {
                        return FAST_ENC_ERR;
                    }
                    let Ok(v32) = i32::try_from(v) else {
                        return set_field_range_err(
                            py,
                            inner,
                            fef.field_idx,
                            "32-bit signed out of range",
                        );
                    };
                    let zz32 = u64::from(((v32 << 1) ^ (v32 >> 31)) as u32);
                    put_varint_rev(&mut cur, zz32);
                    put_tag_u32_rev(&mut cur, fef.tag_le, fef.tag_len);
                }
                FastEncKind::Float32 => {
                    if ffi::PyFloat_CheckExact(val_ptr) == 0 {
                        return FAST_ENC_FALLBACK;
                    }
                    let v = ffi::PyFloat_AS_DOUBLE(val_ptr);
                    let f = v as f32;
                    if v.is_finite() && !f.is_finite() {
                        return set_field_range_err(py, inner, fef.field_idx, "float32 overflow");
                    }
                    put_fixed4_rev(&mut cur, f.to_bits().to_le_bytes());
                    put_tag_u32_rev(&mut cur, fef.tag_le, fef.tag_len);
                }
                FastEncKind::Float64 => {
                    if ffi::PyFloat_CheckExact(val_ptr) == 0 {
                        return FAST_ENC_FALLBACK;
                    }
                    let v = ffi::PyFloat_AS_DOUBLE(val_ptr);
                    put_fixed8_rev(&mut cur, v.to_bits().to_le_bytes());
                    put_tag_u32_rev(&mut cur, fef.tag_le, fef.tag_len);
                }
                FastEncKind::String => {
                    if ffi::PyUnicode_CheckExact(val_ptr) == 0 {
                        return FAST_ENC_FALLBACK;
                    }
                    let (src_ptr, blen) = if let Some(pair) = py_unicode_compact_ascii(val_ptr) {
                        pair
                    } else {
                        let mut sz = 0usize;
                        let p =
                            py_unicode_as_utf8_raw_slow(py, val_ptr, inner, fef.field_idx, &mut sz);
                        if p.is_null() {
                            return FAST_ENC_ERR;
                        }
                        (p, sz)
                    };
                    if blen <= 64 {
                        ensure_rev!(blen + 5 + budget);
                        if blen > 0 {
                            cur = cur.sub(blen);
                            copy_bytes_fast(src_ptr, cur, blen);
                        }
                        cur = cur.sub(1);
                        *cur = ((blen as u8) << 1) | 1;
                        put_tag_u32_rev(&mut cur, fef.tag_le, fef.tag_len);
                    } else {
                        rev.cur = cur;
                        let rc = write_long_string_tagged_rev(py, rev, inner, fef, src_ptr, blen);
                        if rc != FAST_ENC_OK {
                            return rc;
                        }
                        cur = rev.cur;
                        base = rev.base;
                    }
                }
                FastEncKind::SubMsg => {
                    if depth + 1 > MAX_NESTING_DEPTH {
                        return set_depth_err(py, depth + 1, false);
                    }
                    if fef.sub_inner.is_null() {
                        return FAST_ENC_FALLBACK;
                    }
                    rev.cur = cur;
                    let written_before = rev.written();
                    let rc = encode_fast_slots_rev(py, rev, &*fef.sub_inner, val_ptr, depth + 1);
                    if rc != FAST_ENC_OK {
                        return rc;
                    }
                    cur = rev.cur;
                    base = rev.base;
                    let sub_len = (rev.end as usize)
                        .wrapping_sub(cur as usize)
                        .wrapping_sub(written_before);
                    ensure_rev!(13 + budget);
                    put_container_len_rev(&mut cur, sub_len);
                    put_tag_u32_rev(&mut cur, fef.tag_le, fef.tag_len);
                }
                FastEncKind::ArrayScalar => {
                    if depth + 1 > MAX_NESTING_DEPTH {
                        return set_depth_err(py, depth + 1, true);
                    }
                    if ffi::PyList_CheckExact(val_ptr) == 0 {
                        return FAST_ENC_FALLBACK;
                    }
                    rev.cur = cur;
                    let rc = encode_fast_array_scalar_rev(py, rev, inner, fef, val_ptr);
                    if rc != FAST_ENC_OK {
                        return rc;
                    }
                    cur = rev.cur;
                    base = rev.base;
                }
                FastEncKind::ArraySubMsg => {
                    if depth + 1 > MAX_NESTING_DEPTH {
                        return set_depth_err(py, depth + 1, true);
                    }
                    if ffi::PyList_CheckExact(val_ptr) == 0 || fef.sub_inner.is_null() {
                        return FAST_ENC_FALLBACK;
                    }
                    let n = ffi::PyList_GET_SIZE(val_ptr) as usize;
                    let sub_inner = &*fef.sub_inner;
                    rev.cur = cur;
                    let arr_written_before = rev.written();
                    let mut i = n;
                    while i > 0 {
                        i -= 1;
                        let item_ptr = ffi::PyList_GET_ITEM(val_ptr, i as ffi::Py_ssize_t);
                        let elem_written_before = rev.written();
                        let rc = encode_fast_slots_rev(py, rev, sub_inner, item_ptr, depth + 2);
                        if rc != FAST_ENC_OK {
                            return rc;
                        }
                        let elem_len = rev.written().wrapping_sub(elem_written_before);
                        if (rev.cur as usize).wrapping_sub(rev.base as usize) < 9
                            && !rev.grow_cold(9)
                        {
                            return set_alloc_err(py);
                        }
                        put_container_len_rev(&mut rev.cur, elem_len);
                    }
                    cur = rev.cur;
                    base = rev.base;
                    ensure_rev!(23 + budget);
                    put_varint_rev(&mut cur, n as u64);
                    cur = cur.sub(1);
                    *cur = WIRE_SUB_MSG;
                    let arr_body_len = (rev.end as usize)
                        .wrapping_sub(cur as usize)
                        .wrapping_sub(arr_written_before);
                    put_container_len_rev(&mut cur, arr_body_len);
                    put_tag_u32_rev(&mut cur, fef.tag_le, fef.tag_len);
                }
                FastEncKind::Sint64
                | FastEncKind::Fixed32
                | FastEncKind::Sfixed32
                | FastEncKind::Fixed64
                | FastEncKind::Sfixed64
                | FastEncKind::Bytes
                | FastEncKind::BytesAsStr => {
                    rev.cur = cur;
                    let rc = encode_fast_scalar_cold_rev(py, rev, inner, fef, val_ptr);
                    if rc != FAST_ENC_OK {
                        return rc;
                    }
                    cur = rev.cur;
                    base = rev.base;
                }
            }
        }
        rev.cur = cur;
        FAST_ENC_OK
    }
}

#[inline(always)]
unsafe fn put_varint_inline(ptr: *mut u8, v: u64) -> usize {
    // SAFETY: Caller guarantees `ptr` is writable for up to 9 bytes.
    unsafe {
        if v <= 127 {
            *ptr = ((v as u8) << 1) | 1;
            1
        } else if v <= 16_383 {
            let u = (((v as u16) << 2) | 2).to_le();
            core::ptr::write_unaligned(ptr.cast::<u16>(), u);
            2
        } else if v <= 536_870_911 {
            let u = (((v as u32) << 3) | 4).to_le();
            core::ptr::write_unaligned(ptr.cast::<u32>(), u);
            4
        } else {
            *ptr = 0x00;
            core::ptr::write_unaligned(ptr.add(1).cast::<u64>(), v.to_le());
            9
        }
    }
}

#[inline(always)]
fn backpatch_container_len4(dst: &mut Vec<u8>, len_pos: usize) {
    let sub_len = dst.len() - (len_pos + 4);
    if sub_len <= 16_383 {
        let old_len = dst.len();
        dst.copy_within(len_pos + 4..old_len, len_pos + 2);
        dst.truncate(old_len - 2);
        let u = (((sub_len as u16) << 2) | 2).to_le();
        // SAFETY: `len_pos + 2 <= dst.len()`, so the 2-byte length slot is within the initialized `Vec`.
        unsafe {
            core::ptr::write_unaligned(dst.as_mut_ptr().add(len_pos).cast::<u16>(), u);
        }
    } else if sub_len <= 536_870_911 {
        let u = (((sub_len as u32) << 3) | 4).to_le();
        // SAFETY: `len_pos + 4 <= dst.len()`, so the 4-byte length placeholder is within the initialized `Vec`.
        unsafe {
            core::ptr::write_unaligned(dst.as_mut_ptr().add(len_pos).cast::<u32>(), u);
        }
    } else {
        let old_len = dst.len();
        dst.resize(old_len + 5, 0);
        dst.copy_within(len_pos + 4..old_len, len_pos + 9);
        dst[len_pos] = 0x00;
        dst[len_pos + 1..len_pos + 9].copy_from_slice(&(sub_len as u64).to_le_bytes());
    }
}

#[inline(always)]
fn scalar_elem_min_wire_bytes(kind: ScalarKind) -> usize {
    match kind {
        ScalarKind::Bool
        | ScalarKind::Uint32
        | ScalarKind::Uint64
        | ScalarKind::Sint32
        | ScalarKind::Sint64
        | ScalarKind::Enum
        | ScalarKind::String
        | ScalarKind::StrAsBytes
        | ScalarKind::Bytes
        | ScalarKind::BytesAsStr => 1,
        ScalarKind::Fixed32 | ScalarKind::Sfixed32 | ScalarKind::Float32 => 4,
        ScalarKind::Fixed64 | ScalarKind::Sfixed64 | ScalarKind::Float64 => 8,
    }
}

#[inline(always)]
fn write_raw_tag(dst: &mut Vec<u8>, tag_bytes: [u8; 9], tag_len: u8) {
    let tlen = usize::from(tag_len).min(9);
    dst.reserve(9);
    // SAFETY: `dst.reserve(9)` ensures capacity for the 9-byte tag copy before `set_len(len + tlen)`.
    unsafe {
        let len = dst.len();
        core::ptr::copy_nonoverlapping(tag_bytes.as_ptr(), dst.as_mut_ptr().add(len), 9);
        dst.set_len(len + tlen);
    }
}

#[inline(always)]
fn write_raw_tagged_varint(dst: &mut Vec<u8>, tag_bytes: [u8; 9], tag_len: u8, v: u64) {
    let tlen = usize::from(tag_len).min(9);
    dst.reserve(18);
    // SAFETY: `dst.reserve(18)` ensures capacity for up to 9 tag bytes plus up to 9 varint bytes before `set_len`.
    unsafe {
        let len = dst.len();
        let ptr = dst.as_mut_ptr().add(len);
        core::ptr::copy_nonoverlapping(tag_bytes.as_ptr(), ptr, 9);
        let vn = put_varint_inline(ptr.add(tlen), v);
        dst.set_len(len + tlen + vn);
    }
}

#[inline(always)]
fn write_raw_tagged_fixed4(dst: &mut Vec<u8>, tag_bytes: [u8; 9], tag_len: u8, val: [u8; 4]) {
    let tlen = usize::from(tag_len).min(9);
    dst.reserve(13);
    // SAFETY: `dst.reserve(13)` ensures capacity for up to 9 tag bytes plus 4 fixed bytes before `set_len`.
    unsafe {
        let len = dst.len();
        let ptr = dst.as_mut_ptr().add(len);
        core::ptr::copy_nonoverlapping(tag_bytes.as_ptr(), ptr, 9);
        core::ptr::copy_nonoverlapping(val.as_ptr(), ptr.add(tlen), 4);
        dst.set_len(len + tlen + 4);
    }
}

#[inline(always)]
fn write_raw_tagged_fixed8(dst: &mut Vec<u8>, tag_bytes: [u8; 9], tag_len: u8, val: [u8; 8]) {
    let tlen = usize::from(tag_len).min(9);
    dst.reserve(17);
    // SAFETY: `dst.reserve(17)` ensures capacity for up to 9 tag bytes plus 8 fixed bytes before `set_len`.
    unsafe {
        let len = dst.len();
        let ptr = dst.as_mut_ptr().add(len);
        core::ptr::copy_nonoverlapping(tag_bytes.as_ptr(), ptr, 9);
        core::ptr::copy_nonoverlapping(val.as_ptr(), ptr.add(tlen), 8);
        dst.set_len(len + tlen + 8);
    }
}

// SAFETY: src_ptr must remain valid for blen bytes and must not alias dst.
#[inline(always)]
unsafe fn write_raw_tagged_bytes(
    dst: &mut Vec<u8>,
    tag_bytes: [u8; 9],
    tag_len: u8,
    src_ptr: *const u8,
    blen: usize,
) {
    let tlen = usize::from(tag_len).min(9);
    dst.reserve(blen.checked_add(18).expect("omnibuf: buffer size overflow"));
    // SAFETY: `dst.reserve(blen + 18)` ensures capacity; caller guarantees `src_ptr` is valid for `blen` bytes and does not alias `dst`.
    unsafe {
        let len = dst.len();
        let ptr = dst.as_mut_ptr().add(len);
        core::ptr::copy_nonoverlapping(tag_bytes.as_ptr(), ptr, 9);
        let vn = put_varint_inline(ptr.add(tlen), blen as u64);
        if blen > 0 {
            core::ptr::copy_nonoverlapping(src_ptr, ptr.add(tlen + vn), blen);
        }
        dst.set_len(len + tlen + vn + blen);
    }
}

#[inline(always)]
unsafe fn write_raw_bytes_elem(dst: &mut Vec<u8>, src_ptr: *const u8, blen: usize) {
    dst.reserve(blen.checked_add(9).expect("omnibuf: buffer size overflow"));
    // SAFETY: `dst.reserve(blen + 9)` ensures capacity; caller guarantees `src_ptr` is valid for `blen` bytes and does not alias `dst`.
    unsafe {
        let len = dst.len();
        let ptr = dst.as_mut_ptr().add(len);
        let vn = put_varint_inline(ptr, blen as u64);
        if blen > 0 {
            core::ptr::copy_nonoverlapping(src_ptr, ptr.add(vn), blen);
        }
        dst.set_len(len + vn + blen);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScalarKind {
    Bool = 0,
    Uint32 = 1,
    Uint64 = 2,
    Sint32 = 3,
    Sint64 = 4,
    Enum = 5,
    Fixed32 = 6,
    Sfixed32 = 7,
    Fixed64 = 8,
    Sfixed64 = 9,
    Float32 = 10,
    Float64 = 11,
    String = 12,
    StrAsBytes = 13,
    Bytes = 14,
    BytesAsStr = 15,
}

impl ScalarKind {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "bool" => Some(Self::Bool),
            "uint32" => Some(Self::Uint32),
            "uint64" => Some(Self::Uint64),
            "sint32" => Some(Self::Sint32),
            "sint64" => Some(Self::Sint64),
            "enum" => Some(Self::Enum),
            "fixed32" => Some(Self::Fixed32),
            "sfixed32" => Some(Self::Sfixed32),
            "fixed64" => Some(Self::Fixed64),
            "sfixed64" => Some(Self::Sfixed64),
            "float32" => Some(Self::Float32),
            "float64" => Some(Self::Float64),
            "string" => Some(Self::String),
            "str_as_bytes" => Some(Self::StrAsBytes),
            "bytes" => Some(Self::Bytes),
            "bytes_as_str" => Some(Self::BytesAsStr),
            _ => None,
        }
    }

    pub fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Bool),
            1 => Some(Self::Uint32),
            2 => Some(Self::Uint64),
            3 => Some(Self::Sint32),
            4 => Some(Self::Sint64),
            5 => Some(Self::Enum),
            6 => Some(Self::Fixed32),
            7 => Some(Self::Sfixed32),
            8 => Some(Self::Fixed64),
            9 => Some(Self::Sfixed64),
            10 => Some(Self::Float32),
            11 => Some(Self::Float64),
            12 => Some(Self::String),
            13 => Some(Self::StrAsBytes),
            14 => Some(Self::Bytes),
            15 => Some(Self::BytesAsStr),
            _ => None,
        }
    }
}

/// Returns `true` iff reading `ptr` as `kind` uses pure CPython struct access without executing
/// any Python dunder methods (`__index__`, `__int__`, `__float__`, `__bool__`, `__buffer__`).
#[inline]
unsafe fn is_exact_primitive(kind: ScalarKind, ptr: *mut ffi::PyObject) -> bool {
    // SAFETY: Caller holds the GIL and passes a valid non-null `PyObject*`.
    unsafe {
        match kind {
            ScalarKind::Bool => ptr == ffi::Py_True() || ptr == ffi::Py_False(),
            ScalarKind::Uint32
            | ScalarKind::Uint64
            | ScalarKind::Sint32
            | ScalarKind::Sint64
            | ScalarKind::Enum
            | ScalarKind::Fixed32
            | ScalarKind::Sfixed32
            | ScalarKind::Fixed64
            | ScalarKind::Sfixed64 => ffi::PyLong_CheckExact(ptr) != 0,
            ScalarKind::Float32 | ScalarKind::Float64 => {
                ffi::PyFloat_CheckExact(ptr) != 0 || ffi::PyLong_CheckExact(ptr) != 0
            }
            ScalarKind::String | ScalarKind::StrAsBytes => ffi::PyUnicode_CheckExact(ptr) != 0,
            ScalarKind::Bytes | ScalarKind::BytesAsStr => ffi::PyBytes_CheckExact(ptr) != 0,
        }
    }
}

struct SlotBinding {
    descr: Py<PyAny>,
    get_fn: ffi::descrgetfunc,
    set_fn: ffi::descrsetfunc,
    cls_ptr: *mut ffi::PyObject,
    direct_offset: Option<usize>,
    direct_writable: bool,
}

// SAFETY: All Python pointer operations happen only while holding a `Python<'_>` token,
// and `descr` + the parent `CompiledCodec::cls` keep both Python objects alive.
unsafe impl Send for SlotBinding {}
unsafe impl Sync for SlotBinding {}

struct PbpyOneofBinding {
    oneof_attr: Py<PyString>,
    case_name: Py<PyString>,
    oneof_cls: Py<PyAny>,
    field_attr: Py<PyString>,
    value_attr: Py<PyString>,
}

enum FieldAccess {
    Slot(SlotBinding),
    Attr(Py<PyString>),
    PbpyOneof(PbpyOneofBinding),
}

impl FieldAccess {
    #[inline]
    fn get<'py>(
        &self,
        py: Python<'py>,
        obj_ptr: *mut ffi::PyObject,
    ) -> PyResult<Bound<'py, PyAny>> {
        // SAFETY: GIL is held (`py`); `obj_ptr` is a valid `PyObject*`, and `direct_offset` is guarded by `Py_IS_TYPE` against the verified owner class.
        unsafe {
            match self {
                Self::Slot(sb) => {
                    if let Some(offset) = sb.direct_offset
                        && ffi::Py_IS_TYPE(obj_ptr, sb.cls_ptr.cast::<ffi::PyTypeObject>()) != 0
                    {
                        let slot_val = *obj_ptr.byte_add(offset).cast::<*mut ffi::PyObject>();
                        if !slot_val.is_null() {
                            ffi::Py_INCREF(slot_val);
                            return Ok(Bound::from_owned_ptr(py, slot_val));
                        }
                    }
                    let ptr = (sb.get_fn)(sb.descr.as_ptr(), obj_ptr, sb.cls_ptr);
                    Bound::from_owned_ptr_or_err(py, ptr)
                }
                Self::Attr(attr) => {
                    let ptr = ffi::PyObject_GetAttr(obj_ptr, attr.as_ptr());
                    Bound::from_owned_ptr_or_err(py, ptr)
                }
                Self::PbpyOneof(oo) => {
                    let ptr = ffi::PyObject_GetAttr(obj_ptr, oo.oneof_attr.as_ptr());
                    let wrapper = Bound::from_owned_ptr_or_err(py, ptr)?;
                    if wrapper.is_none() {
                        return Ok(py.None().into_bound(py));
                    }
                    let active_field = wrapper.getattr(&oo.field_attr)?;
                    if active_field.eq(oo.case_name.bind(py))? {
                        wrapper.getattr(&oo.value_attr)
                    } else {
                        Ok(py.None().into_bound(py))
                    }
                }
            }
        }
    }

    #[inline]
    fn get_optional<'py>(
        &self,
        py: Python<'py>,
        obj_ptr: *mut ffi::PyObject,
    ) -> PyResult<Option<Bound<'py, PyAny>>> {
        // SAFETY: GIL is held (`py`); `obj_ptr` is a valid `PyObject*`, and `direct_offset` is guarded by `Py_IS_TYPE` against the verified owner class.
        unsafe {
            match self {
                Self::Slot(sb) => {
                    if let Some(offset) = sb.direct_offset
                        && ffi::Py_IS_TYPE(obj_ptr, sb.cls_ptr.cast::<ffi::PyTypeObject>()) != 0
                    {
                        let slot_val = *obj_ptr.byte_add(offset).cast::<*mut ffi::PyObject>();
                        if slot_val.is_null() || slot_val == ffi::Py_None() {
                            return Ok(None);
                        }
                        ffi::Py_INCREF(slot_val);
                        return Ok(Some(Bound::from_owned_ptr(py, slot_val)));
                    }
                    let ptr = (sb.get_fn)(sb.descr.as_ptr(), obj_ptr, sb.cls_ptr);
                    if ptr.is_null() {
                        let err = PyErr::fetch(py);
                        if err.is_instance_of::<PyAttributeError>(py) {
                            return Ok(None);
                        }
                        return Err(err);
                    }
                    if ptr == ffi::Py_None() {
                        ffi::Py_DECREF(ptr);
                        return Ok(None);
                    }
                    Ok(Some(Bound::from_owned_ptr(py, ptr)))
                }
                Self::Attr(attr) => {
                    let ptr = ffi::PyObject_GetAttr(obj_ptr, attr.as_ptr());
                    if ptr.is_null() {
                        let err = PyErr::fetch(py);
                        if err.is_instance_of::<PyAttributeError>(py) {
                            return Ok(None);
                        }
                        return Err(err);
                    }
                    if ptr == ffi::Py_None() {
                        ffi::Py_DECREF(ptr);
                        return Ok(None);
                    }
                    Ok(Some(Bound::from_owned_ptr(py, ptr)))
                }
                Self::PbpyOneof(_) => {
                    let val = self.get(py, obj_ptr)?;
                    if val.is_none() {
                        Ok(None)
                    } else {
                        Ok(Some(val))
                    }
                }
            }
        }
    }

    #[inline]
    fn set(
        &self,
        py: Python<'_>,
        obj_ptr: *mut ffi::PyObject,
        val_ptr: *mut ffi::PyObject,
    ) -> PyResult<()> {
        // SAFETY: GIL is held (`py`); `obj_ptr` and `val_ptr` are valid `PyObject*`s, and `direct_offset` is guarded by `Py_IS_TYPE`.
        unsafe {
            if let Self::Slot(sb) = self
                && sb.direct_writable
                && let Some(offset) = sb.direct_offset
                && !val_ptr.is_null()
                && ffi::Py_IS_TYPE(obj_ptr, sb.cls_ptr.cast::<ffi::PyTypeObject>()) != 0
            {
                let slot = obj_ptr.byte_add(offset).cast::<*mut ffi::PyObject>();
                ffi::Py_INCREF(val_ptr);
                let old = *slot;
                *slot = val_ptr;
                ffi::Py_XDECREF(old);
                return Ok(());
            }
            let rc = match self {
                Self::Slot(sb) => (sb.set_fn)(sb.descr.as_ptr(), obj_ptr, val_ptr),
                Self::Attr(attr) => ffi::PyObject_SetAttr(obj_ptr, attr.as_ptr(), val_ptr),
                Self::PbpyOneof(oo) => {
                    let val_bound = Borrowed::from_ptr(py, val_ptr);
                    let wrapped = oo.oneof_cls.bind(py).call1((&oo.case_name, val_bound))?;
                    ffi::PyObject_SetAttr(obj_ptr, oo.oneof_attr.as_ptr(), wrapped.as_ptr())
                }
            };
            if rc != 0 {
                Err(PyErr::fetch(py))
            } else {
                Ok(())
            }
        }
    }

    #[inline]
    fn set_owned<'py>(
        &self,
        py: Python<'py>,
        obj_ptr: *mut ffi::PyObject,
        val_obj: Bound<'py, PyAny>,
    ) -> PyResult<()> {
        // SAFETY: GIL is held (`py`); `obj_ptr` is a valid `PyObject*`, `val_obj` transfers an owned reference, and `direct_offset` is guarded by `Py_IS_TYPE`.
        unsafe {
            if let Self::Slot(sb) = self
                && sb.direct_writable
                && let Some(offset) = sb.direct_offset
                && ffi::Py_IS_TYPE(obj_ptr, sb.cls_ptr.cast::<ffi::PyTypeObject>()) != 0
            {
                let raw_val = val_obj.into_ptr();
                let slot = obj_ptr.byte_add(offset).cast::<*mut ffi::PyObject>();
                let old = *slot;
                *slot = raw_val;
                ffi::Py_XDECREF(old);
                return Ok(());
            }
            self.set(py, obj_ptr, val_obj.as_ptr())
        }
    }
}

enum MapValPlan {
    Scalar {
        kind: ScalarKind,
        enum_cls: Option<Py<PyAny>>,
    },
    SubMsg(Py<CompiledCodec>),
}

enum FieldPlanKind {
    Scalar {
        kind: ScalarKind,
        enum_cls: Option<Py<PyAny>>,
    },
    SubMsg {
        codec: Py<CompiledCodec>,
    },
    ArrayScalar {
        elem_kind: ScalarKind,
        elem_wt: u8,
        enum_cls: Option<Py<PyAny>>,
    },
    ArraySubMsg {
        codec: Py<CompiledCodec>,
    },
    Map {
        key_kind: ScalarKind,
        key_wt: u8,
        val_wt: u8,
        val_plan: MapValPlan,
    },
}

enum DefaultPlan {
    Const(Py<PyAny>),
    EmptyList,
    EmptyDict,
    SubMsg(Py<CompiledCodec>),
    Factory(Py<PyAny>),
    PbpySkip,
}

struct FieldPlan {
    index: usize,
    field_num: u32,
    attr_str: Py<PyString>,
    wire_name: String,
    access: FieldAccess,
    slot_offset: usize,
    wire_type: u8,
    tag_bytes: [u8; 9],
    tag_len: u8,
    tag_false_bytes: [u8; 9],
    tag_false_len: u8,
    tag_true_bytes: [u8; 9],
    tag_true_len: u8,
    skip_if_none: bool,
    pbpy_presence: bool,
    omitempty: bool,
    oneof_siblings: Box<[usize]>,
    kind: FieldPlanKind,
    default_plan: DefaultPlan,
}

impl FieldPlan {
    #[inline(always)]
    fn write_tag_to(&self, dst: &mut Vec<u8>) {
        write_raw_tag(dst, self.tag_bytes, self.tag_len);
    }

    #[inline(always)]
    fn write_bool_tag_to(&self, dst: &mut Vec<u8>, is_true: bool) {
        if is_true {
            write_raw_tag(dst, self.tag_true_bytes, self.tag_true_len);
        } else {
            write_raw_tag(dst, self.tag_false_bytes, self.tag_false_len);
        }
    }

    fn make_default<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyAny>>> {
        match &self.default_plan {
            DefaultPlan::Const(obj) => Ok(Some(obj.bind(py).clone())),
            DefaultPlan::EmptyList => Ok(Some(PyList::empty(py).into_any())),
            DefaultPlan::EmptyDict => Ok(Some(PyDict::new(py).into_any())),
            DefaultPlan::SubMsg(sub) => Ok(Some(sub.get().alloc_default_instance(py)?)),
            DefaultPlan::Factory(fac) => Ok(Some(fac.bind(py).call0()?)),
            DefaultPlan::PbpySkip => Ok(None),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum FastKind {
    Bool = 0,
    Uint32 = 1,
    Uint64 = 2,
    Sint32 = 3,
    Sint64 = 4,
    Enum = 5,
    Fixed32 = 6,
    Sfixed32 = 7,
    Fixed64 = 8,
    Sfixed64 = 9,
    Float32 = 10,
    Float64 = 11,
    String = 12,
    Bytes = 13,
    BytesAsStr = 14,
    SubMsg = 15,
    ArrayScalar = 16,
    ArraySubMsg = 17,
    Map = 18,
}

#[derive(Clone, Copy)]
struct FastDecodeField {
    slot_offset: u16,
    expected_tag: u16,
    tag_mask: u16,
    tag_len: u8,
    kind: FastKind,
    wire_type: u8,
    elem_kind: ScalarKind,
    elem_wt: u8,
    has_enum_cls: bool,
    sub_fast_decode: bool,
    sub_codec: *const CompiledCodec,
    sub_inner: *const CodecInner,
}

// SAFETY: `sub_codec` points to a `CompiledCodec` owned by `CodecInner::fields` and is only
// dereferenced while holding a `Python<'_>` GIL token.
unsafe impl Send for FastDecodeField {}
unsafe impl Sync for FastDecodeField {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum FastEncKind {
    Bool = 0,
    Uint32 = 1,
    Uint64 = 2,
    Sint32 = 3,
    Sint64 = 4,
    Enum = 5,
    Fixed32 = 6,
    Sfixed32 = 7,
    Fixed64 = 8,
    Sfixed64 = 9,
    Float32 = 10,
    Float64 = 11,
    String = 12,
    Bytes = 13,
    BytesAsStr = 14,
    SubMsg = 15,
    ArrayScalar = 16,
    ArraySubMsg = 17,
}

const FEF_SKIP_IF_NONE: u8 = 1 << 0;
const FEF_DEFAULT_CONST: u8 = 1 << 1;
const FEF_DEFAULT_EMPTY_LIST: u8 = 1 << 2;
const FEF_DEFAULT_PBPY_SKIP: u8 = 1 << 3;

#[derive(Clone, Copy)]
struct FastEncodeField {
    sub_inner: *const CodecInner,
    tag_le: u32,
    slot_offset: u16,
    field_idx: u16,
    tag_len: u8,
    kind: FastEncKind,
    elem_kind: ScalarKind,
    elem_wt: u8,
    flags: u8,
}

// SAFETY: `sub_inner` points to a `CodecInner` owned by `CodecInner::fields` and is only
// dereferenced while holding a `Python<'_>` GIL token.
unsafe impl Send for FastEncodeField {}
unsafe impl Sync for FastEncodeField {}

const _: () = assert!(core::mem::size_of::<FastEncodeField>() <= 24);

struct CodecInner {
    // Hot decode + encode cache line (61 bytes):
    tp_alloc_fn: ffi::allocfunc,
    cls_ptr: *mut ffi::PyTypeObject,
    fast_decode_fields: Box<[FastDecodeField]>,
    fast_encode_fields: Box<[FastEncodeField]>,
    all_seen_mask_64: u64,
    fast_scalar_budget: u16,
    fast_slot_decode: bool,
    fast_slot_encode: bool,
    fast_alloc: bool,
    // Secondary / cold metadata:
    fields: Vec<FieldPlan>,
    fast_tag_map: [u8; 256],
    dense_by_num: Vec<u16>,
    field0_wire: Vec<u8>,
    tp_alloc: Option<ffi::allocfunc>,
    empty_str: Py<PyString>,
    has_field_intern: Py<PyString>,
    clear_field_intern: Py<PyString>,
}

// SAFETY: `tp_alloc` is a CPython function pointer only invoked while holding `Python<'_>`.
unsafe impl Send for CodecInner {}
unsafe impl Sync for CodecInner {}

#[pyclass(frozen)]
pub struct CompiledCodec {
    cls: Py<PyType>,
    type_name: String,
    req_fast_alloc: bool,
    pbpy_mode: bool,
    inner: OnceLock<CodecInner>,
    recursive: OnceLock<bool>,
}

fn encode_tag_inline(fnum: u32, wt: u8) -> ([u8; 9], u8) {
    let mut v = Vec::with_capacity(5);
    append_tag(&mut v, fnum, wt);
    let mut arr = [0u8; 9];
    let len = v.len();
    arr[..len].copy_from_slice(&v);
    (arr, len as u8)
}

#[inline]
pub(crate) fn extract_enum_i64(
    py: Python<'_>,
    ptr: *mut ffi::PyObject,
    field_name: &str,
) -> PyResult<i64> {
    // SAFETY: GIL is held (`py`) and `ptr` is a valid non-null `PyObject*`.
    unsafe {
        if ffi::PyBool_Check(ptr) != 0 {
            return Err(encode_err(
                py,
                format!("omnibuf: field {field_name} expected enum/int, got bool"),
            ));
        }
        if ffi::PyLong_Check(ptr) != 0 {
            return extract_i64(py, ptr, field_name);
        }
        let borrowed = Borrowed::from_ptr(py, ptr);
        if let Ok(val_attr) = borrowed.getattr("value")
            && ffi::PyBool_Check(val_attr.as_ptr()) == 0
            && ffi::PyLong_Check(val_attr.as_ptr()) != 0
        {
            return extract_i64(py, val_attr.as_ptr(), field_name);
        }
        Err(encode_err(
            py,
            format!("omnibuf: field {field_name} invalid enum value"),
        ))
    }
}

#[inline]
pub(crate) fn extract_i64(
    py: Python<'_>,
    ptr: *mut ffi::PyObject,
    field_name: &str,
) -> PyResult<i64> {
    // SAFETY: GIL is held (`py`) and `ptr` is a valid non-null `PyObject*`.
    unsafe {
        if ffi::PyLong_CheckExact(ptr) != 0 {
            if let Some(v) = py_long_fast_i64(ptr) {
                return Ok(v);
            }
            let mut overflow: std::os::raw::c_int = 0;
            let v = ffi::PyLong_AsLongLongAndOverflow(ptr, &mut overflow);
            if overflow != 0 {
                return Err(encode_err(
                    py,
                    format!("omnibuf: field {field_name} integer out of range"),
                ));
            }
            return Ok(v);
        }
        if ffi::PyBool_Check(ptr) != 0 {
            return Err(encode_err(
                py,
                format!("omnibuf: field {field_name} expected int, got bool"),
            ));
        }
        if ptr == ffi::Py_None() {
            return Err(encode_err(
                py,
                format!("omnibuf: field {field_name} cannot be None"),
            ));
        }
        let mut overflow: std::os::raw::c_int = 0;
        let v = ffi::PyLong_AsLongLongAndOverflow(ptr, &mut overflow);
        if overflow != 0 {
            return Err(encode_err(
                py,
                format!("omnibuf: field {field_name} integer out of range"),
            ));
        }
        if v == -1 && !ffi::PyErr_Occurred().is_null() {
            let err = PyErr::fetch(py);
            return Err(encode_err(
                py,
                format!("omnibuf: field {field_name} invalid int: {err}"),
            ));
        }
        Ok(v)
    }
}

#[inline]
pub(crate) fn extract_u64(
    py: Python<'_>,
    ptr: *mut ffi::PyObject,
    field_name: &str,
) -> PyResult<u64> {
    // SAFETY: GIL is held (`py`) and `ptr` is a valid non-null `PyObject*`.
    unsafe {
        if ffi::PyLong_CheckExact(ptr) != 0 {
            if let Some(u) = py_long_fast_u64(ptr) {
                return Ok(u);
            }
            let mut overflow: std::os::raw::c_int = 0;
            let v = ffi::PyLong_AsLongLongAndOverflow(ptr, &mut overflow);
            if overflow == 0 {
                if v >= 0 {
                    return Ok(v as u64);
                }
                return Err(encode_err(
                    py,
                    format!("omnibuf: field {field_name} uint64 out of range"),
                ));
            }
            if overflow > 0 {
                let u = ffi::PyLong_AsUnsignedLongLong(ptr);
                if u == u64::MAX && !ffi::PyErr_Occurred().is_null() {
                    ffi::PyErr_Clear();
                    return Err(encode_err(
                        py,
                        format!("omnibuf: field {field_name} uint64 out of range"),
                    ));
                }
                return Ok(u);
            }
            return Err(encode_err(
                py,
                format!("omnibuf: field {field_name} uint64 out of range"),
            ));
        }
        if ffi::PyBool_Check(ptr) != 0 {
            return Err(encode_err(
                py,
                format!("omnibuf: field {field_name} expected int, got bool"),
            ));
        }
        if ptr == ffi::Py_None() {
            return Err(encode_err(
                py,
                format!("omnibuf: field {field_name} cannot be None"),
            ));
        }
        let v = ffi::PyLong_AsUnsignedLongLong(ptr);
        if v == u64::MAX && !ffi::PyErr_Occurred().is_null() {
            ffi::PyErr_Clear();
            return Err(encode_err(
                py,
                format!("omnibuf: field {field_name} uint64 out of range"),
            ));
        }
        Ok(v)
    }
}

#[inline]
pub(crate) fn extract_f64(
    py: Python<'_>,
    ptr: *mut ffi::PyObject,
    field_name: &str,
) -> PyResult<f64> {
    // SAFETY: GIL is held (`py`) and `ptr` is a valid non-null `PyObject*`.
    unsafe {
        if ffi::PyFloat_CheckExact(ptr) != 0 {
            return Ok(ffi::PyFloat_AS_DOUBLE(ptr));
        }
        if ffi::PyBool_Check(ptr) != 0 {
            return Err(encode_err(
                py,
                format!("omnibuf: field {field_name} expected float, got bool"),
            ));
        }
        if ptr == ffi::Py_None() {
            return Err(encode_err(
                py,
                format!("omnibuf: field {field_name} cannot be None"),
            ));
        }
        let v = ffi::PyFloat_AsDouble(ptr);
        if v == -1.0 && !ffi::PyErr_Occurred().is_null() {
            let err = PyErr::fetch(py);
            return Err(encode_err(
                py,
                format!("omnibuf: field {field_name} invalid float: {err}"),
            ));
        }
        Ok(v)
    }
}

#[inline]
pub(crate) fn extract_bool(py: Python<'_>, ptr: *mut ffi::PyObject) -> PyResult<bool> {
    // SAFETY: GIL is held (`py`) and `ptr` is a valid non-null `PyObject*`.
    unsafe {
        if ptr == ffi::Py_True() {
            return Ok(true);
        }
        if ptr == ffi::Py_False() {
            return Ok(false);
        }
        if ptr == ffi::Py_None() {
            return Err(encode_err(py, "omnibuf: bool value cannot be None"));
        }
        Err(encode_err(py, "omnibuf: bool field expected bool"))
    }
}

#[inline]
pub(crate) fn write_scalar_payload(
    py: Python<'_>,
    dst: &mut Vec<u8>,
    kind: ScalarKind,
    ptr: *mut ffi::PyObject,
    field_name: &str,
) -> PyResult<()> {
    match kind {
        ScalarKind::Bool => {
            dst.push(u8::from(extract_bool(py, ptr)?));
        }
        ScalarKind::Uint32 => {
            let v = extract_i64(py, ptr, field_name)?;
            if (v as u64) > u64::from(u32::MAX) {
                return Err(encode_err(
                    py,
                    format!("omnibuf: field {field_name} uint32 {v} out of range"),
                ));
            }
            append_varint(dst, v as u64);
        }
        ScalarKind::Uint64 => {
            let v = extract_u64(py, ptr, field_name)?;
            append_varint(dst, v);
        }
        ScalarKind::Sint32 => {
            let v = extract_i64(py, ptr, field_name)?;
            let Ok(v32) = i32::try_from(v) else {
                return Err(encode_err(
                    py,
                    format!("omnibuf: field {field_name} sint32 {v} out of range"),
                ));
            };
            let zz32 = u64::from(((v32 << 1) ^ (v32 >> 31)) as u32);
            append_varint(dst, zz32);
        }
        ScalarKind::Enum => {
            let v = extract_enum_i64(py, ptr, field_name)?;
            let Ok(v32) = i32::try_from(v) else {
                return Err(encode_err(
                    py,
                    format!("omnibuf: field {field_name} enum {v} out of range"),
                ));
            };
            let zz32 = u64::from(((v32 << 1) ^ (v32 >> 31)) as u32);
            append_varint(dst, zz32);
        }
        ScalarKind::Sint64 => {
            let v = extract_i64(py, ptr, field_name)?;
            append_varint(dst, encode_zigzag(v));
        }
        ScalarKind::Fixed32 => {
            let v = extract_i64(py, ptr, field_name)?;
            let Ok(u) = u32::try_from(v) else {
                return Err(encode_err(
                    py,
                    format!("omnibuf: field {field_name} fixed32 {v} out of range"),
                ));
            };
            dst.extend_from_slice(&u.to_le_bytes());
        }
        ScalarKind::Sfixed32 => {
            let v = extract_i64(py, ptr, field_name)?;
            let Ok(i) = i32::try_from(v) else {
                return Err(encode_err(
                    py,
                    format!("omnibuf: field {field_name} sfixed32 {v} out of range"),
                ));
            };
            dst.extend_from_slice(&i.to_le_bytes());
        }
        ScalarKind::Fixed64 => {
            let v = extract_u64(py, ptr, field_name)?;
            dst.extend_from_slice(&v.to_le_bytes());
        }
        ScalarKind::Sfixed64 => {
            let v = extract_i64(py, ptr, field_name)?;
            dst.extend_from_slice(&v.to_le_bytes());
        }
        ScalarKind::Float32 => {
            let v = extract_f64(py, ptr, field_name)?;
            let f = v as f32;
            if v.is_finite() && !f.is_finite() {
                return Err(encode_err(
                    py,
                    format!("omnibuf: field {field_name} float32 overflow"),
                ));
            }
            dst.extend_from_slice(&f.to_bits().to_le_bytes());
        }
        ScalarKind::Float64 => {
            let v = extract_f64(py, ptr, field_name)?;
            dst.extend_from_slice(&v.to_bits().to_le_bytes());
        }
        // SAFETY: GIL is held (`py`) and `ptr` is a valid `PyObject*`; compact ASCII is read inline and non-ASCII falls back to `PyUnicode_AsUTF8AndSize`.
        ScalarKind::String | ScalarKind::StrAsBytes => unsafe {
            let (utf8_ptr, blen) = if ffi::PyUnicode_CheckExact(ptr) != 0 {
                py_unicode_exact_utf8(py, ptr, field_name)?
            } else {
                py_unicode_as_utf8_slow(py, ptr, field_name)?
            };
            write_raw_bytes_elem(dst, utf8_ptr, blen);
        },
        ScalarKind::Bytes => {
            // SAFETY: GIL is held (`py`) and `ptr` is a valid non-null `PyObject*`.
            let obj = unsafe { Borrowed::from_ptr(py, ptr) };
            let borrowed = LeafBytes::extract(py, &obj)
                .map_err(|err| encode_err(py, format!("omnibuf: field {field_name}: {err}")))?;
            let slice = borrowed.as_slice();
            // SAFETY: `slice` is a valid borrowed byte slice that does not alias `dst`.
            unsafe {
                write_raw_bytes_elem(dst, slice.as_ptr(), slice.len());
            }
        }
        ScalarKind::BytesAsStr => {
            // SAFETY: GIL is held (`py`) and `ptr` is a valid non-null `PyObject*`.
            let obj = unsafe { Borrowed::from_ptr(py, ptr) };
            let borrowed = LeafBytes::extract(py, &obj)
                .map_err(|err| encode_err(py, format!("omnibuf: field {field_name}: {err}")))?;
            let slice = borrowed.as_slice();
            validate_utf8(slice).map_err(|e| encode_err(py, e.to_string()))?;
            // SAFETY: `slice` is a valid borrowed byte slice that does not alias `dst`.
            unsafe {
                write_raw_bytes_elem(dst, slice.as_ptr(), slice.len());
            }
        }
    }
    Ok(())
}

#[inline]
pub(crate) fn read_scalar_payload<'py>(
    py: Python<'py>,
    data: &[u8],
    pos: usize,
    kind: ScalarKind,
    enum_cls: Option<&Py<PyAny>>,
    zc_owner: Option<(&ByteSliceOwner, usize)>,
) -> PyResult<(Bound<'py, PyAny>, usize)> {
    let rem = data
        .get(pos..)
        .ok_or_else(|| decode_err(py, "omnibuf: truncated scalar payload"))?;
    match kind {
        ScalarKind::Bool => {
            let b = *rem
                .first()
                .ok_or_else(|| decode_err(py, "omnibuf: truncated bool element"))?;
            if b > 1 {
                return Err(decode_err(
                    py,
                    format!("omnibuf: invalid bool byte 0x{b:02x}"),
                ));
            }
            Ok((PyBool::new(py, b == 1).to_owned().into_any(), pos + 1))
        }
        ScalarKind::Uint32 => {
            let (v, w) = if let Some(&b0) = rem.first()
                && (b0 & 1) != 0
            {
                (u64::from(b0 >> 1), 1)
            } else {
                decode_varint(rem)
                    .ok_or_else(|| decode_err(py, "omnibuf: invalid uint32 varint"))?
            };
            let u32_val = u64::from(v as u32);
            // SAFETY: GIL is held (`py`); `PyLong_FromUnsignedLongLong` returns a new owned reference or null with an exception set.
            let obj = unsafe {
                Bound::from_owned_ptr_or_err(py, ffi::PyLong_FromUnsignedLongLong(u32_val))?
            };
            Ok((obj, pos + w))
        }
        ScalarKind::Uint64 => {
            let (v, w) = if let Some(&b0) = rem.first()
                && (b0 & 1) != 0
            {
                (u64::from(b0 >> 1), 1)
            } else {
                decode_varint(rem)
                    .ok_or_else(|| decode_err(py, "omnibuf: invalid uint64 varint"))?
            };
            let obj =
                // SAFETY: GIL is held (`py`); `PyLong_FromUnsignedLongLong` returns a new owned reference or null with an exception set.
                unsafe { Bound::from_owned_ptr_or_err(py, ffi::PyLong_FromUnsignedLongLong(v))? };
            Ok((obj, pos + w))
        }
        ScalarKind::Sint32 => {
            let (v, w) = if let Some(&b0) = rem.first()
                && (b0 & 1) != 0
            {
                (u64::from(b0 >> 1), 1)
            } else {
                decode_varint(rem)
                    .ok_or_else(|| decode_err(py, "omnibuf: invalid sint32 varint"))?
            };
            let i32_val = i64::from(decode_zigzag(v) as i32);
            let obj =
                // SAFETY: GIL is held (`py`); `PyLong_FromLongLong` returns a new owned reference or null with an exception set.
                unsafe { Bound::from_owned_ptr_or_err(py, ffi::PyLong_FromLongLong(i32_val))? };
            Ok((obj, pos + w))
        }
        ScalarKind::Enum => {
            let (v, w) = if let Some(&b0) = rem.first()
                && (b0 & 1) != 0
            {
                (u64::from(b0 >> 1), 1)
            } else {
                decode_varint(rem).ok_or_else(|| decode_err(py, "omnibuf: invalid enum varint"))?
            };
            let i32_val = i64::from(decode_zigzag(v) as i32);
            let obj =
                // SAFETY: GIL is held (`py`); `PyLong_FromLongLong` returns a new owned reference or null with an exception set.
                unsafe { Bound::from_owned_ptr_or_err(py, ffi::PyLong_FromLongLong(i32_val))? };
            if let Some(e_cls) = enum_cls {
                let wrapped = match e_cls.bind(py).call1((&obj,)) {
                    Ok(w_obj) => w_obj,
                    Err(err) if err.is_instance_of::<PyValueError>(py) => {
                        // SAFETY: GIL is held (`py`); `PyType_Check` guards casting `e_cls` to `*mut PyTypeObject`.
                        let is_int_enum = unsafe {
                            ffi::PyType_Check(e_cls.as_ptr()) != 0
                                && ffi::PyType_IsSubtype(
                                    e_cls.as_ptr().cast::<ffi::PyTypeObject>(),
                                    std::ptr::addr_of_mut!(ffi::PyLong_Type),
                                ) != 0
                        };
                        if is_int_enum {
                            obj
                        } else {
                            return Err(decode_err(
                                py,
                                format!("omnibuf: invalid enum value {i32_val}: {err}"),
                            ));
                        }
                    }
                    Err(err) => return Err(err),
                };
                Ok((wrapped, pos + w))
            } else {
                Ok((obj, pos + w))
            }
        }
        ScalarKind::Sint64 => {
            let (v, w) = if let Some(&b0) = rem.first()
                && (b0 & 1) != 0
            {
                (u64::from(b0 >> 1), 1)
            } else {
                decode_varint(rem)
                    .ok_or_else(|| decode_err(py, "omnibuf: invalid sint64 varint"))?
            };
            let i64_val = decode_zigzag(v);
            let obj =
                // SAFETY: GIL is held (`py`); `PyLong_FromLongLong` returns a new owned reference or null with an exception set.
                unsafe { Bound::from_owned_ptr_or_err(py, ffi::PyLong_FromLongLong(i64_val))? };
            Ok((obj, pos + w))
        }
        ScalarKind::Fixed32 => {
            let raw: [u8; 4] = rem
                .get(..4)
                .ok_or_else(|| decode_err(py, "omnibuf: truncated fixed32"))?
                .try_into()
                .unwrap();
            let u = u64::from(u32::from_le_bytes(raw));
            let obj =
                // SAFETY: GIL is held (`py`); `PyLong_FromUnsignedLongLong` returns a new owned reference or null with an exception set.
                unsafe { Bound::from_owned_ptr_or_err(py, ffi::PyLong_FromUnsignedLongLong(u))? };
            Ok((obj, pos + 4))
        }
        ScalarKind::Sfixed32 => {
            let raw: [u8; 4] = rem
                .get(..4)
                .ok_or_else(|| decode_err(py, "omnibuf: truncated sfixed32"))?
                .try_into()
                .unwrap();
            let i = i64::from(i32::from_le_bytes(raw));
            // SAFETY: GIL is held (`py`); `PyLong_FromLongLong` returns a new owned reference or null with an exception set.
            let obj = unsafe { Bound::from_owned_ptr_or_err(py, ffi::PyLong_FromLongLong(i))? };
            Ok((obj, pos + 4))
        }
        ScalarKind::Fixed64 => {
            let raw: [u8; 8] = rem
                .get(..8)
                .ok_or_else(|| decode_err(py, "omnibuf: truncated fixed64"))?
                .try_into()
                .unwrap();
            let u = u64::from_le_bytes(raw);
            let obj =
                // SAFETY: GIL is held (`py`); `PyLong_FromUnsignedLongLong` returns a new owned reference or null with an exception set.
                unsafe { Bound::from_owned_ptr_or_err(py, ffi::PyLong_FromUnsignedLongLong(u))? };
            Ok((obj, pos + 8))
        }
        ScalarKind::Sfixed64 => {
            let raw: [u8; 8] = rem
                .get(..8)
                .ok_or_else(|| decode_err(py, "omnibuf: truncated sfixed64"))?
                .try_into()
                .unwrap();
            let i = i64::from_le_bytes(raw);
            // SAFETY: GIL is held (`py`); `PyLong_FromLongLong` returns a new owned reference or null with an exception set.
            let obj = unsafe { Bound::from_owned_ptr_or_err(py, ffi::PyLong_FromLongLong(i))? };
            Ok((obj, pos + 8))
        }
        ScalarKind::Float32 => {
            let raw: [u8; 4] = rem
                .get(..4)
                .ok_or_else(|| decode_err(py, "omnibuf: truncated float32"))?
                .try_into()
                .unwrap();
            let f = f64::from(f32::from_bits(u32::from_le_bytes(raw)));
            Ok((PyFloat::new(py, f).into_any(), pos + 4))
        }
        ScalarKind::Float64 => {
            let raw: [u8; 8] = rem
                .get(..8)
                .ok_or_else(|| decode_err(py, "omnibuf: truncated float64"))?
                .try_into()
                .unwrap();
            let f = f64::from_bits(u64::from_le_bytes(raw));
            Ok((PyFloat::new(py, f).into_any(), pos + 8))
        }
        ScalarKind::String | ScalarKind::StrAsBytes => {
            let (s, next_pos) =
                read_str_slice(data, pos).map_err(|e| decode_err(py, e.to_string()))?;
            // SAFETY: GIL is held (`py`); `s` is validated UTF-8 and valid for `s.len()` bytes.
            let obj = unsafe {
                Bound::from_owned_ptr_or_err(
                    py,
                    ffi::PyUnicode_FromStringAndSize(
                        s.as_ptr().cast::<std::os::raw::c_char>(),
                        s.len() as ffi::Py_ssize_t,
                    ),
                )?
            };
            Ok((obj, next_pos))
        }
        ScalarKind::Bytes => {
            let (b, next_pos) =
                read_len_slice(data, pos, 0).map_err(|e| decode_err(py, e.to_string()))?;
            if let Some((owner, base_offset)) = zc_owner {
                let rel_start = base_offset + (next_pos - b.len());
                let rel_end = base_offset + next_pos;
                let mv = owner.to_readonly_memoryview(py, rel_start, rel_end)?;
                return Ok((mv, next_pos));
            }
            Ok((PyBytes::new(py, b).into_any(), next_pos))
        }
        ScalarKind::BytesAsStr => {
            let (b, next_pos) =
                read_len_slice(data, pos, 0).map_err(|e| decode_err(py, e.to_string()))?;
            validate_utf8(b).map_err(|e| decode_err(py, e.to_string()))?;
            if let Some((owner, base_offset)) = zc_owner {
                let rel_start = base_offset + (next_pos - b.len());
                let rel_end = base_offset + next_pos;
                let mv = owner.to_readonly_memoryview(py, rel_start, rel_end)?;
                return Ok((mv, next_pos));
            }
            Ok((PyBytes::new(py, b).into_any(), next_pos))
        }
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum SortableMapKey {
    Str(String),
    Uint(u64),
    Sint(i64),
    Bool(bool),
}

fn extract_sortable_key(
    py: Python<'_>,
    kind: ScalarKind,
    ptr: *mut ffi::PyObject,
    field_name: &str,
) -> PyResult<SortableMapKey> {
    match kind {
        // SAFETY: GIL is held (`py`) and `ptr` is a valid `PyObject*`; compact ASCII is read inline and non-ASCII falls back to `PyUnicode_AsUTF8AndSize`.
        ScalarKind::String | ScalarKind::StrAsBytes => unsafe {
            let (utf8_ptr, blen) = if ffi::PyUnicode_CheckExact(ptr) != 0
                && let Some(pair) = py_unicode_compact_ascii(ptr)
            {
                pair
            } else {
                let mut size: ffi::Py_ssize_t = 0;
                let p = ffi::PyUnicode_AsUTF8AndSize(ptr, &mut size);
                if p.is_null() {
                    let err = PyErr::fetch(py);
                    return Err(encode_err(py, format!("omnibuf: invalid UTF-8 key: {err}")));
                }
                (p.cast::<u8>(), size as usize)
            };
            let slice = std::slice::from_raw_parts(utf8_ptr, blen);
            Ok(SortableMapKey::Str(
                std::str::from_utf8(slice)
                    .map_err(|e| encode_err(py, e.to_string()))?
                    .to_owned(),
            ))
        },
        ScalarKind::Uint32 | ScalarKind::Fixed32 => {
            let v = extract_i64(py, ptr, field_name)?;
            if !(0..=i64::from(u32::MAX)).contains(&v) {
                return Err(encode_err(py, "omnibuf: map u32 key out of range"));
            }
            Ok(SortableMapKey::Uint(v as u64))
        }
        ScalarKind::Uint64 | ScalarKind::Fixed64 => {
            Ok(SortableMapKey::Uint(extract_u64(py, ptr, field_name)?))
        }
        ScalarKind::Sint32 | ScalarKind::Sfixed32 | ScalarKind::Sint64 | ScalarKind::Sfixed64 => {
            Ok(SortableMapKey::Sint(extract_i64(py, ptr, field_name)?))
        }
        ScalarKind::Enum => Ok(SortableMapKey::Sint(extract_enum_i64(py, ptr, field_name)?)),
        ScalarKind::Bool => Ok(SortableMapKey::Bool(extract_bool(py, ptr)?)),
        _ => Err(encode_err(py, "omnibuf: unsupported map key kind")),
    }
}

impl CompiledCodec {
    #[inline]
    fn inner_plan(&self, py: Python<'_>) -> PyResult<&CodecInner> {
        self.inner.get().ok_or_else(|| {
            encode_err(
                py,
                format!("omnibuf: codec {} not initialized", self.type_name),
            )
        })
    }

    pub fn field0_bytes(&self) -> &[u8] {
        self.inner.get().map_or(&[], |i| i.field0_wire.as_slice())
    }

    pub fn is_recursive(&self) -> bool {
        *self.recursive.get_or_init(|| {
            let mut active = HashSet::new();
            self.detect_cycle(&mut active)
        })
    }

    fn detect_cycle(&self, active: &mut HashSet<usize>) -> bool {
        let addr = std::ptr::from_ref(self) as usize;
        if !active.insert(addr) {
            return true;
        }
        let Some(inner) = self.inner.get() else {
            active.remove(&addr);
            return false;
        };
        for fp in &inner.fields {
            let cyc = match &fp.kind {
                FieldPlanKind::SubMsg { codec } | FieldPlanKind::ArraySubMsg { codec } => {
                    codec.get().detect_cycle(active)
                }
                FieldPlanKind::Map {
                    val_plan: MapValPlan::SubMsg(codec),
                    ..
                } => codec.get().detect_cycle(active),
                _ => false,
            };
            if cyc {
                active.remove(&addr);
                return true;
            }
        }
        active.remove(&addr);
        false
    }

    fn build_static_schema_meta(
        &self,
        py: Python<'_>,
        schema_depth: usize,
        active: &mut HashSet<usize>,
    ) -> PyResult<CoreSchemaMeta> {
        let addr = std::ptr::from_ref(self) as usize;
        let inner = self.inner_plan(py)?;
        let mut meta = CoreSchemaMeta {
            type_name: self.type_name.clone(),
            ..CoreSchemaMeta::default()
        };
        if schema_depth + 1 > MAX_NESTING_DEPTH {
            return Ok(meta);
        }
        for fp in &inner.fields {
            meta.fields.insert(fp.field_num, fp.wire_name.clone());
        }
        if schema_depth + 3 > MAX_NESTING_DEPTH || !active.insert(addr) {
            return Ok(meta);
        }
        for fp in &inner.fields {
            let sub_opt = match &fp.kind {
                FieldPlanKind::SubMsg { codec } | FieldPlanKind::ArraySubMsg { codec } => {
                    Some(codec.get())
                }
                FieldPlanKind::Map {
                    val_plan: MapValPlan::SubMsg(codec),
                    ..
                } => Some(codec.get()),
                _ => None,
            };
            if let Some(sub) = sub_opt {
                let sub_addr = std::ptr::from_ref(sub) as usize;
                if !active.contains(&sub_addr) {
                    let child = sub.build_static_schema_meta(py, schema_depth + 2, active)?;
                    meta.children.insert(fp.field_num, child);
                }
            }
        }
        active.remove(&addr);
        Ok(meta)
    }

    fn build_instance_schema_meta(
        &self,
        py: Python<'_>,
        obj_ptr: *mut ffi::PyObject,
        schema_depth: usize,
    ) -> PyResult<CoreSchemaMeta> {
        let inner = self.inner_plan(py)?;
        let mut meta = CoreSchemaMeta {
            type_name: self.type_name.clone(),
            ..CoreSchemaMeta::default()
        };
        if schema_depth + 1 > MAX_NESTING_DEPTH {
            return Ok(meta);
        }
        for fp in &inner.fields {
            meta.fields.insert(fp.field_num, fp.wire_name.clone());
        }
        if schema_depth + 3 > MAX_NESTING_DEPTH {
            return Ok(meta);
        }
        // SAFETY: GIL is held (`py`) and `obj_ptr` is a valid non-null `PyObject*`.
        let obj_bound = unsafe { Borrowed::from_ptr(py, obj_ptr) };
        for fp in &inner.fields {
            match &fp.kind {
                FieldPlanKind::SubMsg { codec } => {
                    let sub = codec.get();
                    if !sub.is_recursive() {
                        let mut active = HashSet::new();
                        let child =
                            sub.build_static_schema_meta(py, schema_depth + 2, &mut active)?;
                        meta.children.insert(fp.field_num, child);
                        continue;
                    }
                    if fp.pbpy_presence {
                        let has: bool = obj_bound
                            .call_method1(&inner.has_field_intern, (&fp.attr_str,))?
                            .extract()?;
                        if !has {
                            continue;
                        }
                    }
                    let raw_val = fp.access.get(py, obj_ptr)?;
                    if raw_val.is_none()
                        || (fp.omitempty && self.is_value_empty(py, fp, &raw_val, 0)?)
                    {
                        continue;
                    }
                    let child =
                        sub.build_instance_schema_meta(py, raw_val.as_ptr(), schema_depth + 2)?;
                    meta.children.insert(fp.field_num, child);
                }
                FieldPlanKind::ArraySubMsg { codec } => {
                    let sub = codec.get();
                    if !sub.is_recursive() {
                        let mut active = HashSet::new();
                        let child =
                            sub.build_static_schema_meta(py, schema_depth + 2, &mut active)?;
                        meta.children.insert(fp.field_num, child);
                        continue;
                    }
                    let raw_val = fp.access.get(py, obj_ptr)?;
                    if raw_val.is_none() {
                        continue;
                    }
                    let seq = raw_val.cast::<PySequence>().map_err(|_| {
                        encode_err(
                            py,
                            format!("omnibuf: field {} expects a sequence", fp.wire_name),
                        )
                    })?;
                    let n = seq.len()?;
                    let mut merged: Option<CoreSchemaMeta> = None;
                    for i in 0..n {
                        let item = seq.get_item(i)?;
                        if item.is_none() {
                            continue;
                        }
                        let child =
                            sub.build_instance_schema_meta(py, item.as_ptr(), schema_depth + 2)?;
                        if let Some(ref mut m) = merged {
                            m.merge_from(child);
                        } else {
                            merged = Some(child);
                        }
                    }
                    if let Some(m) = merged {
                        meta.children.insert(fp.field_num, m);
                    }
                }
                FieldPlanKind::Map {
                    val_plan: MapValPlan::SubMsg(codec),
                    ..
                } => {
                    let sub = codec.get();
                    if !sub.is_recursive() {
                        let mut active = HashSet::new();
                        let child =
                            sub.build_static_schema_meta(py, schema_depth + 2, &mut active)?;
                        meta.children.insert(fp.field_num, child);
                        continue;
                    }
                    let raw_val = fp.access.get(py, obj_ptr)?;
                    if raw_val.is_none() {
                        continue;
                    }
                    let values_obj = raw_val.call_method0("values")?;
                    let mut merged: Option<CoreSchemaMeta> = None;
                    for v_res in values_obj.try_iter()? {
                        let v = v_res?;
                        if v.is_none() {
                            continue;
                        }
                        let child =
                            sub.build_instance_schema_meta(py, v.as_ptr(), schema_depth + 2)?;
                        if let Some(ref mut m) = merged {
                            m.merge_from(child);
                        } else {
                            merged = Some(child);
                        }
                    }
                    if let Some(m) = merged {
                        meta.children.insert(fp.field_num, m);
                    }
                }
                _ => {}
            }
        }
        Ok(meta)
    }

    #[inline]
    fn write_field0(
        &self,
        py: Python<'_>,
        dst: &mut Vec<u8>,
        obj_ptr: *mut ffi::PyObject,
        inner: &CodecInner,
    ) -> PyResult<()> {
        if self.is_recursive() {
            let meta = self.build_instance_schema_meta(py, obj_ptr, 1)?;
            meta.append_field0(dst)
                .map_err(|e| encode_err(py, e.to_string()))?;
        } else {
            dst.extend_from_slice(&inner.field0_wire);
        }
        Ok(())
    }

    pub fn alloc_default_instance<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        let inner = self.inner_plan(py)?;
        if inner.fast_alloc {
            let inst = self.alloc_raw_slot_instance(py)?;
            let inst_ptr = inst.as_ptr();
            for fp in &inner.fields {
                if let Some(def_val) = fp.make_default(py)? {
                    fp.access.set(py, inst_ptr, def_val.as_ptr())?;
                }
            }
            Ok(inst)
        } else {
            self.cls.bind(py).call0()
        }
    }

    #[inline(always)]
    fn alloc_raw_slot_instance_with<'py>(
        &self,
        py: Python<'py>,
        inner: &CodecInner,
    ) -> PyResult<Bound<'py, PyAny>> {
        // SAFETY: GIL is held (`py`); `self.cls` is a valid `PyTypeObject` whose `tp_alloc` returns a new owned reference or null with an exception set.
        unsafe {
            let cls_ptr = self.cls.as_ptr().cast::<ffi::PyTypeObject>();
            if let Some(alloc_fn) = inner.tp_alloc {
                let raw_inst = alloc_fn(cls_ptr, 0);
                return Bound::from_owned_ptr_or_err(py, raw_inst);
            }
            let Some(new_fn) = (*cls_ptr).tp_new else {
                return self.cls.bind(py).call0();
            };
            let empty_args = PyTuple::empty(py);
            let raw_inst = new_fn(cls_ptr, empty_args.as_ptr(), std::ptr::null_mut());
            Bound::from_owned_ptr_or_err(py, raw_inst)
        }
    }

    #[inline]
    fn alloc_raw_slot_instance<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        if let Some(inner) = self.inner.get() {
            return self.alloc_raw_slot_instance_with(py, inner);
        }
        // SAFETY: GIL is held (`py`); `self.cls` is a valid `PyTypeObject` whose `tp_new` returns a new owned reference or null with an exception set.
        unsafe {
            let cls_ptr = self.cls.as_ptr().cast::<ffi::PyTypeObject>();
            let Some(new_fn) = (*cls_ptr).tp_new else {
                return self.cls.bind(py).call0();
            };
            let empty_args = PyTuple::empty(py);
            let raw_inst = new_fn(cls_ptr, empty_args.as_ptr(), std::ptr::null_mut());
            Bound::from_owned_ptr_or_err(py, raw_inst)
        }
    }

    fn is_value_empty(
        &self,
        py: Python<'_>,
        fp: &FieldPlan,
        val: &Bound<'_, PyAny>,
        depth: usize,
    ) -> PyResult<bool> {
        if depth > MAX_NESTING_DEPTH {
            return Err(encode_err(
                py,
                format!("omnibuf: nesting depth {depth} exceeds limit {MAX_NESTING_DEPTH}"),
            ));
        }
        if val.is_none() {
            return Ok(true);
        }
        let ptr = val.as_ptr();
        match &fp.kind {
            FieldPlanKind::Scalar { kind, .. } => match kind {
                ScalarKind::Bool => Ok(!extract_bool(py, ptr)?),
                ScalarKind::Uint32
                | ScalarKind::Sint32
                | ScalarKind::Sint64
                | ScalarKind::Fixed32
                | ScalarKind::Sfixed32
                | ScalarKind::Sfixed64 => Ok(extract_i64(py, ptr, &fp.wire_name)? == 0),
                ScalarKind::Enum => Ok(extract_enum_i64(py, ptr, &fp.wire_name)? == 0),
                ScalarKind::Uint64 | ScalarKind::Fixed64 => {
                    Ok(extract_u64(py, ptr, &fp.wire_name)? == 0)
                }
                ScalarKind::Float32 => {
                    Ok((extract_f64(py, ptr, &fp.wire_name)? as f32).to_bits() == 0)
                }
                ScalarKind::Float64 => Ok(extract_f64(py, ptr, &fp.wire_name)?.to_bits() == 0),
                ScalarKind::String
                | ScalarKind::StrAsBytes
                | ScalarKind::Bytes
                | ScalarKind::BytesAsStr => Ok(val.len()? == 0),
            },
            FieldPlanKind::ArrayScalar { .. }
            | FieldPlanKind::ArraySubMsg { .. }
            | FieldPlanKind::Map { .. } => Ok(val.len()? == 0),
            FieldPlanKind::SubMsg { codec } => {
                if depth + 1 > MAX_NESTING_DEPTH {
                    return Err(encode_err(
                        py,
                        format!(
                            "omnibuf: nesting depth {} exceeds limit {MAX_NESTING_DEPTH}",
                            depth + 1
                        ),
                    ));
                }
                let sub = codec.get();
                let sub_inner = sub.inner_plan(py)?;
                for sub_fp in &sub_inner.fields {
                    let child_val = sub_fp.access.get(py, ptr)?;
                    if !sub.is_value_empty(py, sub_fp, &child_val, depth + 1)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
        }
    }

    pub fn encode_single_field(
        &self,
        py: Python<'_>,
        enc: &mut Encoder,
        fnum: u32,
        val: &Bound<'_, PyAny>,
        deterministic: bool,
    ) -> PyResult<()> {
        let inner = self.inner_plan(py)?;
        let idx = lookup_field_index(inner, fnum).ok_or_else(|| {
            encode_err(
                py,
                format!("omnibuf: unknown field #{fnum} on {}", self.type_name),
            )
        })?;
        let fp = &inner.fields[idx];
        if val.is_none() {
            if fp.skip_if_none || matches!(fp.kind, FieldPlanKind::SubMsg { .. }) {
                return Ok(());
            }
            return Err(encode_err(
                py,
                format!("omnibuf: field {} cannot be None", fp.wire_name),
            ));
        }
        self.encode_field_value(py, enc, fp, val, deterministic, 0)
    }

    #[inline]
    unsafe fn marshal_fast_rev_or_fallback<'py>(
        &self,
        py: Python<'py>,
        inner: &CodecInner,
        msg_ptr: *mut ffi::PyObject,
        deterministic: bool,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let mut stack_buf = [core::mem::MaybeUninit::<u8>::uninit(); REV_STACK_CAP];
        // SAFETY: `stack_buf` remains live on this stack frame for the entire lifetime of `rev`.
        let mut rev = unsafe { RevBuf::new_on_stack(&mut stack_buf) };
        // SAFETY: GIL is held (`py`) and `inner.fast_slot_encode` is true.
        match unsafe { encode_fast_slots_rev(py, &mut rev, inner, msg_ptr, 0) } {
            FAST_ENC_OK => Ok(PyBytes::new(py, rev.as_slice())),
            FAST_ENC_FALLBACK => {
                drop(rev);
                self.marshal_raw_impl(py, msg_ptr, deterministic, false, false)
            }
            _ => Err(PyErr::fetch(py)),
        }
    }

    #[inline]
    fn encode_exact_scalar_tagged(
        py: Python<'_>,
        dst: &mut Vec<u8>,
        fp: &FieldPlan,
        kind: ScalarKind,
        val_ptr: *mut ffi::PyObject,
    ) -> Option<PyResult<()>> {
        // SAFETY: Caller holds the GIL (`py`) and `val_ptr` is a valid `PyObject*`; CPython exact-type checks guard all fast-path reads.
        unsafe {
            match kind {
                ScalarKind::Bool => {
                    if val_ptr == ffi::Py_True() {
                        fp.write_bool_tag_to(dst, true);
                        return Some(Ok(()));
                    }
                    if val_ptr == ffi::Py_False() {
                        fp.write_bool_tag_to(dst, false);
                        return Some(Ok(()));
                    }
                    None
                }
                ScalarKind::Uint32 => {
                    if ffi::PyLong_CheckExact(val_ptr) != 0 {
                        if let Some(u) = py_long_fast_u64(val_ptr) {
                            if u <= u64::from(u32::MAX) {
                                write_raw_tagged_varint(dst, fp.tag_bytes, fp.tag_len, u);
                                return Some(Ok(()));
                            }
                            return Some(Err(encode_err(
                                py,
                                format!("omnibuf: field {} uint32 out of range", fp.wire_name),
                            )));
                        }
                        let mut overflow: std::os::raw::c_int = 0;
                        let v = ffi::PyLong_AsLongLongAndOverflow(val_ptr, &mut overflow);
                        if overflow == 0 && (v as u64) <= u64::from(u32::MAX) {
                            write_raw_tagged_varint(dst, fp.tag_bytes, fp.tag_len, v as u64);
                            return Some(Ok(()));
                        }
                        return Some(Err(encode_err(
                            py,
                            format!("omnibuf: field {} uint32 out of range", fp.wire_name),
                        )));
                    }
                    None
                }
                ScalarKind::Uint64 => {
                    if ffi::PyLong_CheckExact(val_ptr) != 0 {
                        return Some(extract_u64(py, val_ptr, &fp.wire_name).map(|u| {
                            write_raw_tagged_varint(dst, fp.tag_bytes, fp.tag_len, u);
                        }));
                    }
                    None
                }
                ScalarKind::Sint32 | ScalarKind::Enum => {
                    if ffi::PyLong_CheckExact(val_ptr) != 0 {
                        let v = match extract_i64(py, val_ptr, &fp.wire_name) {
                            Ok(v) => v,
                            Err(e) => return Some(Err(e)),
                        };
                        if let Ok(v32) = i32::try_from(v) {
                            let zz32 = u64::from(((v32 << 1) ^ (v32 >> 31)) as u32);
                            write_raw_tagged_varint(dst, fp.tag_bytes, fp.tag_len, zz32);
                            return Some(Ok(()));
                        }
                        return Some(Err(encode_err(
                            py,
                            format!("omnibuf: field {} 32-bit signed out of range", fp.wire_name),
                        )));
                    }
                    None
                }
                ScalarKind::Sint64 => {
                    if ffi::PyLong_CheckExact(val_ptr) != 0 {
                        return Some(extract_i64(py, val_ptr, &fp.wire_name).map(|v| {
                            write_raw_tagged_varint(
                                dst,
                                fp.tag_bytes,
                                fp.tag_len,
                                encode_zigzag(v),
                            );
                        }));
                    }
                    None
                }
                ScalarKind::Fixed32 => {
                    if ffi::PyLong_CheckExact(val_ptr) != 0 {
                        let v = match extract_i64(py, val_ptr, &fp.wire_name) {
                            Ok(v) => v,
                            Err(e) => return Some(Err(e)),
                        };
                        if let Ok(u) = u32::try_from(v) {
                            write_raw_tagged_fixed4(dst, fp.tag_bytes, fp.tag_len, u.to_le_bytes());
                            return Some(Ok(()));
                        }
                        return Some(Err(encode_err(
                            py,
                            format!("omnibuf: field {} fixed32 out of range", fp.wire_name),
                        )));
                    }
                    None
                }
                ScalarKind::Sfixed32 => {
                    if ffi::PyLong_CheckExact(val_ptr) != 0 {
                        let v = match extract_i64(py, val_ptr, &fp.wire_name) {
                            Ok(v) => v,
                            Err(e) => return Some(Err(e)),
                        };
                        if let Ok(i) = i32::try_from(v) {
                            write_raw_tagged_fixed4(dst, fp.tag_bytes, fp.tag_len, i.to_le_bytes());
                            return Some(Ok(()));
                        }
                        return Some(Err(encode_err(
                            py,
                            format!("omnibuf: field {} sfixed32 out of range", fp.wire_name),
                        )));
                    }
                    None
                }
                ScalarKind::Fixed64 => {
                    if ffi::PyLong_CheckExact(val_ptr) != 0 {
                        return Some(extract_u64(py, val_ptr, &fp.wire_name).map(|u| {
                            write_raw_tagged_fixed8(dst, fp.tag_bytes, fp.tag_len, u.to_le_bytes());
                        }));
                    }
                    None
                }
                ScalarKind::Sfixed64 => {
                    if ffi::PyLong_CheckExact(val_ptr) != 0 {
                        return Some(extract_i64(py, val_ptr, &fp.wire_name).map(|v| {
                            write_raw_tagged_fixed8(dst, fp.tag_bytes, fp.tag_len, v.to_le_bytes());
                        }));
                    }
                    None
                }
                ScalarKind::Float32 => {
                    if ffi::PyFloat_CheckExact(val_ptr) != 0 {
                        let v = ffi::PyFloat_AS_DOUBLE(val_ptr);
                        let f = v as f32;
                        if v.is_finite() && !f.is_finite() {
                            return Some(Err(encode_err(
                                py,
                                format!("omnibuf: field {} float32 overflow", fp.wire_name),
                            )));
                        }
                        write_raw_tagged_fixed4(
                            dst,
                            fp.tag_bytes,
                            fp.tag_len,
                            f.to_bits().to_le_bytes(),
                        );
                        return Some(Ok(()));
                    }
                    None
                }
                ScalarKind::Float64 => {
                    if ffi::PyFloat_CheckExact(val_ptr) != 0 {
                        let v = ffi::PyFloat_AS_DOUBLE(val_ptr);
                        write_raw_tagged_fixed8(
                            dst,
                            fp.tag_bytes,
                            fp.tag_len,
                            v.to_bits().to_le_bytes(),
                        );
                        return Some(Ok(()));
                    }
                    None
                }
                ScalarKind::String | ScalarKind::StrAsBytes => {
                    if ffi::PyUnicode_CheckExact(val_ptr) != 0 {
                        let (utf8_ptr, blen) =
                            match py_unicode_exact_utf8(py, val_ptr, &fp.wire_name) {
                                Ok(pair) => pair,
                                Err(e) => return Some(Err(e)),
                            };
                        write_raw_tagged_bytes(dst, fp.tag_bytes, fp.tag_len, utf8_ptr, blen);
                        return Some(Ok(()));
                    }
                    None
                }
                ScalarKind::Bytes => {
                    if ffi::PyBytes_CheckExact(val_ptr) != 0 {
                        let len = ffi::PyBytes_Size(val_ptr) as usize;
                        let src = if len == 0 {
                            std::ptr::NonNull::<u8>::dangling().as_ptr()
                        } else {
                            ffi::PyBytes_AS_STRING(val_ptr).cast::<u8>()
                        };
                        write_raw_tagged_bytes(dst, fp.tag_bytes, fp.tag_len, src, len);
                        return Some(Ok(()));
                    }
                    None
                }
                ScalarKind::BytesAsStr => {
                    if ffi::PyBytes_CheckExact(val_ptr) != 0 {
                        let len = ffi::PyBytes_Size(val_ptr) as usize;
                        let slice = if len == 0 {
                            &[]
                        } else {
                            std::slice::from_raw_parts(
                                ffi::PyBytes_AS_STRING(val_ptr).cast::<u8>(),
                                len,
                            )
                        };
                        if let Err(e) = validate_utf8(slice) {
                            return Some(Err(encode_err(py, e.to_string())));
                        }
                        write_raw_tagged_bytes(
                            dst,
                            fp.tag_bytes,
                            fp.tag_len,
                            slice.as_ptr(),
                            slice.len(),
                        );
                        return Some(Ok(()));
                    }
                    None
                }
            }
        }
    }

    #[inline]
    fn encode_list_scalar_fast(
        py: Python<'_>,
        enc: &mut Encoder,
        fp: &FieldPlan,
        elem_kind: ScalarKind,
        elem_wt: u8,
        list_ptr: *mut ffi::PyObject,
    ) -> PyResult<()> {
        fp.write_tag_to(enc.buf_mut());
        let buf = enc.buf_mut();
        let len_pos = buf.len();
        let use_len4;
        // SAFETY: Caller holds the GIL (`py`) and verified `PyList_CheckExact(list_ptr)`; elements are read via exact-type checks or snapshotted before Python callbacks.
        unsafe {
            let n = ffi::PyList_GET_SIZE(list_ptr) as usize;
            use_len4 = 2usize
                .saturating_add(n.saturating_mul(scalar_elem_min_wire_bytes(elem_kind)))
                > 16_383;
            buf.reserve(14);
            let cur = buf.len();
            let p = buf.as_mut_ptr().add(cur);
            if use_len4 {
                core::ptr::write_unaligned(p.cast::<u32>(), 0u32);
                *p.add(4) = elem_wt;
                let vn = put_varint_inline(p.add(5), n as u64);
                buf.set_len(cur + 5 + vn);
            } else {
                *p = 0;
                *p.add(1) = 0;
                *p.add(2) = elem_wt;
                let vn = put_varint_inline(p.add(3), n as u64);
                buf.set_len(cur + 3 + vn);
            }

            match elem_kind {
                ScalarKind::String | ScalarKind::StrAsBytes => {
                    for i in 0..n {
                        let item_ptr = ffi::PyList_GET_ITEM(list_ptr, i as ffi::Py_ssize_t);
                        if ffi::PyUnicode_CheckExact(item_ptr) != 0 {
                            let (utf8_ptr, blen) =
                                py_unicode_exact_utf8(py, item_ptr, &fp.wire_name)?;
                            write_raw_bytes_elem(buf, utf8_ptr, blen);
                        } else {
                            let mut tail: Vec<Bound<'_, PyAny>> = Vec::with_capacity(n - i);
                            for j in i..n {
                                let jp = ffi::PyList_GET_ITEM(list_ptr, j as ffi::Py_ssize_t);
                                tail.push(Borrowed::from_ptr(py, jp).to_owned());
                            }
                            for item in &tail {
                                write_scalar_payload(
                                    py,
                                    buf,
                                    elem_kind,
                                    item.as_ptr(),
                                    &fp.wire_name,
                                )?;
                            }
                            break;
                        }
                    }
                }
                ScalarKind::Uint32 => {
                    for i in 0..n {
                        let item_ptr = ffi::PyList_GET_ITEM(list_ptr, i as ffi::Py_ssize_t);
                        if ffi::PyLong_CheckExact(item_ptr) != 0 {
                            let u = if let Some(v) = py_long_fast_u64(item_ptr) {
                                v
                            } else {
                                extract_u64(py, item_ptr, &fp.wire_name)?
                            };
                            if u <= u64::from(u32::MAX) {
                                append_varint(buf, u);
                            } else {
                                return Err(encode_err(
                                    py,
                                    format!("omnibuf: field {} uint32 out of range", fp.wire_name),
                                ));
                            }
                        } else {
                            let mut tail: Vec<Bound<'_, PyAny>> = Vec::with_capacity(n - i);
                            for j in i..n {
                                let jp = ffi::PyList_GET_ITEM(list_ptr, j as ffi::Py_ssize_t);
                                tail.push(Borrowed::from_ptr(py, jp).to_owned());
                            }
                            for item in &tail {
                                write_scalar_payload(
                                    py,
                                    buf,
                                    elem_kind,
                                    item.as_ptr(),
                                    &fp.wire_name,
                                )?;
                            }
                            break;
                        }
                    }
                }
                _ => {
                    for i in 0..n {
                        let item_ptr = ffi::PyList_GET_ITEM(list_ptr, i as ffi::Py_ssize_t);
                        if is_exact_primitive(elem_kind, item_ptr) {
                            write_scalar_payload(py, buf, elem_kind, item_ptr, &fp.wire_name)?;
                        } else {
                            let mut tail: Vec<Bound<'_, PyAny>> = Vec::with_capacity(n - i);
                            for j in i..n {
                                let jp = ffi::PyList_GET_ITEM(list_ptr, j as ffi::Py_ssize_t);
                                tail.push(Borrowed::from_ptr(py, jp).to_owned());
                            }
                            for item in &tail {
                                write_scalar_payload(
                                    py,
                                    buf,
                                    elem_kind,
                                    item.as_ptr(),
                                    &fp.wire_name,
                                )?;
                            }
                            break;
                        }
                    }
                }
            }
        }
        if use_len4 {
            backpatch_container_len4(enc.buf_mut(), len_pos);
        } else {
            backpatch_container_len(enc.buf_mut(), len_pos);
        }
        Ok(())
    }

    #[inline]
    fn encode_list_submsg_fast(
        py: Python<'_>,
        enc: &mut Encoder,
        fp: &FieldPlan,
        sub: &CompiledCodec,
        list_ptr: *mut ffi::PyObject,
        deterministic: bool,
        depth: usize,
    ) -> PyResult<()> {
        if depth + 1 > MAX_NESTING_DEPTH {
            return Err(encode_err(
                py,
                format!(
                    "omnibuf: array nesting depth {} exceeds limit {MAX_NESTING_DEPTH}",
                    depth + 1
                ),
            ));
        }
        fp.write_tag_to(enc.buf_mut());
        let len_pos = enc.buf_mut().len();
        let use_len4;
        // SAFETY: Caller holds the GIL (`py`) and verified `PyList_CheckExact(list_ptr)`; sub-message pointers are snapshotted before any Python callbacks.
        unsafe {
            let n = ffi::PyList_GET_SIZE(list_ptr) as usize;
            use_len4 = 2usize.saturating_add(n) > 16_383;
            {
                let buf = enc.buf_mut();
                buf.reserve(14);
                let cur = buf.len();
                let p = buf.as_mut_ptr().add(cur);
                if use_len4 {
                    core::ptr::write_unaligned(p.cast::<u32>(), 0u32);
                    *p.add(4) = WIRE_SUB_MSG;
                    let vn = put_varint_inline(p.add(5), n as u64);
                    buf.set_len(cur + 5 + vn);
                } else {
                    *p = 0;
                    *p.add(1) = 0;
                    *p.add(2) = WIRE_SUB_MSG;
                    let vn = put_varint_inline(p.add(3), n as u64);
                    buf.set_len(cur + 3 + vn);
                }
            }

            if HAS_GIL {
                let sub_inner = sub.inner_plan(py)?;
                if sub_inner.fast_slot_encode {
                    let mut stack_buf = [core::mem::MaybeUninit::<u8>::uninit(); REV_STACK_CAP];
                    let mut idx = 0usize;
                    while idx < n {
                        let item_ptr = ffi::PyList_GET_ITEM(list_ptr, idx as ffi::Py_ssize_t);
                        let mut rev = RevBuf::new_on_stack(&mut stack_buf);
                        match encode_fast_slots_rev(py, &mut rev, sub_inner, item_ptr, depth + 2) {
                            FAST_ENC_OK => {
                                let sub_slice = rev.as_slice();
                                let sub_len = sub_slice.len();
                                let dst = enc.buf_mut();
                                dst.reserve(sub_len + 9);
                                let c = dst.len();
                                let p = dst.as_mut_ptr().add(c);
                                let lw = put_container_len_fwd(p, sub_len);
                                if sub_len > 0 {
                                    copy_bytes_fast(sub_slice.as_ptr(), p.add(lw), sub_len);
                                }
                                dst.set_len(c + lw + sub_len);
                                idx += 1;
                            }
                            FAST_ENC_FALLBACK => {
                                drop(rev);
                                let mut tail: Vec<Bound<'_, PyAny>> = Vec::with_capacity(n - idx);
                                for j in idx..n {
                                    let jp = ffi::PyList_GET_ITEM(list_ptr, j as ffi::Py_ssize_t);
                                    tail.push(Borrowed::from_ptr(py, jp).to_owned());
                                }
                                for item in &tail {
                                    if item.is_none() {
                                        return Err(encode_err(
                                            py,
                                            format!(
                                                "omnibuf: list elements in {} cannot be None",
                                                fp.wire_name
                                            ),
                                        ));
                                    }
                                    let lp = enc.buf_mut().len();
                                    enc.buf_mut().extend_from_slice(&[0, 0]);
                                    sub.encode_msg_into(
                                        py,
                                        enc,
                                        item.as_ptr(),
                                        deterministic,
                                        depth + 2,
                                    )?;
                                    backpatch_container_len(enc.buf_mut(), lp);
                                }
                                break;
                            }
                            _ => return Err(PyErr::fetch(py)),
                        }
                    }
                } else {
                    let mut items: Vec<Bound<'_, PyAny>> = Vec::with_capacity(n);
                    for i in 0..n {
                        let item_ptr = ffi::PyList_GET_ITEM(list_ptr, i as ffi::Py_ssize_t);
                        items.push(Borrowed::from_ptr(py, item_ptr).to_owned());
                    }
                    for item in &items {
                        if item.is_none() {
                            return Err(encode_err(
                                py,
                                format!(
                                    "omnibuf: list elements in {} cannot be None",
                                    fp.wire_name
                                ),
                            ));
                        }
                        let elem_len_pos = enc.buf_mut().len();
                        enc.buf_mut().extend_from_slice(&[0, 0]);
                        sub.encode_msg_into(py, enc, item.as_ptr(), deterministic, depth + 2)?;
                        backpatch_container_len(enc.buf_mut(), elem_len_pos);
                    }
                }
            } else {
                let mut items: Vec<Bound<'_, PyAny>> = Vec::with_capacity(n);
                for i in 0..n {
                    let item_ptr = ffi::PyList_GET_ITEM(list_ptr, i as ffi::Py_ssize_t);
                    items.push(Borrowed::from_ptr(py, item_ptr).to_owned());
                }
                for item in &items {
                    if item.is_none() {
                        return Err(encode_err(
                            py,
                            format!("omnibuf: list elements in {} cannot be None", fp.wire_name),
                        ));
                    }
                    let elem_len_pos = enc.buf_mut().len();
                    enc.buf_mut().extend_from_slice(&[0, 0]);
                    sub.encode_msg_into(py, enc, item.as_ptr(), deterministic, depth + 2)?;
                    backpatch_container_len(enc.buf_mut(), elem_len_pos);
                }
            }
        }
        if use_len4 {
            backpatch_container_len4(enc.buf_mut(), len_pos);
        } else {
            backpatch_container_len(enc.buf_mut(), len_pos);
        }
        Ok(())
    }

    #[inline]
    fn encode_field_value(
        &self,
        py: Python<'_>,
        enc: &mut Encoder,
        fp: &FieldPlan,
        val: &Bound<'_, PyAny>,
        deterministic: bool,
        depth: usize,
    ) -> PyResult<()> {
        let ptr = val.as_ptr();
        match &fp.kind {
            FieldPlanKind::Scalar { kind, .. } => {
                if let Some(res) =
                    Self::encode_exact_scalar_tagged(py, enc.buf_mut(), fp, *kind, ptr)
                {
                    return res;
                }
                if *kind == ScalarKind::Bool {
                    let b = extract_bool(py, ptr)?;
                    fp.write_bool_tag_to(enc.buf_mut(), b);
                    Ok(())
                } else {
                    fp.write_tag_to(enc.buf_mut());
                    write_scalar_payload(py, enc.buf_mut(), *kind, ptr, &fp.wire_name)
                }
            }
            FieldPlanKind::SubMsg { codec } => {
                if depth + 1 > MAX_NESTING_DEPTH {
                    return Err(encode_err(
                        py,
                        format!(
                            "omnibuf: nesting depth {} exceeds limit {MAX_NESTING_DEPTH}",
                            depth + 1
                        ),
                    ));
                }
                fp.write_tag_to(enc.buf_mut());
                let len_pos = enc.buf_mut().len();
                enc.buf_mut().extend_from_slice(&[0, 0]);
                if !val.is_none() {
                    codec
                        .get()
                        .encode_msg_into(py, enc, ptr, deterministic, depth + 1)?;
                }
                backpatch_container_len(enc.buf_mut(), len_pos);
                Ok(())
            }
            FieldPlanKind::ArrayScalar {
                elem_kind, elem_wt, ..
            } => {
                if depth + 1 > MAX_NESTING_DEPTH {
                    return Err(encode_err(
                        py,
                        format!(
                            "omnibuf: array nesting depth {} exceeds limit {MAX_NESTING_DEPTH}",
                            depth + 1
                        ),
                    ));
                }
                // SAFETY: GIL is held (`py`) and `ptr` is a valid non-null `PyObject*`.
                if unsafe { ffi::PyList_CheckExact(ptr) != 0 } {
                    return Self::encode_list_scalar_fast(py, enc, fp, *elem_kind, *elem_wt, ptr);
                }
                let seq = val.cast::<PySequence>().map_err(|_| {
                    encode_err(
                        py,
                        format!("omnibuf: field {} expects a sequence", fp.wire_name),
                    )
                })?;
                let n = seq.len()?;
                let mut items: Vec<Bound<'_, PyAny>> = Vec::with_capacity(n.min(4096));
                for i in 0..n {
                    if (i & 0xFFF) == 0xFFF {
                        py.check_signals()?;
                    }
                    if items.len() == items.capacity() {
                        items.try_reserve(1).map_err(|_| {
                            encode_err(
                                py,
                                format!(
                                    "omnibuf: field {} sequence allocation failed",
                                    fp.wire_name
                                ),
                            )
                        })?;
                    }
                    items.push(seq.get_item(i)?);
                }
                let use_len4 = 2usize.saturating_add(
                    items
                        .len()
                        .saturating_mul(scalar_elem_min_wire_bytes(*elem_kind)),
                ) > 16_383;
                fp.write_tag_to(enc.buf_mut());
                let buf = enc.buf_mut();
                let len_pos = buf.len();
                if use_len4 {
                    buf.extend_from_slice(&[0, 0, 0, 0, *elem_wt]);
                } else {
                    buf.extend_from_slice(&[0, 0, *elem_wt]);
                }
                append_varint(buf, items.len() as u64);
                for item in &items {
                    write_scalar_payload(py, buf, *elem_kind, item.as_ptr(), &fp.wire_name)?;
                }
                if use_len4 {
                    backpatch_container_len4(enc.buf_mut(), len_pos);
                } else {
                    backpatch_container_len(enc.buf_mut(), len_pos);
                }
                Ok(())
            }
            FieldPlanKind::ArraySubMsg { codec } => {
                if depth + 1 > MAX_NESTING_DEPTH {
                    return Err(encode_err(
                        py,
                        format!(
                            "omnibuf: array nesting depth {} exceeds limit {MAX_NESTING_DEPTH}",
                            depth + 1
                        ),
                    ));
                }
                let sub = codec.get();
                // SAFETY: GIL is held (`py`) and `ptr` is a valid non-null `PyObject*`.
                if unsafe { ffi::PyList_CheckExact(ptr) != 0 } {
                    return Self::encode_list_submsg_fast(
                        py,
                        enc,
                        fp,
                        sub,
                        ptr,
                        deterministic,
                        depth,
                    );
                }
                let seq = val.cast::<PySequence>().map_err(|_| {
                    encode_err(
                        py,
                        format!("omnibuf: field {} expects a sequence", fp.wire_name),
                    )
                })?;
                let n = seq.len()?;
                let mut items: Vec<Bound<'_, PyAny>> = Vec::with_capacity(n.min(4096));
                for i in 0..n {
                    if (i & 0xFFF) == 0xFFF {
                        py.check_signals()?;
                    }
                    if items.len() == items.capacity() {
                        items.try_reserve(1).map_err(|_| {
                            encode_err(
                                py,
                                format!(
                                    "omnibuf: field {} sequence allocation failed",
                                    fp.wire_name
                                ),
                            )
                        })?;
                    }
                    items.push(seq.get_item(i)?);
                }
                let use_len4 = 2usize.saturating_add(items.len()) > 16_383;
                fp.write_tag_to(enc.buf_mut());
                let len_pos = enc.buf_mut().len();
                if use_len4 {
                    enc.buf_mut().extend_from_slice(&[0, 0, 0, 0, WIRE_SUB_MSG]);
                } else {
                    enc.buf_mut().extend_from_slice(&[0, 0, WIRE_SUB_MSG]);
                }
                append_varint(enc.buf_mut(), items.len() as u64);
                for item in &items {
                    if item.is_none() {
                        return Err(encode_err(
                            py,
                            format!("omnibuf: list elements in {} cannot be None", fp.wire_name),
                        ));
                    }
                    let elem_len_pos = enc.buf_mut().len();
                    enc.buf_mut().extend_from_slice(&[0, 0]);
                    sub.encode_msg_into(py, enc, item.as_ptr(), deterministic, depth + 2)?;
                    backpatch_container_len(enc.buf_mut(), elem_len_pos);
                }
                if use_len4 {
                    backpatch_container_len4(enc.buf_mut(), len_pos);
                } else {
                    backpatch_container_len(enc.buf_mut(), len_pos);
                }
                Ok(())
            }
            FieldPlanKind::Map {
                key_kind,
                key_wt,
                val_wt,
                val_plan,
            } => {
                if depth + 1 > MAX_NESTING_DEPTH {
                    return Err(encode_err(
                        py,
                        format!(
                            "omnibuf: map nesting depth {} exceeds limit {MAX_NESTING_DEPTH}",
                            depth + 1
                        ),
                    ));
                }
                let val_min = match val_plan {
                    MapValPlan::Scalar { kind: vk, .. } => scalar_elem_min_wire_bytes(*vk),
                    MapValPlan::SubMsg(_) => 1,
                };
                let entry_min = scalar_elem_min_wire_bytes(*key_kind) + val_min;
                // SAFETY: GIL is held (`py`) and `ptr` is a valid non-null `PyObject*`; `PyDict_Next` is guarded by `PyDict_CheckExact` and snapshots entries before callbacks.
                unsafe {
                    if ffi::PyDict_CheckExact(ptr) != 0 {
                        let count = ffi::PyDict_Size(ptr) as usize;
                        let use_len4 =
                            3usize.saturating_add(count.saturating_mul(entry_min)) > 16_383;
                        fp.write_tag_to(enc.buf_mut());
                        let len_pos = enc.buf_mut().len();
                        if use_len4 {
                            enc.buf_mut()
                                .extend_from_slice(&[0, 0, 0, 0, *key_wt, *val_wt]);
                        } else {
                            enc.buf_mut().extend_from_slice(&[0, 0, *key_wt, *val_wt]);
                        }
                        let fast_scalar_vk = match val_plan {
                            MapValPlan::Scalar { kind: vk, .. } => {
                                let mut ppos: ffi::Py_ssize_t = 0;
                                let mut k_ptr: *mut ffi::PyObject = std::ptr::null_mut();
                                let mut v_ptr: *mut ffi::PyObject = std::ptr::null_mut();
                                let mut ok = true;
                                while ffi::PyDict_Next(ptr, &mut ppos, &mut k_ptr, &mut v_ptr) != 0
                                {
                                    if !is_exact_primitive(*key_kind, k_ptr)
                                        || !is_exact_primitive(*vk, v_ptr)
                                    {
                                        ok = false;
                                        break;
                                    }
                                }
                                ok.then_some(*vk)
                            }
                            MapValPlan::SubMsg(_) => None,
                        };

                        if let Some(vk) = fast_scalar_vk {
                            append_varint(enc.buf_mut(), count as u64);
                            if deterministic && count > 1 {
                                let mut entries: Vec<(
                                    SortableMapKey,
                                    *mut ffi::PyObject,
                                    *mut ffi::PyObject,
                                )> = Vec::with_capacity(count);
                                let mut ppos: ffi::Py_ssize_t = 0;
                                let mut k_ptr: *mut ffi::PyObject = std::ptr::null_mut();
                                let mut v_ptr: *mut ffi::PyObject = std::ptr::null_mut();
                                while ffi::PyDict_Next(ptr, &mut ppos, &mut k_ptr, &mut v_ptr) != 0
                                {
                                    let sk =
                                        extract_sortable_key(py, *key_kind, k_ptr, &fp.wire_name)?;
                                    entries.push((sk, k_ptr, v_ptr));
                                }
                                entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
                                for (_, kp, vp) in entries {
                                    write_scalar_payload(
                                        py,
                                        enc.buf_mut(),
                                        *key_kind,
                                        kp,
                                        &fp.wire_name,
                                    )?;
                                    write_scalar_payload(py, enc.buf_mut(), vk, vp, &fp.wire_name)?;
                                }
                            } else {
                                let mut ppos: ffi::Py_ssize_t = 0;
                                let mut k_ptr: *mut ffi::PyObject = std::ptr::null_mut();
                                let mut v_ptr: *mut ffi::PyObject = std::ptr::null_mut();
                                while ffi::PyDict_Next(ptr, &mut ppos, &mut k_ptr, &mut v_ptr) != 0
                                {
                                    write_scalar_payload(
                                        py,
                                        enc.buf_mut(),
                                        *key_kind,
                                        k_ptr,
                                        &fp.wire_name,
                                    )?;
                                    write_scalar_payload(
                                        py,
                                        enc.buf_mut(),
                                        vk,
                                        v_ptr,
                                        &fp.wire_name,
                                    )?;
                                }
                            }
                        } else {
                            let mut raw_pairs: Vec<(Bound<'_, PyAny>, Bound<'_, PyAny>)> =
                                Vec::with_capacity(count);
                            let mut ppos: ffi::Py_ssize_t = 0;
                            let mut k_ptr: *mut ffi::PyObject = std::ptr::null_mut();
                            let mut v_ptr: *mut ffi::PyObject = std::ptr::null_mut();
                            while ffi::PyDict_Next(ptr, &mut ppos, &mut k_ptr, &mut v_ptr) != 0 {
                                raw_pairs.push((
                                    Borrowed::from_ptr(py, k_ptr).to_owned(),
                                    Borrowed::from_ptr(py, v_ptr).to_owned(),
                                ));
                            }
                            self.write_snapshot_map_entries(
                                py,
                                enc,
                                MapEncodeSpec {
                                    fp,
                                    key_kind: *key_kind,
                                    val_plan,
                                },
                                raw_pairs,
                                deterministic,
                                depth,
                            )?;
                        }
                        if use_len4 {
                            backpatch_container_len4(enc.buf_mut(), len_pos);
                        } else {
                            backpatch_container_len(enc.buf_mut(), len_pos);
                        }
                    } else {
                        let keys_obj = val.call_method0("keys")?;
                        let mut key_vec: Vec<Bound<'_, PyAny>> = Vec::new();
                        for k_res in keys_obj.try_iter()? {
                            key_vec.push(k_res?);
                        }
                        let mut raw_pairs: Vec<(Bound<'_, PyAny>, Bound<'_, PyAny>)> =
                            Vec::with_capacity(key_vec.len());
                        for k in key_vec {
                            let v = val.get_item(&k)?;
                            raw_pairs.push((k, v));
                        }
                        let use_len4 = 3usize
                            .saturating_add(raw_pairs.len().saturating_mul(entry_min))
                            > 16_383;
                        fp.write_tag_to(enc.buf_mut());
                        let len_pos = enc.buf_mut().len();
                        if use_len4 {
                            enc.buf_mut()
                                .extend_from_slice(&[0, 0, 0, 0, *key_wt, *val_wt]);
                        } else {
                            enc.buf_mut().extend_from_slice(&[0, 0, *key_wt, *val_wt]);
                        }
                        self.write_snapshot_map_entries(
                            py,
                            enc,
                            MapEncodeSpec {
                                fp,
                                key_kind: *key_kind,
                                val_plan,
                            },
                            raw_pairs,
                            deterministic,
                            depth,
                        )?;
                        if use_len4 {
                            backpatch_container_len4(enc.buf_mut(), len_pos);
                        } else {
                            backpatch_container_len(enc.buf_mut(), len_pos);
                        }
                    }
                }
                Ok(())
            }
        }
    }

    fn write_snapshot_map_entries(
        &self,
        py: Python<'_>,
        enc: &mut Encoder,
        spec: MapEncodeSpec<'_>,
        raw_pairs: Vec<(Bound<'_, PyAny>, Bound<'_, PyAny>)>,
        deterministic: bool,
        depth: usize,
    ) -> PyResult<()> {
        let MapEncodeSpec {
            fp,
            key_kind,
            val_plan,
        } = spec;
        let n_entries = raw_pairs.len();
        let ordered_pairs: Vec<(Bound<'_, PyAny>, Bound<'_, PyAny>)> =
            if deterministic && n_entries > 1 {
                let mut keyed: Vec<(SortableMapKey, Bound<'_, PyAny>, Bound<'_, PyAny>)> =
                    Vec::with_capacity(n_entries);
                for (k, v) in raw_pairs {
                    let sk = extract_sortable_key(py, key_kind, k.as_ptr(), &fp.wire_name)?;
                    keyed.push((sk, k, v));
                }
                keyed.sort_unstable_by(|a, b| a.0.cmp(&b.0));
                keyed.into_iter().map(|(_, k, v)| (k, v)).collect()
            } else {
                raw_pairs
            };

        append_varint(enc.buf_mut(), ordered_pairs.len() as u64);
        for (k, v) in &ordered_pairs {
            write_scalar_payload(py, enc.buf_mut(), key_kind, k.as_ptr(), &fp.wire_name)?;
            match val_plan {
                MapValPlan::Scalar { kind: vk, .. } => {
                    write_scalar_payload(py, enc.buf_mut(), *vk, v.as_ptr(), &fp.wire_name)?;
                }
                MapValPlan::SubMsg(sub_c) => {
                    if v.is_none() {
                        return Err(encode_err(
                            py,
                            format!("omnibuf: map values in {} cannot be None", fp.wire_name),
                        ));
                    }
                    enc.begin_container();
                    sub_c
                        .get()
                        .encode_msg_into(py, enc, v.as_ptr(), deterministic, depth + 2)?;
                    enc.end_container();
                }
            }
        }
        Ok(())
    }

    pub(crate) fn encode_msg_into(
        &self,
        py: Python<'_>,
        enc: &mut Encoder,
        obj_ptr: *mut ffi::PyObject,
        deterministic: bool,
        depth: usize,
    ) -> PyResult<()> {
        self.encode_msg_into_impl(py, enc, obj_ptr, deterministic, depth, true)
    }

    fn encode_msg_into_impl(
        &self,
        py: Python<'_>,
        enc: &mut Encoder,
        obj_ptr: *mut ffi::PyObject,
        deterministic: bool,
        depth: usize,
        allow_fast: bool,
    ) -> PyResult<()> {
        if depth > MAX_NESTING_DEPTH {
            return Err(encode_err(
                py,
                format!("omnibuf: nesting depth {depth} exceeds limit {MAX_NESTING_DEPTH}"),
            ));
        }
        let inner = self.inner_plan(py)?;
        if allow_fast && inner.fast_slot_encode {
            let mut stack_buf = [core::mem::MaybeUninit::<u8>::uninit(); REV_STACK_CAP];
            // SAFETY: `stack_buf` stays alive on this stack frame for the lifetime of `rev`; GIL is held and `inner.fast_slot_encode` guarantees `HAS_GIL`.
            let mut rev = unsafe { RevBuf::new_on_stack(&mut stack_buf) };
            match unsafe { encode_fast_slots_rev(py, &mut rev, inner, obj_ptr, depth) } {
                FAST_ENC_OK => {
                    enc.buf_mut().extend_from_slice(rev.as_slice());
                    return Ok(());
                }
                FAST_ENC_FALLBACK => {}
                _ => return Err(PyErr::fetch(py)),
            }
        }
        // SAFETY: GIL is held (`py`) and `obj_ptr` is a valid non-null `PyObject*`.
        let obj_bound = unsafe { Borrowed::from_ptr(py, obj_ptr) };

        for fp in &inner.fields {
            if fp.pbpy_presence {
                let has: bool = obj_bound
                    .call_method1(&inner.has_field_intern, (&fp.attr_str,))?
                    .extract()?;
                if !has {
                    continue;
                }
            }

            let raw_val = fp.access.get(py, obj_ptr)?;
            let val = if raw_val.is_none() {
                if fp.skip_if_none {
                    continue;
                }
                match fp.make_default(py)? {
                    Some(def_v) => def_v,
                    None => continue,
                }
            } else {
                if !self.pbpy_mode && !fp.oneof_siblings.is_empty() {
                    for &sib_idx in &fp.oneof_siblings {
                        if sib_idx > fp.index {
                            let sib_val = inner.fields[sib_idx].access.get(py, obj_ptr)?;
                            if !sib_val.is_none() {
                                return Err(encode_err(
                                    py,
                                    format!(
                                        "omnibuf: multiple fields set in oneof ({} and {})",
                                        fp.wire_name, inner.fields[sib_idx].wire_name
                                    ),
                                ));
                            }
                        }
                    }
                }
                raw_val
            };

            if fp.omitempty && self.is_value_empty(py, fp, &val, depth)? {
                continue;
            }

            self.encode_field_value(py, enc, fp, &val, deterministic, depth)?;
        }
        Ok(())
    }

    pub fn decode_slice<'py>(
        &self,
        py: Python<'py>,
        data: &[u8],
        out: Option<&Bound<'py, PyAny>>,
        depth: usize,
        merge: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let mut budget = DecodeBudget::default_budget();
        self.decode_slice_budget(
            py,
            data,
            DecodeSliceOpts {
                out,
                depth,
                merge,
                zc_owner: None,
            },
            &mut budget,
        )
    }

    #[cold]
    #[inline(never)]
    fn decode_fast_slot_missing_defaults(
        &self,
        py: Python<'_>,
        inner: &CodecInner,
        dst_ptr: *mut ffi::PyObject,
        seen_64: u64,
    ) -> PyResult<()> {
        for fp in &inner.fields {
            if (seen_64 & (1u64 << fp.index)) == 0
                && let Some(def_val) = fp.make_default(py)?
            {
                // SAFETY: GIL is held (`py`); `dst_ptr` is a fresh instance of `self.cls`, `fp.slot_offset` is verified, and the slot is currently null.
                unsafe {
                    let slot = dst_ptr
                        .byte_add(fp.slot_offset)
                        .cast::<*mut ffi::PyObject>();
                    *slot = def_val.into_ptr();
                }
            }
        }
        Ok(())
    }

    #[cold]
    #[inline(never)]
    fn decode_fast_slot_cold_field(
        &self,
        py: Python<'_>,
        target: FastSlotTarget<'_>,
        field: FastFieldRef<'_>,
        cursor: SliceCursor<'_>,
        depth: usize,
        budget: &mut DecodeBudget,
    ) -> PyResult<usize> {
        let FastSlotTarget { inner, dst_ptr } = target;
        let FastFieldRef {
            idx: f_idx,
            fdf,
            already_seen,
        } = field;
        let SliceCursor { data, pos } = cursor;
        // SAFETY: `f_idx` is a valid index into `inner.fast_decode_fields`, which has the same length as `inner.fields`.
        let fp = unsafe { inner.fields.get_unchecked(f_idx) };
        // SAFETY: `dst_ptr` is a valid instance of `self.cls` and `fdf.slot_offset` is a verified `PyMemberDef` offset.
        let slot = unsafe {
            dst_ptr
                .byte_add(usize::from(fdf.slot_offset))
                .cast::<*mut ffi::PyObject>()
        };
        match fdf.kind {
            FastKind::Enum => {
                let enum_cls = match &fp.kind {
                    FieldPlanKind::Scalar { enum_cls, .. } => enum_cls.as_ref(),
                    _ => None,
                };
                let (val_obj, next_pos) =
                    read_scalar_payload(py, data, pos, ScalarKind::Enum, enum_cls, None)?;
                // SAFETY: GIL is held (`py`); `slot` is a verified slot on `dst_ptr` and `rv` is a new owned reference.
                unsafe {
                    let rv = val_obj.into_ptr();
                    if !already_seen {
                        *slot = rv;
                    } else {
                        let old = *slot;
                        *slot = rv;
                        ffi::Py_XDECREF(old);
                    }
                }
                Ok(next_pos)
            }
            FastKind::SubMsg => {
                let (sub_slice, next_pos) =
                    read_len_slice_fast(data, pos, 0).map_err(|m| decode_err(py, m))?;
                // SAFETY: `fdf.sub_codec` points to a `CompiledCodec` kept alive by `inner.fields`.
                let sub_c = unsafe { &*fdf.sub_codec };
                let cur_sub = fp.access.get_optional(py, dst_ptr)?;
                let sub_merge = cur_sub.is_some();
                let decoded_sub = sub_c.decode_slice_budget(
                    py,
                    sub_slice,
                    DecodeSliceOpts {
                        out: cur_sub.as_ref(),
                        depth: depth + 1,
                        merge: sub_merge,
                        zc_owner: None,
                    },
                    budget,
                )?;
                if cur_sub.is_none() {
                    // SAFETY: GIL is held (`py`); `slot` is a verified slot on `dst_ptr` and `rv` is a new owned reference.
                    unsafe {
                        let rv = decoded_sub.into_ptr();
                        let old = *slot;
                        *slot = rv;
                        ffi::Py_XDECREF(old);
                    }
                }
                Ok(next_pos)
            }
            FastKind::ArrayScalar => {
                if depth + 1 > MAX_NESTING_DEPTH {
                    return Err(decode_err(
                        py,
                        format!(
                            "omnibuf: array nesting depth {} exceeds {MAX_NESTING_DEPTH}",
                            depth + 1
                        ),
                    ));
                }
                let (arr_body, next_pos) =
                    read_len_slice_fast(data, pos, 2).map_err(|m| decode_err(py, m))?;
                let (ewt, count, mut p) = parse_array_header_fast(arr_body).ok_or_else(|| {
                    decode_err(
                        py,
                        format!("omnibuf: invalid array header on field {}", fp.wire_name),
                    )
                })?;
                if ewt != fdf.elem_wt {
                    return Err(decode_err(
                        py,
                        format!(
                            "omnibuf: invalid array element wire type on field {}",
                            fp.wire_name
                        ),
                    ));
                }
                budget.consume(py, count)?;
                let enum_cls = match &fp.kind {
                    FieldPlanKind::ArrayScalar { enum_cls, .. } => enum_cls.as_ref(),
                    _ => None,
                };
                let cur_opt = fp.access.get_optional(py, dst_ptr)?;
                let list = match cur_opt {
                    Some(existing) if existing.is_instance_of::<PyList>() => existing,
                    _ => {
                        let fresh = PyList::empty(py).into_any();
                        fp.access.set(py, dst_ptr, fresh.as_ptr())?;
                        fresh
                    }
                };
                for i in 0..count {
                    if (i & 0xFFF) == 0xFFF {
                        py.check_signals()?;
                    }
                    let (item, next_p) =
                        read_scalar_payload(py, arr_body, p, fdf.elem_kind, enum_cls, None)?;
                    p = next_p;
                    // SAFETY: GIL is held (`py`); `list` is a valid `PyList` and `item` is a valid `PyObject`.
                    unsafe {
                        if ffi::PyList_Append(list.as_ptr(), item.as_ptr()) != 0 {
                            return Err(PyErr::fetch(py));
                        }
                    }
                }
                if p != arr_body.len() {
                    return Err(decode_err(
                        py,
                        format!("omnibuf: trailing array bytes on field {}", fp.wire_name),
                    ));
                }
                Ok(next_pos)
            }
            FastKind::ArraySubMsg => {
                if depth + 1 > MAX_NESTING_DEPTH {
                    return Err(decode_err(
                        py,
                        format!(
                            "omnibuf: array nesting depth {} exceeds {MAX_NESTING_DEPTH}",
                            depth + 1
                        ),
                    ));
                }
                let (arr_body, next_pos) =
                    read_len_slice_fast(data, pos, 2).map_err(|m| decode_err(py, m))?;
                let (ewt, count, mut p) = parse_array_header_fast(arr_body).ok_or_else(|| {
                    decode_err(
                        py,
                        format!(
                            "omnibuf: invalid submsg array header on field {}",
                            fp.wire_name
                        ),
                    )
                })?;
                if ewt != WIRE_SUB_MSG {
                    return Err(decode_err(
                        py,
                        format!(
                            "omnibuf: invalid submsg array header on field {}",
                            fp.wire_name
                        ),
                    ));
                }
                budget.consume(py, count)?;
                // SAFETY: `fdf.sub_codec` points to a `CompiledCodec` kept alive by `inner.fields`.
                let sub_c = unsafe { &*fdf.sub_codec };
                let cur_opt = fp.access.get_optional(py, dst_ptr)?;
                let list = match cur_opt {
                    Some(existing) if existing.is_instance_of::<PyList>() => existing,
                    _ => {
                        let fresh = PyList::empty(py).into_any();
                        fp.access.set(py, dst_ptr, fresh.as_ptr())?;
                        fresh
                    }
                };
                for i in 0..count {
                    if (i & 0xFFF) == 0xFFF {
                        py.check_signals()?;
                    }
                    let (elem_slice, next_p) =
                        read_len_slice_fast(arr_body, p, 0).map_err(|m| decode_err(py, m))?;
                    p = next_p;
                    let elem_obj = sub_c.decode_slice_budget(
                        py,
                        elem_slice,
                        DecodeSliceOpts::fresh(depth + 2),
                        budget,
                    )?;
                    // SAFETY: GIL is held (`py`); `list` is a valid `PyList` and `elem_obj` is a valid `PyObject`.
                    unsafe {
                        if ffi::PyList_Append(list.as_ptr(), elem_obj.as_ptr()) != 0 {
                            return Err(PyErr::fetch(py));
                        }
                    }
                }
                if p != arr_body.len() {
                    return Err(decode_err(
                        py,
                        format!(
                            "omnibuf: trailing submsg array bytes on field {}",
                            fp.wire_name
                        ),
                    ));
                }
                Ok(next_pos)
            }
            FastKind::Map => {
                let FieldPlanKind::Map {
                    key_kind,
                    key_wt,
                    val_wt,
                    val_plan,
                } = &fp.kind
                else {
                    unreachable!()
                };
                if depth + 1 > MAX_NESTING_DEPTH {
                    return Err(decode_err(
                        py,
                        format!(
                            "omnibuf: map nesting depth {} exceeds {MAX_NESTING_DEPTH}",
                            depth + 1
                        ),
                    ));
                }
                let (map_body, next_pos) =
                    read_len_slice_fast(data, pos, 3).map_err(|m| decode_err(py, m))?;
                let (kwt, vwt, count, mut p) = parse_map_header(map_body).ok_or_else(|| {
                    decode_err(
                        py,
                        format!("omnibuf: invalid map header on field {}", fp.wire_name),
                    )
                })?;
                if kwt != *key_wt || vwt != *val_wt {
                    return Err(decode_err(
                        py,
                        format!("omnibuf: invalid map header on field {}", fp.wire_name),
                    ));
                }
                budget.consume(py, count)?;
                let dict_any = if !already_seen {
                    // SAFETY: GIL is held (`py`); `PyDict_New` returns a new owned reference or null with an exception set.
                    let d = unsafe { Bound::from_owned_ptr_or_err(py, ffi::PyDict_New())? };
                    // SAFETY: GIL is held (`py`); `slot` is an uninitialized verified slot on `dst_ptr` and `Py_INCREF` transfers an owned reference.
                    unsafe {
                        let d_ptr = d.as_ptr();
                        ffi::Py_INCREF(d_ptr);
                        *slot = d_ptr;
                    }
                    d
                } else {
                    match fp.access.get_optional(py, dst_ptr)? {
                        Some(existing) if existing.is_instance_of::<PyDict>() => existing,
                        _ => {
                            let d = PyDict::new(py).into_any();
                            fp.access.set(py, dst_ptr, d.as_ptr())?;
                            d
                        }
                    }
                };
                for i in 0..count {
                    if (i & 0xFFF) == 0xFFF {
                        py.check_signals()?;
                    }
                    let (k_obj, after_k) =
                        read_scalar_payload(py, map_body, p, *key_kind, None, None)?;
                    let (v_obj, after_v) = match val_plan {
                        MapValPlan::Scalar {
                            kind: vk,
                            enum_cls: ve,
                        } => read_scalar_payload(py, map_body, after_k, *vk, ve.as_ref(), None)?,
                        MapValPlan::SubMsg(sub_c) => {
                            let (v_slice, vp) = read_len_slice_fast(map_body, after_k, 0)
                                .map_err(|m| decode_err(py, m))?;
                            let msg_v = sub_c.get().decode_slice_budget(
                                py,
                                v_slice,
                                DecodeSliceOpts::fresh(depth + 2),
                                budget,
                            )?;
                            (msg_v, vp)
                        }
                    };
                    p = after_v;
                    // SAFETY: GIL is held (`py`); `dict_any`, `k_obj`, and `v_obj` are valid `PyObject`s.
                    unsafe {
                        if ffi::PyDict_SetItem(dict_any.as_ptr(), k_obj.as_ptr(), v_obj.as_ptr())
                            != 0
                        {
                            return Err(PyErr::fetch(py));
                        }
                    }
                }
                if p != map_body.len() {
                    return Err(decode_err(
                        py,
                        format!("omnibuf: trailing map bytes on field {}", fp.wire_name),
                    ));
                }
                Ok(next_pos)
            }
            _ => unreachable!(),
        }
    }

    #[cold]
    #[inline(never)]
    unsafe fn decode_fast_slot_unknown_or_field0(
        &self,
        py: Python<'_>,
        data_base: *const u8,
        cur: *const u8,
        end: *const u8,
        tag: u64,
        depth: usize,
    ) -> PyResult<*const u8> {
        let fnum = (tag >> 4) as u32;
        let wt = (tag & 0x0F) as u8;
        // SAFETY: Caller guarantees `data_base <= cur <= end` within one byte slice.
        let data = unsafe {
            std::slice::from_raw_parts(data_base, (end as usize).wrapping_sub(data_base as usize))
        };
        let pos = (cur as usize).wrapping_sub(data_base as usize);
        if fnum == 0 {
            if wt != WIRE_SUB_MSG {
                return Err(decode_err(
                    py,
                    format!("omnibuf: Field #0 requires WireSubMsg (12), got {wt}"),
                ));
            }
            let next_pos =
                validate_field0_slice(data, pos, depth).map_err(|m| decode_err(py, m))?;
            // SAFETY: `next_pos <= data.len()`, so `data_base.add(next_pos) <= end` stays within the slice.
            return Ok(unsafe { data_base.add(next_pos) });
        }
        let next_pos = validate_unknown_value(py, data, pos, wt, depth)?;
        // SAFETY: `next_pos <= data.len()`, so `data_base.add(next_pos) <= end` stays within the slice.
        Ok(unsafe { data_base.add(next_pos) })
    }

    #[cold]
    #[inline(never)]
    unsafe fn decode_fast_slot_slow_tag_val(
        &self,
        py: Python<'_>,
        inner: &CodecInner,
        ptrs: WirePtrs,
        tag: u64,
        depth: usize,
    ) -> PyResult<Result<(usize, u8), *const u8>> {
        let WirePtrs {
            base: data_base,
            cur,
            end,
        } = ptrs;
        if (tag >> 4) > omnibuf_core::wire::MAX_FIELD_NUMBER {
            return Err(decode_err(
                py,
                "omnibuf: field number exceeds maximum 29-bit limit",
            ));
        }
        let fnum = (tag >> 4) as u32;
        let wt = (tag & 0x0F) as u8;
        if fnum == 0 {
            // SAFETY: Caller guarantees `data_base <= cur <= end` within one byte slice.
            let next_cur = unsafe {
                self.decode_fast_slot_unknown_or_field0(py, data_base, cur, end, tag, depth)?
            };
            return Ok(Err(next_cur));
        }
        let Some(idx) = lookup_field_index(inner, fnum) else {
            // SAFETY: Caller guarantees `data_base <= cur <= end` within one byte slice.
            let next_cur = unsafe {
                self.decode_fast_slot_unknown_or_field0(py, data_base, cur, end, tag, depth)?
            };
            return Ok(Err(next_cur));
        };
        // SAFETY: `idx` was returned by `lookup_field_index(inner, fnum)`, so `idx < inner.fast_decode_fields.len()`.
        let fdf_chk = unsafe { inner.fast_decode_fields.get_unchecked(idx) };
        let wt_ok = if fdf_chk.kind == FastKind::Bool {
            wt == WIRE_BOOL_FALSE || wt == WIRE_BOOL_TRUE
        } else {
            fdf_chk.wire_type == wt
        };
        if !wt_ok {
            // SAFETY: Caller guarantees `data_base <= cur <= end` within one byte slice.
            let next_cur = unsafe {
                self.decode_fast_slot_unknown_or_field0(py, data_base, cur, end, tag, depth)?
            };
            return Ok(Err(next_cur));
        }
        Ok(Ok((idx, wt)))
    }

    #[cold]
    #[inline(never)]
    unsafe fn decode_fast_slot_slow_tag(
        &self,
        py: Python<'_>,
        inner: &CodecInner,
        data_base: *const u8,
        mut cur: *const u8,
        end: *const u8,
        depth: usize,
    ) -> PyResult<Result<(usize, u8, *const u8), *const u8>> {
        // SAFETY: Caller guarantees `data_base <= cur <= end` within one byte slice.
        let Some(tag) = (unsafe { decode_varint_ptr(&mut cur, end) }) else {
            let pos = (cur as usize).wrapping_sub(data_base as usize);
            return Err(decode_err(
                py,
                format!("omnibuf: invalid or truncated tag at byte {pos}"),
            ));
        };
        // SAFETY: Caller guarantees `data_base <= cur <= end` within one byte slice.
        match unsafe {
            self.decode_fast_slot_slow_tag_val(
                py,
                inner,
                WirePtrs {
                    base: data_base,
                    cur,
                    end,
                },
                tag,
                depth,
            )?
        } {
            Ok((idx, wt)) => Ok(Ok((idx, wt, cur))),
            Err(next_cur) => Ok(Err(next_cur)),
        }
    }

    #[cold]
    #[inline(never)]
    unsafe fn decode_fast_array_scalar_other<const CHECK_SIGNALS: bool>(
        py: Python<'_>,
        field: FastArrayField<'_>,
        lp: *mut ffi::PyObject,
        arr_body: &[u8],
        mut p: usize,
        count: usize,
    ) -> PyResult<usize> {
        let FastArrayField { inner, f_idx, fdf } = field;
        let arr_len = arr_body.len();
        // SAFETY: Caller holds the GIL (`py`), `lp` is a fresh `PyList` of length `count`, and bounds are checked before every read.
        unsafe {
            match fdf.elem_kind {
                ScalarKind::Bool => {
                    if arr_len - p != count {
                        return Err(decode_err(py, "omnibuf: invalid bool array byte length"));
                    }
                    for i in 0..count {
                        if CHECK_SIGNALS && (i & 0xFFF) == 0xFFF {
                            py.check_signals()?;
                        }
                        let b = *arr_body.get_unchecked(p + i);
                        if b > 1 {
                            return Err(decode_err(
                                py,
                                format!("omnibuf: invalid bool byte 0x{b:02x}"),
                            ));
                        }
                        let bp = if b == 1 {
                            ffi::Py_True()
                        } else {
                            ffi::Py_False()
                        };
                        ffi::Py_INCREF(bp);
                        ffi::PyList_SET_ITEM(lp, i as ffi::Py_ssize_t, bp);
                    }
                    p += count;
                }
                ScalarKind::Float32 => {
                    if Some(arr_len - p) != count.checked_mul(4) {
                        return Err(decode_err(py, "omnibuf: truncated float32 array"));
                    }
                    for i in 0..count {
                        if CHECK_SIGNALS && (i & 0xFFF) == 0xFFF {
                            py.check_signals()?;
                        }
                        let bits = u32::from_le(core::ptr::read_unaligned(
                            arr_body.as_ptr().add(p).cast::<u32>(),
                        ));
                        p += 4;
                        let item_ptr = ffi::PyFloat_FromDouble(f64::from(f32::from_bits(bits)));
                        if item_ptr.is_null() {
                            return Err(PyErr::fetch(py));
                        }
                        ffi::PyList_SET_ITEM(lp, i as ffi::Py_ssize_t, item_ptr);
                    }
                }
                ScalarKind::Float64 => {
                    if Some(arr_len - p) != count.checked_mul(8) {
                        return Err(decode_err(py, "omnibuf: truncated float64 array"));
                    }
                    for i in 0..count {
                        if CHECK_SIGNALS && (i & 0xFFF) == 0xFFF {
                            py.check_signals()?;
                        }
                        let bits = u64::from_le(core::ptr::read_unaligned(
                            arr_body.as_ptr().add(p).cast::<u64>(),
                        ));
                        p += 8;
                        let item_ptr = ffi::PyFloat_FromDouble(f64::from_bits(bits));
                        if item_ptr.is_null() {
                            return Err(PyErr::fetch(py));
                        }
                        ffi::PyList_SET_ITEM(lp, i as ffi::Py_ssize_t, item_ptr);
                    }
                }
                ScalarKind::Fixed32 => {
                    if Some(arr_len - p) != count.checked_mul(4) {
                        return Err(decode_err(py, "omnibuf: truncated fixed32 array"));
                    }
                    for i in 0..count {
                        if CHECK_SIGNALS && (i & 0xFFF) == 0xFFF {
                            py.check_signals()?;
                        }
                        let u = u32::from_le(core::ptr::read_unaligned(
                            arr_body.as_ptr().add(p).cast::<u32>(),
                        ));
                        p += 4;
                        let item_ptr = py_long_from_u32_raw(u);
                        if item_ptr.is_null() {
                            return Err(PyErr::fetch(py));
                        }
                        ffi::PyList_SET_ITEM(lp, i as ffi::Py_ssize_t, item_ptr);
                    }
                }
                ScalarKind::Sfixed32 => {
                    if Some(arr_len - p) != count.checked_mul(4) {
                        return Err(decode_err(py, "omnibuf: truncated sfixed32 array"));
                    }
                    for i in 0..count {
                        if CHECK_SIGNALS && (i & 0xFFF) == 0xFFF {
                            py.check_signals()?;
                        }
                        let v = i32::from_le(core::ptr::read_unaligned(
                            arr_body.as_ptr().add(p).cast::<i32>(),
                        ));
                        p += 4;
                        let item_ptr = py_long_from_i32_raw(v);
                        if item_ptr.is_null() {
                            return Err(PyErr::fetch(py));
                        }
                        ffi::PyList_SET_ITEM(lp, i as ffi::Py_ssize_t, item_ptr);
                    }
                }
                ScalarKind::Fixed64 => {
                    if Some(arr_len - p) != count.checked_mul(8) {
                        return Err(decode_err(py, "omnibuf: truncated fixed64 array"));
                    }
                    for i in 0..count {
                        if CHECK_SIGNALS && (i & 0xFFF) == 0xFFF {
                            py.check_signals()?;
                        }
                        let u = u64::from_le(core::ptr::read_unaligned(
                            arr_body.as_ptr().add(p).cast::<u64>(),
                        ));
                        p += 8;
                        let item_ptr = py_long_from_u64_raw(u);
                        if item_ptr.is_null() {
                            return Err(PyErr::fetch(py));
                        }
                        ffi::PyList_SET_ITEM(lp, i as ffi::Py_ssize_t, item_ptr);
                    }
                }
                ScalarKind::Sfixed64 => {
                    if Some(arr_len - p) != count.checked_mul(8) {
                        return Err(decode_err(py, "omnibuf: truncated sfixed64 array"));
                    }
                    for i in 0..count {
                        if CHECK_SIGNALS && (i & 0xFFF) == 0xFFF {
                            py.check_signals()?;
                        }
                        let v = i64::from_le(core::ptr::read_unaligned(
                            arr_body.as_ptr().add(p).cast::<i64>(),
                        ));
                        p += 8;
                        let item_ptr = py_long_from_i64_raw(v);
                        if item_ptr.is_null() {
                            return Err(PyErr::fetch(py));
                        }
                        ffi::PyList_SET_ITEM(lp, i as ffi::Py_ssize_t, item_ptr);
                    }
                }
                _ => {
                    let fp = inner.fields.get_unchecked(f_idx);
                    let enum_cls = match &fp.kind {
                        FieldPlanKind::ArrayScalar { enum_cls, .. } => enum_cls.as_ref(),
                        _ => None,
                    };
                    for i in 0..count {
                        if CHECK_SIGNALS && (i & 0xFFF) == 0xFFF {
                            py.check_signals()?;
                        }
                        let (item, next_p) =
                            read_scalar_payload(py, arr_body, p, fdf.elem_kind, enum_cls, None)?;
                        p = next_p;
                        ffi::PyList_SET_ITEM(lp, i as ffi::Py_ssize_t, item.into_ptr());
                    }
                }
            }
        }
        Ok(p)
    }

    #[inline(always)]
    unsafe fn try_decode_pure_fast_slots_dispatch<'py>(
        &self,
        py: Python<'py>,
        inner: &CodecInner,
        data: &[u8],
        depth: usize,
        budget: &mut DecodeBudget,
    ) -> PyResult<Bound<'py, PyAny>> {
        // SAFETY: Caller holds the GIL (`py`) and `inner.fast_slot_decode` is true; `start..end` spans `data`.
        unsafe {
            let start = data.as_ptr();
            let end = start.add(data.len());
            let raw = if data.len() < 4096 {
                self.decode_fast_slots_raw::<false>(py, inner, start, end, depth, budget)
            } else {
                self.decode_fast_slots_raw::<true>(py, inner, start, end, depth, budget)
            };
            Bound::from_owned_ptr_or_err(py, raw)
        }
    }

    #[inline(never)]
    unsafe fn decode_fast_array_scalar_raw<const CHECK_SIGNALS: bool>(
        py: Python<'_>,
        field: FastArrayField<'_>,
        dst_ptr: *mut ffi::PyObject,
        cur: &mut *const u8,
        end: *const u8,
        depth: usize,
        budget: &mut DecodeBudget,
    ) -> *mut ffi::PyObject {
        let FastArrayField { inner, f_idx, fdf } = field;
        // SAFETY: Caller holds the GIL (`py`), `dst_ptr` is an owned instance, and `*cur <= end` within one byte slice.
        unsafe {
            if depth + 1 > MAX_NESTING_DEPTH {
                return fail_decode_err(
                    py,
                    dst_ptr,
                    decode_err(
                        py,
                        format!(
                            "omnibuf: array nesting depth {} exceeds {MAX_NESTING_DEPTH}",
                            depth + 1
                        ),
                    ),
                );
            }
            let Some((arr_start, arr_len)) = read_len_ptr(cur, end, 2) else {
                return fail_decode_msg(
                    py,
                    dst_ptr,
                    "omnibuf: unexpected EOF reading length-prefixed value",
                );
            };
            if *arr_start != fdf.elem_wt {
                return fail_decode_msg(py, dst_ptr, "omnibuf: invalid array element wire type");
            }
            let mut p = arr_start.add(1);
            let arr_end = arr_start.add(arr_len);
            let Some(count_u64) = decode_varint_ptr(&mut p, arr_end) else {
                return fail_decode_msg(py, dst_ptr, "omnibuf: invalid array header");
            };
            let Ok(count) = usize::try_from(count_u64) else {
                return fail_decode_msg(py, dst_ptr, "omnibuf: invalid array header");
            };
            let rem = (arr_end as usize).wrapping_sub(p as usize);
            let min_elem_bytes = scalar_elem_min_wire_bytes(fdf.elem_kind);
            if count > rem / min_elem_bytes {
                return fail_decode_msg(py, dst_ptr, "omnibuf: truncated array payload");
            }
            if count > budget.remaining {
                return fail_decode_err(
                    py,
                    dst_ptr,
                    decode_err(
                        py,
                        format!(
                            "omnibuf: container element count exceeds max_elements budget ({})",
                            budget.limit
                        ),
                    ),
                );
            }
            budget.remaining -= count;
            let lp = ffi::PyList_New(count as ffi::Py_ssize_t);
            if lp.is_null() {
                return fail_decref(dst_ptr);
            }
            match fdf.elem_kind {
                ScalarKind::Uint32 => {
                    for i in 0..count {
                        if CHECK_SIGNALS
                            && (i & 0xFFF) == 0xFFF
                            && let Err(err) = py.check_signals()
                        {
                            ffi::Py_DECREF(lp);
                            return fail_decode_err(py, dst_ptr, err);
                        }
                        let Some(v) = decode_varint_ptr(&mut p, arr_end) else {
                            return fail_decref2_msg(
                                py,
                                lp,
                                dst_ptr,
                                "omnibuf: invalid uint32 varint",
                            );
                        };
                        let item_ptr = py_long_from_u32_raw(v as u32);
                        if item_ptr.is_null() {
                            return fail_decref2(lp, dst_ptr);
                        }
                        ffi::PyList_SET_ITEM(lp, i as ffi::Py_ssize_t, item_ptr);
                    }
                }
                ScalarKind::Uint64 => {
                    for i in 0..count {
                        if CHECK_SIGNALS
                            && (i & 0xFFF) == 0xFFF
                            && let Err(err) = py.check_signals()
                        {
                            ffi::Py_DECREF(lp);
                            return fail_decode_err(py, dst_ptr, err);
                        }
                        let Some(v) = decode_varint_ptr(&mut p, arr_end) else {
                            return fail_decref2_msg(
                                py,
                                lp,
                                dst_ptr,
                                "omnibuf: invalid uint64 varint",
                            );
                        };
                        let item_ptr = py_long_from_u64_raw(v);
                        if item_ptr.is_null() {
                            return fail_decref2(lp, dst_ptr);
                        }
                        ffi::PyList_SET_ITEM(lp, i as ffi::Py_ssize_t, item_ptr);
                    }
                }
                ScalarKind::Sint32 => {
                    for i in 0..count {
                        if CHECK_SIGNALS
                            && (i & 0xFFF) == 0xFFF
                            && let Err(err) = py.check_signals()
                        {
                            ffi::Py_DECREF(lp);
                            return fail_decode_err(py, dst_ptr, err);
                        }
                        let Some(v) = decode_varint_ptr(&mut p, arr_end) else {
                            return fail_decref2_msg(
                                py,
                                lp,
                                dst_ptr,
                                "omnibuf: invalid sint32 varint",
                            );
                        };
                        let item_ptr = py_long_from_i32_raw(decode_zigzag(v) as i32);
                        if item_ptr.is_null() {
                            return fail_decref2(lp, dst_ptr);
                        }
                        ffi::PyList_SET_ITEM(lp, i as ffi::Py_ssize_t, item_ptr);
                    }
                }
                ScalarKind::Sint64 => {
                    for i in 0..count {
                        if CHECK_SIGNALS
                            && (i & 0xFFF) == 0xFFF
                            && let Err(err) = py.check_signals()
                        {
                            ffi::Py_DECREF(lp);
                            return fail_decode_err(py, dst_ptr, err);
                        }
                        let Some(v) = decode_varint_ptr(&mut p, arr_end) else {
                            return fail_decref2_msg(
                                py,
                                lp,
                                dst_ptr,
                                "omnibuf: invalid sint64 varint",
                            );
                        };
                        let item_ptr = py_long_from_i64_raw(decode_zigzag(v));
                        if item_ptr.is_null() {
                            return fail_decref2(lp, dst_ptr);
                        }
                        ffi::PyList_SET_ITEM(lp, i as ffi::Py_ssize_t, item_ptr);
                    }
                }
                ScalarKind::String | ScalarKind::StrAsBytes => {
                    for i in 0..count {
                        if CHECK_SIGNALS
                            && (i & 0xFFF) == 0xFFF
                            && let Err(err) = py.check_signals()
                        {
                            ffi::Py_DECREF(lp);
                            return fail_decode_err(py, dst_ptr, err);
                        }
                        let Some((s_ptr, s_len)) = read_len_ptr(&mut p, arr_end, 0) else {
                            return fail_decref2_msg(
                                py,
                                lp,
                                dst_ptr,
                                "omnibuf: unexpected EOF reading length-prefixed value",
                            );
                        };
                        let item_ptr = py_str_from_utf8_raw(py, s_ptr, s_len, inner);
                        if item_ptr.is_null() {
                            return fail_decref2(lp, dst_ptr);
                        }
                        ffi::PyList_SET_ITEM(lp, i as ffi::Py_ssize_t, item_ptr);
                    }
                }
                _ => {
                    let arr_body = std::slice::from_raw_parts(arr_start, arr_len);
                    let p_off = (p as usize).wrapping_sub(arr_start as usize);
                    match Self::decode_fast_array_scalar_other::<CHECK_SIGNALS>(
                        py,
                        FastArrayField { inner, f_idx, fdf },
                        lp,
                        arr_body,
                        p_off,
                        count,
                    ) {
                        Ok(next_off) => p = arr_start.add(next_off),
                        Err(err) => {
                            ffi::Py_DECREF(lp);
                            return fail_decode_err(py, dst_ptr, err);
                        }
                    }
                }
            }
            if p != arr_end {
                return fail_decref2_msg(py, lp, dst_ptr, "omnibuf: trailing array bytes");
            }
            lp
        }
    }

    #[inline(never)]
    unsafe fn decode_fast_array_submsg_raw<const CHECK_SIGNALS: bool>(
        py: Python<'_>,
        fdf: &FastDecodeField,
        dst_ptr: *mut ffi::PyObject,
        cur: &mut *const u8,
        end: *const u8,
        depth: usize,
        budget: &mut DecodeBudget,
    ) -> *mut ffi::PyObject {
        // SAFETY: Caller holds the GIL (`py`), `dst_ptr` is an owned instance, and `*cur <= end` within one byte slice.
        unsafe {
            if depth + 1 > MAX_NESTING_DEPTH {
                return fail_decode_err(
                    py,
                    dst_ptr,
                    decode_err(
                        py,
                        format!(
                            "omnibuf: array nesting depth {} exceeds {MAX_NESTING_DEPTH}",
                            depth + 1
                        ),
                    ),
                );
            }
            let Some((arr_start, arr_len)) = read_len_ptr(cur, end, 2) else {
                return fail_decode_msg(
                    py,
                    dst_ptr,
                    "omnibuf: unexpected EOF reading length-prefixed value",
                );
            };
            if *arr_start != WIRE_SUB_MSG {
                return fail_decode_msg(py, dst_ptr, "omnibuf: invalid submsg array header");
            }
            let mut p = arr_start.add(1);
            let arr_end = arr_start.add(arr_len);
            let Some(count_u64) = decode_varint_ptr(&mut p, arr_end) else {
                return fail_decode_msg(py, dst_ptr, "omnibuf: invalid submsg array header");
            };
            let Ok(count) = usize::try_from(count_u64) else {
                return fail_decode_msg(py, dst_ptr, "omnibuf: invalid submsg array header");
            };
            let rem = (arr_end as usize).wrapping_sub(p as usize);
            if count > rem {
                return fail_decode_msg(py, dst_ptr, "omnibuf: truncated submsg array payload");
            }
            if count > 0 && depth + 2 > MAX_NESTING_DEPTH {
                return fail_decode_err(
                    py,
                    dst_ptr,
                    decode_err(
                        py,
                        format!(
                            "omnibuf: nesting depth {} exceeds {MAX_NESTING_DEPTH}",
                            depth + 2
                        ),
                    ),
                );
            }
            if count > budget.remaining {
                return fail_decode_err(
                    py,
                    dst_ptr,
                    decode_err(
                        py,
                        format!(
                            "omnibuf: container element count exceeds max_elements budget ({})",
                            budget.limit
                        ),
                    ),
                );
            }
            budget.remaining -= count;
            let lp = ffi::PyList_New(count as ffi::Py_ssize_t);
            if lp.is_null() {
                return fail_decref(dst_ptr);
            }
            if count > 0 {
                let sub_c = &*fdf.sub_codec;
                if fdf.sub_fast_decode {
                    let sub_inner = &*fdf.sub_inner;
                    for i in 0..count {
                        if CHECK_SIGNALS
                            && (i & 0xFFF) == 0xFFF
                            && let Err(err) = py.check_signals()
                        {
                            ffi::Py_DECREF(lp);
                            return fail_decode_err(py, dst_ptr, err);
                        }
                        let Some((elem_ptr, elem_len)) = read_len_ptr(&mut p, arr_end, 0) else {
                            return fail_decref2_msg(
                                py,
                                lp,
                                dst_ptr,
                                "omnibuf: unexpected EOF reading length-prefixed value",
                            );
                        };
                        let elem_end = elem_ptr.add(elem_len);
                        let elem_obj = if !CHECK_SIGNALS || elem_len < 4096 {
                            sub_c.decode_fast_slots_raw::<false>(
                                py,
                                sub_inner,
                                elem_ptr,
                                elem_end,
                                depth + 2,
                                budget,
                            )
                        } else {
                            sub_c.decode_fast_slots_raw::<true>(
                                py,
                                sub_inner,
                                elem_ptr,
                                elem_end,
                                depth + 2,
                                budget,
                            )
                        };
                        if elem_obj.is_null() {
                            return fail_decref2(lp, dst_ptr);
                        }
                        ffi::PyList_SET_ITEM(lp, i as ffi::Py_ssize_t, elem_obj);
                    }
                } else {
                    for i in 0..count {
                        if CHECK_SIGNALS
                            && (i & 0xFFF) == 0xFFF
                            && let Err(err) = py.check_signals()
                        {
                            ffi::Py_DECREF(lp);
                            return fail_decode_err(py, dst_ptr, err);
                        }
                        let Some((elem_ptr, elem_len)) = read_len_ptr(&mut p, arr_end, 0) else {
                            return fail_decref2_msg(
                                py,
                                lp,
                                dst_ptr,
                                "omnibuf: unexpected EOF reading length-prefixed value",
                            );
                        };
                        let elem_slice = std::slice::from_raw_parts(elem_ptr, elem_len);
                        let elem_obj = match sub_c.decode_slice_budget(
                            py,
                            elem_slice,
                            DecodeSliceOpts::fresh(depth + 2),
                            budget,
                        ) {
                            Ok(o) => o.into_ptr(),
                            Err(err) => {
                                ffi::Py_DECREF(lp);
                                return fail_decode_err(py, dst_ptr, err);
                            }
                        };
                        ffi::PyList_SET_ITEM(lp, i as ffi::Py_ssize_t, elem_obj);
                    }
                }
            }
            if p != arr_end {
                return fail_decref2_msg(py, lp, dst_ptr, "omnibuf: trailing submsg array bytes");
            }
            lp
        }
    }

    #[inline(never)]
    unsafe fn decode_fast_slots_raw<const CHECK_SIGNALS: bool>(
        &self,
        py: Python<'_>,
        inner: &CodecInner,
        data_base: *const u8,
        end: *const u8,
        depth: usize,
        budget: &mut DecodeBudget,
    ) -> *mut ffi::PyObject {
        // SAFETY: Caller holds the GIL (`py`), `inner.fast_slot_decode` is true, and `data_base <= end` spans one byte slice.
        unsafe {
            let dst_ptr = (inner.tp_alloc_fn)(inner.cls_ptr, 0);
            if dst_ptr.is_null() {
                return std::ptr::null_mut();
            }
            let mut cur = data_base;

            // Sequential in-order fast path: avoids fast_tag_map lookup, seen_64 bitmask
            // updates, and already_seen checks for canonical field-ordered wire payloads.
            for (f_idx, fdf) in inner.fast_decode_fields.iter().enumerate() {
                if cur >= end {
                    let seen_64 = (1u64 << f_idx) - 1;
                    if seen_64 != inner.all_seen_mask_64
                        && let Err(err) =
                            self.decode_fast_slot_missing_defaults(py, inner, dst_ptr, seen_64)
                    {
                        return fail_decode_err(py, dst_ptr, err);
                    }
                    return dst_ptr;
                }
                let tag_raw: u16;
                if fdf.tag_len == 1 {
                    tag_raw = u16::from(*cur);
                    if (tag_raw & fdf.tag_mask) != fdf.expected_tag {
                        return self.decode_fast_slots_general::<CHECK_SIGNALS>(
                            py,
                            FastSlotTarget { inner, dst_ptr },
                            WirePtrs {
                                base: data_base,
                                cur,
                                end,
                            },
                            depth,
                            budget,
                            (1u64 << f_idx) - 1,
                        );
                    }
                    cur = cur.add(1);
                } else if fdf.tag_len == 2 && (end as usize).wrapping_sub(cur as usize) >= 2 {
                    tag_raw = u16::from_le(core::ptr::read_unaligned(cur.cast::<u16>()));
                    if (tag_raw & fdf.tag_mask) != fdf.expected_tag {
                        return self.decode_fast_slots_general::<CHECK_SIGNALS>(
                            py,
                            FastSlotTarget { inner, dst_ptr },
                            WirePtrs {
                                base: data_base,
                                cur,
                                end,
                            },
                            depth,
                            budget,
                            (1u64 << f_idx) - 1,
                        );
                    }
                    cur = cur.add(2);
                } else {
                    return self.decode_fast_slots_general::<CHECK_SIGNALS>(
                        py,
                        FastSlotTarget { inner, dst_ptr },
                        WirePtrs {
                            base: data_base,
                            cur,
                            end,
                        },
                        depth,
                        budget,
                        (1u64 << f_idx) - 1,
                    );
                }

                let slot = dst_ptr
                    .byte_add(usize::from(fdf.slot_offset))
                    .cast::<*mut ffi::PyObject>();

                macro_rules! store_fresh {
                    ($raw_val:expr) => {
                        let rv: *mut ffi::PyObject = $raw_val;
                        if rv.is_null() {
                            return fail_decref(dst_ptr);
                        }
                        *slot = rv;
                    };
                }

                match fdf.kind {
                    FastKind::Bool => {
                        let b_ptr = if (tag_raw & !fdf.tag_mask) != 0 {
                            ffi::Py_True()
                        } else {
                            ffi::Py_False()
                        };
                        ffi::Py_INCREF(b_ptr);
                        *slot = b_ptr;
                    }
                    FastKind::Uint32 => {
                        let Some(v) = decode_varint_ptr(&mut cur, end) else {
                            return fail_decode_msg(py, dst_ptr, "omnibuf: invalid uint32 varint");
                        };
                        store_fresh!(py_long_from_u32_raw(v as u32));
                    }
                    FastKind::Uint64 => {
                        let Some(v) = decode_varint_ptr(&mut cur, end) else {
                            return fail_decode_msg(py, dst_ptr, "omnibuf: invalid uint64 varint");
                        };
                        store_fresh!(py_long_from_u64_raw(v));
                    }
                    FastKind::Sint32 => {
                        let Some(v) = decode_varint_ptr(&mut cur, end) else {
                            return fail_decode_msg(py, dst_ptr, "omnibuf: invalid sint32 varint");
                        };
                        store_fresh!(py_long_from_i32_raw(decode_zigzag(v) as i32));
                    }
                    FastKind::Sint64 => {
                        let Some(v) = decode_varint_ptr(&mut cur, end) else {
                            return fail_decode_msg(py, dst_ptr, "omnibuf: invalid sint64 varint");
                        };
                        store_fresh!(py_long_from_i64_raw(decode_zigzag(v)));
                    }
                    FastKind::Float32 => {
                        if (end as usize).wrapping_sub(cur as usize) < 4 {
                            return fail_decode_msg(py, dst_ptr, "omnibuf: truncated float32");
                        }
                        let bits = u32::from_le(core::ptr::read_unaligned(cur.cast::<u32>()));
                        cur = cur.add(4);
                        store_fresh!(ffi::PyFloat_FromDouble(f64::from(f32::from_bits(bits))));
                    }
                    FastKind::Float64 => {
                        if (end as usize).wrapping_sub(cur as usize) < 8 {
                            return fail_decode_msg(py, dst_ptr, "omnibuf: truncated float64");
                        }
                        let bits = u64::from_le(core::ptr::read_unaligned(cur.cast::<u64>()));
                        cur = cur.add(8);
                        store_fresh!(ffi::PyFloat_FromDouble(f64::from_bits(bits)));
                    }
                    FastKind::String => {
                        let Some((s_ptr, s_len)) = read_len_ptr(&mut cur, end, 0) else {
                            return fail_decode_msg(
                                py,
                                dst_ptr,
                                "omnibuf: unexpected EOF reading length-prefixed value",
                            );
                        };
                        store_fresh!(py_str_from_utf8_raw(py, s_ptr, s_len, inner));
                    }
                    FastKind::SubMsg => {
                        let Some((sub_ptr, sub_len)) = read_len_ptr(&mut cur, end, 0) else {
                            return fail_decode_msg(
                                py,
                                dst_ptr,
                                "omnibuf: unexpected EOF reading length-prefixed value",
                            );
                        };
                        if depth + 1 > MAX_NESTING_DEPTH {
                            return fail_decode_err(
                                py,
                                dst_ptr,
                                decode_err(
                                    py,
                                    format!(
                                        "omnibuf: nesting depth {} exceeds {MAX_NESTING_DEPTH}",
                                        depth + 1
                                    ),
                                ),
                            );
                        }
                        let sub_c = &*fdf.sub_codec;
                        let sub_raw = if fdf.sub_fast_decode {
                            let sub_inner = &*fdf.sub_inner;
                            let sub_end = sub_ptr.add(sub_len);
                            if !CHECK_SIGNALS || sub_len < 4096 {
                                sub_c.decode_fast_slots_raw::<false>(
                                    py,
                                    sub_inner,
                                    sub_ptr,
                                    sub_end,
                                    depth + 1,
                                    budget,
                                )
                            } else {
                                sub_c.decode_fast_slots_raw::<true>(
                                    py,
                                    sub_inner,
                                    sub_ptr,
                                    sub_end,
                                    depth + 1,
                                    budget,
                                )
                            }
                        } else {
                            let sub_slice = std::slice::from_raw_parts(sub_ptr, sub_len);
                            match sub_c.decode_slice_budget(
                                py,
                                sub_slice,
                                DecodeSliceOpts::fresh(depth + 1),
                                budget,
                            ) {
                                Ok(obj) => obj.into_ptr(),
                                Err(err) => return fail_decode_err(py, dst_ptr, err),
                            }
                        };
                        if sub_raw.is_null() {
                            return fail_decref(dst_ptr);
                        }
                        *slot = sub_raw;
                    }
                    FastKind::ArrayScalar => {
                        let lp = Self::decode_fast_array_scalar_raw::<CHECK_SIGNALS>(
                            py,
                            FastArrayField { inner, f_idx, fdf },
                            dst_ptr,
                            &mut cur,
                            end,
                            depth,
                            budget,
                        );
                        if lp.is_null() {
                            return std::ptr::null_mut();
                        }
                        *slot = lp;
                    }
                    FastKind::ArraySubMsg => {
                        let lp = Self::decode_fast_array_submsg_raw::<CHECK_SIGNALS>(
                            py, fdf, dst_ptr, &mut cur, end, depth, budget,
                        );
                        if lp.is_null() {
                            return std::ptr::null_mut();
                        }
                        *slot = lp;
                    }
                    FastKind::Fixed32 => {
                        if (end as usize).wrapping_sub(cur as usize) < 4 {
                            return fail_decode_msg(py, dst_ptr, "omnibuf: truncated fixed32");
                        }
                        let u = u32::from_le(core::ptr::read_unaligned(cur.cast::<u32>()));
                        cur = cur.add(4);
                        store_fresh!(py_long_from_u32_raw(u));
                    }
                    FastKind::Sfixed32 => {
                        if (end as usize).wrapping_sub(cur as usize) < 4 {
                            return fail_decode_msg(py, dst_ptr, "omnibuf: truncated sfixed32");
                        }
                        let i = i32::from_le(core::ptr::read_unaligned(cur.cast::<i32>()));
                        cur = cur.add(4);
                        store_fresh!(py_long_from_i32_raw(i));
                    }
                    FastKind::Fixed64 => {
                        if (end as usize).wrapping_sub(cur as usize) < 8 {
                            return fail_decode_msg(py, dst_ptr, "omnibuf: truncated fixed64");
                        }
                        let u = u64::from_le(core::ptr::read_unaligned(cur.cast::<u64>()));
                        cur = cur.add(8);
                        store_fresh!(py_long_from_u64_raw(u));
                    }
                    FastKind::Sfixed64 => {
                        if (end as usize).wrapping_sub(cur as usize) < 8 {
                            return fail_decode_msg(py, dst_ptr, "omnibuf: truncated sfixed64");
                        }
                        let i = i64::from_le(core::ptr::read_unaligned(cur.cast::<i64>()));
                        cur = cur.add(8);
                        store_fresh!(py_long_from_i64_raw(i));
                    }
                    FastKind::Bytes => {
                        let Some((b_ptr, b_len)) = read_len_ptr(&mut cur, end, 0) else {
                            return fail_decode_msg(
                                py,
                                dst_ptr,
                                "omnibuf: unexpected EOF reading length-prefixed value",
                            );
                        };
                        store_fresh!(ffi::PyBytes_FromStringAndSize(
                            b_ptr.cast::<std::os::raw::c_char>(),
                            b_len as ffi::Py_ssize_t,
                        ));
                    }
                    FastKind::BytesAsStr => {
                        let Some((b_ptr, b_len)) = read_len_ptr(&mut cur, end, 0) else {
                            return fail_decode_msg(
                                py,
                                dst_ptr,
                                "omnibuf: unexpected EOF reading length-prefixed value",
                            );
                        };
                        if let Err(e) = validate_utf8(std::slice::from_raw_parts(b_ptr, b_len)) {
                            return fail_decode_err(py, dst_ptr, decode_err(py, e.to_string()));
                        }
                        store_fresh!(ffi::PyBytes_FromStringAndSize(
                            b_ptr.cast::<std::os::raw::c_char>(),
                            b_len as ffi::Py_ssize_t,
                        ));
                    }
                    FastKind::Enum => {
                        if !fdf.has_enum_cls {
                            let Some(v) = decode_varint_ptr(&mut cur, end) else {
                                return fail_decode_msg(
                                    py,
                                    dst_ptr,
                                    "omnibuf: invalid enum varint",
                                );
                            };
                            store_fresh!(py_long_from_i32_raw(decode_zigzag(v) as i32));
                        } else {
                            let data = std::slice::from_raw_parts(
                                data_base,
                                (end as usize).wrapping_sub(data_base as usize),
                            );
                            let pos = (cur as usize).wrapping_sub(data_base as usize);
                            match self.decode_fast_slot_cold_field(
                                py,
                                FastSlotTarget { inner, dst_ptr },
                                FastFieldRef {
                                    idx: f_idx,
                                    fdf,
                                    already_seen: false,
                                },
                                SliceCursor { data, pos },
                                depth,
                                budget,
                            ) {
                                Ok(next_pos) => cur = data_base.add(next_pos),
                                Err(err) => return fail_decode_err(py, dst_ptr, err),
                            }
                        }
                    }
                    FastKind::Map => {
                        let data = std::slice::from_raw_parts(
                            data_base,
                            (end as usize).wrapping_sub(data_base as usize),
                        );
                        let pos = (cur as usize).wrapping_sub(data_base as usize);
                        match self.decode_fast_slot_cold_field(
                            py,
                            FastSlotTarget { inner, dst_ptr },
                            FastFieldRef {
                                idx: f_idx,
                                fdf,
                                already_seen: false,
                            },
                            SliceCursor { data, pos },
                            depth,
                            budget,
                        ) {
                            Ok(next_pos) => cur = data_base.add(next_pos),
                            Err(err) => return fail_decode_err(py, dst_ptr, err),
                        }
                    }
                }
            }

            if cur == end {
                return dst_ptr;
            }
            self.decode_fast_slots_general::<CHECK_SIGNALS>(
                py,
                FastSlotTarget { inner, dst_ptr },
                WirePtrs {
                    base: data_base,
                    cur,
                    end,
                },
                depth,
                budget,
                inner.all_seen_mask_64,
            )
        }
    }

    #[cold]
    #[inline(never)]
    unsafe fn decode_fast_slots_general<const CHECK_SIGNALS: bool>(
        &self,
        py: Python<'_>,
        target: FastSlotTarget<'_>,
        ptrs: WirePtrs,
        depth: usize,
        budget: &mut DecodeBudget,
        mut seen_64: u64,
    ) -> *mut ffi::PyObject {
        let FastSlotTarget { inner, dst_ptr } = target;
        let WirePtrs {
            base: data_base,
            mut cur,
            end,
        } = ptrs;
        // SAFETY: Caller holds the GIL (`py`), `dst_ptr` is an owned instance with verified slot offsets, and `data_base <= cur <= end` spans one byte slice.
        unsafe {
            let mut step = 0usize;

            while cur < end {
                if CHECK_SIGNALS {
                    step += 1;
                    if (step & 0xFFF) == 0
                        && let Err(err) = py.check_signals()
                    {
                        return fail_decode_err(py, dst_ptr, err);
                    }
                }
                let b0 = *cur;
                let (f_idx, wt): (usize, u8) = if (b0 & 1) != 0 {
                    let tag = usize::from(b0 >> 1);
                    cur = cur.add(1);
                    let mapped = *inner.fast_tag_map.get_unchecked(tag);
                    if mapped != u8::MAX {
                        (usize::from(mapped), (tag & 0x0F) as u8)
                    } else {
                        match self.decode_fast_slot_unknown_or_field0(
                            py, data_base, cur, end, tag as u64, depth,
                        ) {
                            Ok(next_cur) => {
                                cur = next_cur;
                                continue;
                            }
                            Err(err) => return fail_decode_err(py, dst_ptr, err),
                        }
                    }
                } else if (b0 & 2) != 0 && (end as usize).wrapping_sub(cur as usize) >= 2 {
                    let raw16 = u16::from_le(core::ptr::read_unaligned(cur.cast::<u16>()));
                    let tag = usize::from(raw16 >> 2);
                    cur = cur.add(2);
                    if tag < 256 {
                        let mapped = *inner.fast_tag_map.get_unchecked(tag);
                        if mapped != u8::MAX {
                            (usize::from(mapped), (tag & 0x0F) as u8)
                        } else {
                            match self.decode_fast_slot_unknown_or_field0(
                                py, data_base, cur, end, tag as u64, depth,
                            ) {
                                Ok(next_cur) => {
                                    cur = next_cur;
                                    continue;
                                }
                                Err(err) => return fail_decode_err(py, dst_ptr, err),
                            }
                        }
                    } else {
                        match self.decode_fast_slot_slow_tag_val(
                            py,
                            inner,
                            WirePtrs {
                                base: data_base,
                                cur,
                                end,
                            },
                            tag as u64,
                            depth,
                        ) {
                            Ok(Ok(pair)) => pair,
                            Ok(Err(next_cur)) => {
                                cur = next_cur;
                                continue;
                            }
                            Err(err) => return fail_decode_err(py, dst_ptr, err),
                        }
                    }
                } else {
                    match self.decode_fast_slot_slow_tag(py, inner, data_base, cur, end, depth) {
                        Ok(Ok((idx, wt, next_cur))) => {
                            cur = next_cur;
                            (idx, wt)
                        }
                        Ok(Err(next_cur)) => {
                            cur = next_cur;
                            continue;
                        }
                        Err(err) => return fail_decode_err(py, dst_ptr, err),
                    }
                };

                let fdf = inner.fast_decode_fields.get_unchecked(f_idx);
                let bit = 1u64 << f_idx;
                let already_seen = (seen_64 & bit) != 0;
                seen_64 |= bit;

                let slot = dst_ptr
                    .byte_add(usize::from(fdf.slot_offset))
                    .cast::<*mut ffi::PyObject>();

                macro_rules! store_slot {
                    ($raw_val:expr) => {
                        let rv: *mut ffi::PyObject = $raw_val;
                        if rv.is_null() {
                            return fail_decref(dst_ptr);
                        }
                        if !already_seen {
                            *slot = rv;
                        } else {
                            store_slot_replace(slot, rv);
                        }
                    };
                }

                match fdf.kind {
                    FastKind::Bool => {
                        let b_ptr = if wt == WIRE_BOOL_TRUE {
                            ffi::Py_True()
                        } else {
                            ffi::Py_False()
                        };
                        ffi::Py_INCREF(b_ptr);
                        if !already_seen {
                            *slot = b_ptr;
                        } else {
                            store_slot_replace(slot, b_ptr);
                        }
                    }
                    FastKind::Uint32 => {
                        let Some(v) = decode_varint_ptr(&mut cur, end) else {
                            return fail_decode_msg(py, dst_ptr, "omnibuf: invalid uint32 varint");
                        };
                        store_slot!(py_long_from_u32_raw(v as u32));
                    }
                    FastKind::Uint64 => {
                        let Some(v) = decode_varint_ptr(&mut cur, end) else {
                            return fail_decode_msg(py, dst_ptr, "omnibuf: invalid uint64 varint");
                        };
                        store_slot!(py_long_from_u64_raw(v));
                    }
                    FastKind::Sint32 => {
                        let Some(v) = decode_varint_ptr(&mut cur, end) else {
                            return fail_decode_msg(py, dst_ptr, "omnibuf: invalid sint32 varint");
                        };
                        store_slot!(py_long_from_i32_raw(decode_zigzag(v) as i32));
                    }
                    FastKind::Sint64 => {
                        let Some(v) = decode_varint_ptr(&mut cur, end) else {
                            return fail_decode_msg(py, dst_ptr, "omnibuf: invalid sint64 varint");
                        };
                        store_slot!(py_long_from_i64_raw(decode_zigzag(v)));
                    }
                    FastKind::Enum => {
                        if !fdf.has_enum_cls {
                            let Some(v) = decode_varint_ptr(&mut cur, end) else {
                                return fail_decode_msg(
                                    py,
                                    dst_ptr,
                                    "omnibuf: invalid enum varint",
                                );
                            };
                            store_slot!(py_long_from_i32_raw(decode_zigzag(v) as i32));
                        } else {
                            let data = std::slice::from_raw_parts(
                                data_base,
                                (end as usize).wrapping_sub(data_base as usize),
                            );
                            let pos = (cur as usize).wrapping_sub(data_base as usize);
                            match self.decode_fast_slot_cold_field(
                                py,
                                FastSlotTarget { inner, dst_ptr },
                                FastFieldRef {
                                    idx: f_idx,
                                    fdf,
                                    already_seen,
                                },
                                SliceCursor { data, pos },
                                depth,
                                budget,
                            ) {
                                Ok(next_pos) => cur = data_base.add(next_pos),
                                Err(err) => return fail_decode_err(py, dst_ptr, err),
                            }
                        }
                    }
                    FastKind::Fixed32 => {
                        if (end as usize).wrapping_sub(cur as usize) < 4 {
                            return fail_decode_msg(py, dst_ptr, "omnibuf: truncated fixed32");
                        }
                        let u = u32::from_le(core::ptr::read_unaligned(cur.cast::<u32>()));
                        cur = cur.add(4);
                        store_slot!(py_long_from_u32_raw(u));
                    }
                    FastKind::Sfixed32 => {
                        if (end as usize).wrapping_sub(cur as usize) < 4 {
                            return fail_decode_msg(py, dst_ptr, "omnibuf: truncated sfixed32");
                        }
                        let i = i32::from_le(core::ptr::read_unaligned(cur.cast::<i32>()));
                        cur = cur.add(4);
                        store_slot!(py_long_from_i32_raw(i));
                    }
                    FastKind::Fixed64 => {
                        if (end as usize).wrapping_sub(cur as usize) < 8 {
                            return fail_decode_msg(py, dst_ptr, "omnibuf: truncated fixed64");
                        }
                        let u = u64::from_le(core::ptr::read_unaligned(cur.cast::<u64>()));
                        cur = cur.add(8);
                        store_slot!(py_long_from_u64_raw(u));
                    }
                    FastKind::Sfixed64 => {
                        if (end as usize).wrapping_sub(cur as usize) < 8 {
                            return fail_decode_msg(py, dst_ptr, "omnibuf: truncated sfixed64");
                        }
                        let i = i64::from_le(core::ptr::read_unaligned(cur.cast::<i64>()));
                        cur = cur.add(8);
                        store_slot!(py_long_from_i64_raw(i));
                    }
                    FastKind::Float32 => {
                        if (end as usize).wrapping_sub(cur as usize) < 4 {
                            return fail_decode_msg(py, dst_ptr, "omnibuf: truncated float32");
                        }
                        let bits = u32::from_le(core::ptr::read_unaligned(cur.cast::<u32>()));
                        cur = cur.add(4);
                        store_slot!(ffi::PyFloat_FromDouble(f64::from(f32::from_bits(bits))));
                    }
                    FastKind::Float64 => {
                        if (end as usize).wrapping_sub(cur as usize) < 8 {
                            return fail_decode_msg(py, dst_ptr, "omnibuf: truncated float64");
                        }
                        let bits = u64::from_le(core::ptr::read_unaligned(cur.cast::<u64>()));
                        cur = cur.add(8);
                        store_slot!(ffi::PyFloat_FromDouble(f64::from_bits(bits)));
                    }
                    FastKind::String => {
                        let Some((s_ptr, s_len)) = read_len_ptr(&mut cur, end, 0) else {
                            return fail_decode_msg(
                                py,
                                dst_ptr,
                                "omnibuf: unexpected EOF reading length-prefixed value",
                            );
                        };
                        store_slot!(py_str_from_utf8_raw(py, s_ptr, s_len, inner));
                    }
                    FastKind::Bytes => {
                        let Some((b_ptr, b_len)) = read_len_ptr(&mut cur, end, 0) else {
                            return fail_decode_msg(
                                py,
                                dst_ptr,
                                "omnibuf: unexpected EOF reading length-prefixed value",
                            );
                        };
                        let raw_val = ffi::PyBytes_FromStringAndSize(
                            b_ptr.cast::<std::os::raw::c_char>(),
                            b_len as ffi::Py_ssize_t,
                        );
                        store_slot!(raw_val);
                    }
                    FastKind::BytesAsStr => {
                        let Some((b_ptr, b_len)) = read_len_ptr(&mut cur, end, 0) else {
                            return fail_decode_msg(
                                py,
                                dst_ptr,
                                "omnibuf: unexpected EOF reading length-prefixed value",
                            );
                        };
                        if let Err(e) = validate_utf8(std::slice::from_raw_parts(b_ptr, b_len)) {
                            return fail_decode_err(py, dst_ptr, decode_err(py, e.to_string()));
                        }
                        let raw_val = ffi::PyBytes_FromStringAndSize(
                            b_ptr.cast::<std::os::raw::c_char>(),
                            b_len as ffi::Py_ssize_t,
                        );
                        store_slot!(raw_val);
                    }
                    FastKind::SubMsg => {
                        if already_seen {
                            let data = std::slice::from_raw_parts(
                                data_base,
                                (end as usize).wrapping_sub(data_base as usize),
                            );
                            let pos = (cur as usize).wrapping_sub(data_base as usize);
                            match self.decode_fast_slot_cold_field(
                                py,
                                FastSlotTarget { inner, dst_ptr },
                                FastFieldRef {
                                    idx: f_idx,
                                    fdf,
                                    already_seen: true,
                                },
                                SliceCursor { data, pos },
                                depth,
                                budget,
                            ) {
                                Ok(next_pos) => {
                                    cur = data_base.add(next_pos);
                                    continue;
                                }
                                Err(err) => return fail_decode_err(py, dst_ptr, err),
                            }
                        }
                        let Some((sub_ptr, sub_len)) = read_len_ptr(&mut cur, end, 0) else {
                            return fail_decode_msg(
                                py,
                                dst_ptr,
                                "omnibuf: unexpected EOF reading length-prefixed value",
                            );
                        };
                        if depth + 1 > MAX_NESTING_DEPTH {
                            return fail_decode_err(
                                py,
                                dst_ptr,
                                decode_err(
                                    py,
                                    format!(
                                        "omnibuf: nesting depth {} exceeds {MAX_NESTING_DEPTH}",
                                        depth + 1
                                    ),
                                ),
                            );
                        }
                        let sub_c = &*fdf.sub_codec;
                        let sub_raw = if fdf.sub_fast_decode {
                            let sub_inner = &*fdf.sub_inner;
                            let sub_end = sub_ptr.add(sub_len);
                            if !CHECK_SIGNALS || sub_len < 4096 {
                                sub_c.decode_fast_slots_raw::<false>(
                                    py,
                                    sub_inner,
                                    sub_ptr,
                                    sub_end,
                                    depth + 1,
                                    budget,
                                )
                            } else {
                                sub_c.decode_fast_slots_raw::<true>(
                                    py,
                                    sub_inner,
                                    sub_ptr,
                                    sub_end,
                                    depth + 1,
                                    budget,
                                )
                            }
                        } else {
                            let sub_slice = std::slice::from_raw_parts(sub_ptr, sub_len);
                            match sub_c.decode_slice_budget(
                                py,
                                sub_slice,
                                DecodeSliceOpts::fresh(depth + 1),
                                budget,
                            ) {
                                Ok(obj) => obj.into_ptr(),
                                Err(err) => return fail_decode_err(py, dst_ptr, err),
                            }
                        };
                        if sub_raw.is_null() {
                            return fail_decref(dst_ptr);
                        }
                        *slot = sub_raw;
                    }
                    FastKind::ArrayScalar => {
                        if already_seen {
                            let data = std::slice::from_raw_parts(
                                data_base,
                                (end as usize).wrapping_sub(data_base as usize),
                            );
                            let pos = (cur as usize).wrapping_sub(data_base as usize);
                            match self.decode_fast_slot_cold_field(
                                py,
                                FastSlotTarget { inner, dst_ptr },
                                FastFieldRef {
                                    idx: f_idx,
                                    fdf,
                                    already_seen: true,
                                },
                                SliceCursor { data, pos },
                                depth,
                                budget,
                            ) {
                                Ok(next_pos) => {
                                    cur = data_base.add(next_pos);
                                    continue;
                                }
                                Err(err) => return fail_decode_err(py, dst_ptr, err),
                            }
                        }
                        let lp = Self::decode_fast_array_scalar_raw::<CHECK_SIGNALS>(
                            py,
                            FastArrayField { inner, f_idx, fdf },
                            dst_ptr,
                            &mut cur,
                            end,
                            depth,
                            budget,
                        );
                        if lp.is_null() {
                            return std::ptr::null_mut();
                        }
                        *slot = lp;
                    }
                    FastKind::ArraySubMsg => {
                        if already_seen {
                            let data = std::slice::from_raw_parts(
                                data_base,
                                (end as usize).wrapping_sub(data_base as usize),
                            );
                            let pos = (cur as usize).wrapping_sub(data_base as usize);
                            match self.decode_fast_slot_cold_field(
                                py,
                                FastSlotTarget { inner, dst_ptr },
                                FastFieldRef {
                                    idx: f_idx,
                                    fdf,
                                    already_seen: true,
                                },
                                SliceCursor { data, pos },
                                depth,
                                budget,
                            ) {
                                Ok(next_pos) => {
                                    cur = data_base.add(next_pos);
                                    continue;
                                }
                                Err(err) => return fail_decode_err(py, dst_ptr, err),
                            }
                        }
                        let lp = Self::decode_fast_array_submsg_raw::<CHECK_SIGNALS>(
                            py, fdf, dst_ptr, &mut cur, end, depth, budget,
                        );
                        if lp.is_null() {
                            return std::ptr::null_mut();
                        }
                        *slot = lp;
                    }
                    FastKind::Map => {
                        let data = std::slice::from_raw_parts(
                            data_base,
                            (end as usize).wrapping_sub(data_base as usize),
                        );
                        let pos = (cur as usize).wrapping_sub(data_base as usize);
                        match self.decode_fast_slot_cold_field(
                            py,
                            FastSlotTarget { inner, dst_ptr },
                            FastFieldRef {
                                idx: f_idx,
                                fdf,
                                already_seen,
                            },
                            SliceCursor { data, pos },
                            depth,
                            budget,
                        ) {
                            Ok(next_pos) => cur = data_base.add(next_pos),
                            Err(err) => return fail_decode_err(py, dst_ptr, err),
                        }
                    }
                }
            }

            if seen_64 != inner.all_seen_mask_64
                && let Err(err) =
                    self.decode_fast_slot_missing_defaults(py, inner, dst_ptr, seen_64)
            {
                return fail_decode_err(py, dst_ptr, err);
            }

            dst_ptr
        }
    }

    pub(crate) fn decode_slice_budget<'py>(
        &self,
        py: Python<'py>,
        data: &[u8],
        opts: DecodeSliceOpts<'_, 'py>,
        budget: &mut DecodeBudget,
    ) -> PyResult<Bound<'py, PyAny>> {
        let DecodeSliceOpts {
            out,
            depth,
            merge,
            zc_owner,
        } = opts;
        if depth > MAX_NESTING_DEPTH {
            return Err(decode_err(
                py,
                format!("omnibuf: nesting depth {depth} exceeds {MAX_NESTING_DEPTH}"),
            ));
        }
        let inner = self.inner_plan(py)?;

        if HAS_GIL && inner.fast_slot_decode && out.is_none() && !merge && zc_owner.is_none() {
            // SAFETY: GIL is held (`py`, `HAS_GIL`) and `inner.fast_slot_decode` is true.
            return unsafe {
                self.try_decode_pure_fast_slots_dispatch(py, inner, data, depth, budget)
            };
        }

        let (inst, is_fresh_raw) = match out {
            Some(existing) if !existing.is_none() => {
                if self.pbpy_mode && !merge {
                    for fp in &inner.fields {
                        existing.call_method1(&inner.clear_field_intern, (&fp.attr_str,))?;
                    }
                }
                (existing.clone(), false)
            }
            _ => {
                if inner.fast_alloc {
                    (self.alloc_raw_slot_instance(py)?, true)
                } else {
                    (self.cls.bind(py).call0()?, false)
                }
            }
        };

        let dst_ptr = inst.as_ptr();
        let mut seen_64: u64 = 0;
        let mut seen_ext: Vec<u64> = if inner.fields.len() > 64 {
            vec![0; inner.fields.len().div_ceil(64)]
        } else {
            Vec::new()
        };

        let mut dec =
            Decoder::with_depth(data, depth).map_err(|e| decode_err(py, e.to_string()))?;
        let mut step = 0usize;

        while let Some((fnum, wt)) = dec.next_tag().map_err(|e| decode_err(py, e.to_string()))? {
            step += 1;
            if (step & 0xFFF) == 0 {
                py.check_signals()?;
            }
            if fnum == 0 {
                if wt != WIRE_SUB_MSG {
                    return Err(decode_err(
                        py,
                        format!("omnibuf: Field #0 requires WireSubMsg (12), got {wt}"),
                    ));
                }
                let next_p = validate_field0_slice(data, dec.position(), depth)
                    .map_err(|m| decode_err(py, m))?;
                dec.set_position(next_p);
                continue;
            }

            let Some(f_idx) = lookup_field_index(inner, fnum) else {
                let next_p = validate_unknown_value(py, data, dec.position(), wt, dec.depth())?;
                dec.set_position(next_p);
                continue;
            };
            let fp = &inner.fields[f_idx];

            let is_bool = matches!(
                fp.kind,
                FieldPlanKind::Scalar {
                    kind: ScalarKind::Bool,
                    ..
                }
            );
            let wt_matches = if is_bool {
                wt == WIRE_BOOL_FALSE || wt == WIRE_BOOL_TRUE
            } else {
                fp.wire_type == wt
            };
            if !wt_matches {
                let next_p = validate_unknown_value(py, data, dec.position(), wt, dec.depth())?;
                dec.set_position(next_p);
                continue;
            }

            let mut sib_cleared = false;
            if !self.pbpy_mode && !fp.oneof_siblings.is_empty() {
                for &sib_idx in &fp.oneof_siblings {
                    inner.fields[sib_idx]
                        .access
                        // SAFETY: GIL is held (`py`); `Py_None()` returns the immortal `None` singleton pointer.
                        .set(py, dst_ptr, unsafe { ffi::Py_None() })?;
                    if sib_idx < 64 {
                        seen_64 &= !(1u64 << sib_idx);
                    } else {
                        seen_ext[sib_idx >> 6] &= !(1u64 << (sib_idx & 63));
                    }
                    sib_cleared = true;
                }
            }

            let already_seen = if f_idx < 64 {
                let bit = 1u64 << f_idx;
                let prev = (seen_64 & bit) != 0;
                seen_64 |= bit;
                prev || merge
            } else {
                let word = f_idx >> 6;
                let bit = 1u64 << (f_idx & 63);
                let prev = (seen_ext[word] & bit) != 0;
                seen_ext[word] |= bit;
                prev || merge
            };
            let _ = sib_cleared;

            match &fp.kind {
                FieldPlanKind::Scalar {
                    kind: ScalarKind::Bool,
                    ..
                } => {
                    let b_obj = PyBool::new(py, wt == WIRE_BOOL_TRUE);
                    fp.access.set(py, dst_ptr, b_obj.as_ptr())?;
                }
                FieldPlanKind::Scalar { kind, enum_cls } => {
                    let (val_obj, next_pos) = read_scalar_payload(
                        py,
                        data,
                        dec.position(),
                        *kind,
                        enum_cls.as_ref(),
                        zc_owner,
                    )?;
                    dec.set_position(next_pos);
                    fp.access.set_owned(py, dst_ptr, val_obj)?;
                }
                FieldPlanKind::SubMsg { codec } => {
                    let sub_slice = dec
                        .read_container(0)
                        .map_err(|e| decode_err(py, e.to_string()))?;
                    let sub_zc = zc_owner.map(|(owner, base)| {
                        let rel = sub_slice.as_ptr() as usize - data.as_ptr() as usize;
                        (owner, base + rel)
                    });
                    let cur_sub = if is_fresh_raw && !already_seen {
                        None
                    } else {
                        fp.access.get_optional(py, dst_ptr)?
                    };
                    let sub_merge = cur_sub.is_some() && already_seen;
                    let decoded_sub = codec.get().decode_slice_budget(
                        py,
                        sub_slice,
                        DecodeSliceOpts {
                            out: cur_sub.as_ref(),
                            depth: depth + 1,
                            merge: sub_merge,
                            zc_owner: sub_zc,
                        },
                        budget,
                    )?;
                    if cur_sub.is_none() || self.pbpy_mode {
                        fp.access.set_owned(py, dst_ptr, decoded_sub)?;
                    }
                }
                FieldPlanKind::ArrayScalar {
                    elem_kind,
                    elem_wt,
                    enum_cls,
                } => {
                    if depth + 1 > MAX_NESTING_DEPTH {
                        return Err(decode_err(
                            py,
                            format!(
                                "omnibuf: array nesting depth {} exceeds {MAX_NESTING_DEPTH}",
                                depth + 1
                            ),
                        ));
                    }
                    let arr_body = dec
                        .read_container(2)
                        .map_err(|e| decode_err(py, e.to_string()))?;
                    let arr_zc = zc_owner.map(|(owner, base)| {
                        let rel = arr_body.as_ptr() as usize - data.as_ptr() as usize;
                        (owner, base + rel)
                    });
                    let (ewt, count, mut p) = parse_array_header(arr_body).ok_or_else(|| {
                        decode_err(
                            py,
                            format!("omnibuf: invalid array header on field {}", fp.wire_name),
                        )
                    })?;
                    if ewt != *elem_wt {
                        return Err(decode_err(
                            py,
                            format!(
                                "omnibuf: invalid array element wire type on field {}",
                                fp.wire_name
                            ),
                        ));
                    }
                    let rem = arr_body.len().saturating_sub(p);
                    let min_elem_bytes = scalar_elem_min_wire_bytes(*elem_kind);
                    if count > rem / min_elem_bytes {
                        return Err(decode_err(
                            py,
                            format!("omnibuf: truncated array payload on field {}", fp.wire_name),
                        ));
                    }
                    budget.consume(py, count)?;

                    if self.pbpy_mode {
                        let target_list = fp.access.get(py, dst_ptr)?;
                        if !already_seen && target_list.len()? > 0 {
                            target_list.call_method0("clear")?;
                        }
                        for i in 0..count {
                            if (i & 0xFFF) == 0xFFF {
                                py.check_signals()?;
                            }
                            let (item, next_p) = read_scalar_payload(
                                py,
                                arr_body,
                                p,
                                *elem_kind,
                                enum_cls.as_ref(),
                                None,
                            )?;
                            p = next_p;
                            target_list.call_method1("append", (item,))?;
                        }
                    } else if !already_seen {
                        // SAFETY: GIL is held (`py`); `list` has exact length `count` and each index `0..count` is initialized once with an owned reference.
                        unsafe {
                            let list_ptr = ffi::PyList_New(count as ffi::Py_ssize_t);
                            let list = Bound::from_owned_ptr_or_err(py, list_ptr)?;
                            for i in 0..count {
                                if (i & 0xFFF) == 0xFFF {
                                    py.check_signals()?;
                                }
                                let (item, next_p) = read_scalar_payload(
                                    py,
                                    arr_body,
                                    p,
                                    *elem_kind,
                                    enum_cls.as_ref(),
                                    arr_zc,
                                )?;
                                p = next_p;
                                ffi::PyList_SET_ITEM(
                                    list.as_ptr(),
                                    i as ffi::Py_ssize_t,
                                    item.into_ptr(),
                                );
                            }
                            fp.access.set_owned(py, dst_ptr, list)?;
                        }
                    } else {
                        let cur_opt = fp.access.get_optional(py, dst_ptr)?;
                        let list = match cur_opt {
                            Some(existing) if existing.is_instance_of::<PyList>() => existing,
                            _ => {
                                let fresh = PyList::empty(py).into_any();
                                fp.access.set(py, dst_ptr, fresh.as_ptr())?;
                                fresh
                            }
                        };
                        for i in 0..count {
                            if (i & 0xFFF) == 0xFFF {
                                py.check_signals()?;
                            }
                            let (item, next_p) = read_scalar_payload(
                                py,
                                arr_body,
                                p,
                                *elem_kind,
                                enum_cls.as_ref(),
                                arr_zc,
                            )?;
                            p = next_p;
                            // SAFETY: GIL is held (`py`); `list` is a valid `PyList` and `item` is a valid `PyObject`.
                            unsafe {
                                if ffi::PyList_Append(list.as_ptr(), item.as_ptr()) != 0 {
                                    return Err(PyErr::fetch(py));
                                }
                            }
                        }
                    }

                    if p != arr_body.len() {
                        return Err(decode_err(
                            py,
                            format!("omnibuf: trailing array bytes on field {}", fp.wire_name),
                        ));
                    }
                }
                FieldPlanKind::ArraySubMsg { codec } => {
                    if depth + 1 > MAX_NESTING_DEPTH {
                        return Err(decode_err(
                            py,
                            format!(
                                "omnibuf: array nesting depth {} exceeds {MAX_NESTING_DEPTH}",
                                depth + 1
                            ),
                        ));
                    }
                    let arr_body = dec
                        .read_container(2)
                        .map_err(|e| decode_err(py, e.to_string()))?;
                    let arr_base = zc_owner.map(|(owner, base)| {
                        (
                            owner,
                            base + (arr_body.as_ptr() as usize - data.as_ptr() as usize),
                        )
                    });
                    let (ewt, count, mut p) = parse_array_header(arr_body).ok_or_else(|| {
                        decode_err(
                            py,
                            format!(
                                "omnibuf: invalid submsg array header on field {}",
                                fp.wire_name
                            ),
                        )
                    })?;
                    if ewt != WIRE_SUB_MSG {
                        return Err(decode_err(
                            py,
                            format!(
                                "omnibuf: invalid submsg array header on field {}",
                                fp.wire_name
                            ),
                        ));
                    }
                    let rem = arr_body.len().saturating_sub(p);
                    if count > rem {
                        return Err(decode_err(
                            py,
                            format!(
                                "omnibuf: truncated submsg array payload on field {}",
                                fp.wire_name
                            ),
                        ));
                    }
                    if count > 0 && depth + 2 > MAX_NESTING_DEPTH {
                        return Err(decode_err(
                            py,
                            format!(
                                "omnibuf: nesting depth {} exceeds {MAX_NESTING_DEPTH}",
                                depth + 2
                            ),
                        ));
                    }
                    budget.consume(py, count)?;
                    let sub_c = codec.get();

                    if self.pbpy_mode {
                        let target_list = fp.access.get(py, dst_ptr)?;
                        if !already_seen && target_list.len()? > 0 {
                            target_list.call_method0("clear")?;
                        }
                        for i in 0..count {
                            if (i & 0xFFF) == 0xFFF {
                                py.check_signals()?;
                            }
                            let (elem_slice, next_p) = read_len_slice(arr_body, p, 0)
                                .map_err(|e| decode_err(py, e.to_string()))?;
                            p = next_p;
                            let elem_obj = sub_c.decode_slice_budget(
                                py,
                                elem_slice,
                                DecodeSliceOpts::fresh(depth + 2),
                                budget,
                            )?;
                            target_list.call_method1("append", (elem_obj,))?;
                        }
                    } else if !already_seen {
                        // SAFETY: GIL is held (`py`); `list` has exact length `count` and each index `0..count` is initialized once with an owned reference.
                        unsafe {
                            let list_ptr = ffi::PyList_New(count as ffi::Py_ssize_t);
                            let list = Bound::from_owned_ptr_or_err(py, list_ptr)?;
                            for i in 0..count {
                                if (i & 0xFFF) == 0xFFF {
                                    py.check_signals()?;
                                }
                                let (elem_slice, next_p) = read_len_slice(arr_body, p, 0)
                                    .map_err(|e| decode_err(py, e.to_string()))?;
                                p = next_p;
                                let elem_zc = arr_base.map(|(owner, base)| {
                                    (
                                        owner,
                                        base + (elem_slice.as_ptr() as usize
                                            - arr_body.as_ptr() as usize),
                                    )
                                });
                                let elem_obj = sub_c.decode_slice_budget(
                                    py,
                                    elem_slice,
                                    DecodeSliceOpts {
                                        out: None,
                                        depth: depth + 2,
                                        merge: false,
                                        zc_owner: elem_zc,
                                    },
                                    budget,
                                )?;
                                ffi::PyList_SET_ITEM(
                                    list.as_ptr(),
                                    i as ffi::Py_ssize_t,
                                    elem_obj.into_ptr(),
                                );
                            }
                            fp.access.set_owned(py, dst_ptr, list)?;
                        }
                    } else {
                        let cur_opt = fp.access.get_optional(py, dst_ptr)?;
                        let list = match cur_opt {
                            Some(existing) if existing.is_instance_of::<PyList>() => existing,
                            _ => {
                                let fresh = PyList::empty(py).into_any();
                                fp.access.set(py, dst_ptr, fresh.as_ptr())?;
                                fresh
                            }
                        };
                        for i in 0..count {
                            if (i & 0xFFF) == 0xFFF {
                                py.check_signals()?;
                            }
                            let (elem_slice, next_p) = read_len_slice(arr_body, p, 0)
                                .map_err(|e| decode_err(py, e.to_string()))?;
                            p = next_p;
                            let elem_zc = arr_base.map(|(owner, base)| {
                                (
                                    owner,
                                    base + (elem_slice.as_ptr() as usize
                                        - arr_body.as_ptr() as usize),
                                )
                            });
                            let elem_obj = sub_c.decode_slice_budget(
                                py,
                                elem_slice,
                                DecodeSliceOpts {
                                    out: None,
                                    depth: depth + 2,
                                    merge: false,
                                    zc_owner: elem_zc,
                                },
                                budget,
                            )?;
                            // SAFETY: GIL is held (`py`); `list` is a valid `PyList` and `elem_obj` is a valid `PyObject`.
                            unsafe {
                                if ffi::PyList_Append(list.as_ptr(), elem_obj.as_ptr()) != 0 {
                                    return Err(PyErr::fetch(py));
                                }
                            }
                        }
                    }

                    if p != arr_body.len() {
                        return Err(decode_err(
                            py,
                            format!(
                                "omnibuf: trailing submsg array bytes on field {}",
                                fp.wire_name
                            ),
                        ));
                    }
                }
                FieldPlanKind::Map {
                    key_kind,
                    key_wt,
                    val_wt,
                    val_plan,
                } => {
                    if depth + 1 > MAX_NESTING_DEPTH {
                        return Err(decode_err(
                            py,
                            format!(
                                "omnibuf: map nesting depth {} exceeds {MAX_NESTING_DEPTH}",
                                depth + 1
                            ),
                        ));
                    }
                    let map_body = dec
                        .read_container(3)
                        .map_err(|e| decode_err(py, e.to_string()))?;
                    let map_zc = zc_owner.map(|(owner, base)| {
                        (
                            owner,
                            base + (map_body.as_ptr() as usize - data.as_ptr() as usize),
                        )
                    });
                    let (kwt, vwt, count, mut p) = parse_map_header(map_body).ok_or_else(|| {
                        decode_err(
                            py,
                            format!("omnibuf: invalid map header on field {}", fp.wire_name),
                        )
                    })?;
                    if kwt != *key_wt || vwt != *val_wt {
                        return Err(decode_err(
                            py,
                            format!("omnibuf: invalid map header on field {}", fp.wire_name),
                        ));
                    }
                    budget.consume(py, count)?;

                    if self.pbpy_mode {
                        let target_map = fp.access.get(py, dst_ptr)?;
                        if !already_seen && target_map.len()? > 0 {
                            target_map.call_method0("clear")?;
                        }
                        for i in 0..count {
                            if (i & 0xFFF) == 0xFFF {
                                py.check_signals()?;
                            }
                            let (k_obj, after_k) =
                                read_scalar_payload(py, map_body, p, *key_kind, None, None)?;
                            let (v_obj, after_v) = match val_plan {
                                MapValPlan::Scalar {
                                    kind: vk,
                                    enum_cls: ve,
                                } => read_scalar_payload(
                                    py,
                                    map_body,
                                    after_k,
                                    *vk,
                                    ve.as_ref(),
                                    None,
                                )?,
                                MapValPlan::SubMsg(sub_c) => {
                                    let (v_slice, vp) = read_len_slice(map_body, after_k, 0)
                                        .map_err(|e| decode_err(py, e.to_string()))?;
                                    let msg_v = sub_c.get().decode_slice_budget(
                                        py,
                                        v_slice,
                                        DecodeSliceOpts::fresh(depth + 2),
                                        budget,
                                    )?;
                                    (msg_v, vp)
                                }
                            };
                            p = after_v;
                            target_map.set_item(k_obj, v_obj)?;
                        }
                    } else {
                        let dict_any = if !already_seen {
                            let d = PyDict::new(py).into_any();
                            fp.access.set(py, dst_ptr, d.as_ptr())?;
                            d
                        } else {
                            match fp.access.get_optional(py, dst_ptr)? {
                                Some(existing) if existing.is_instance_of::<PyDict>() => existing,
                                _ => {
                                    let d = PyDict::new(py).into_any();
                                    fp.access.set(py, dst_ptr, d.as_ptr())?;
                                    d
                                }
                            }
                        };
                        for i in 0..count {
                            if (i & 0xFFF) == 0xFFF {
                                py.check_signals()?;
                            }
                            let (k_obj, after_k) =
                                read_scalar_payload(py, map_body, p, *key_kind, None, None)?;
                            let (v_obj, after_v) = match val_plan {
                                MapValPlan::Scalar {
                                    kind: vk,
                                    enum_cls: ve,
                                } => read_scalar_payload(
                                    py,
                                    map_body,
                                    after_k,
                                    *vk,
                                    ve.as_ref(),
                                    map_zc,
                                )?,
                                MapValPlan::SubMsg(sub_c) => {
                                    let (v_slice, vp) = read_len_slice(map_body, after_k, 0)
                                        .map_err(|e| decode_err(py, e.to_string()))?;
                                    let v_zc = map_zc.map(|(owner, base)| {
                                        (
                                            owner,
                                            base + (v_slice.as_ptr() as usize
                                                - map_body.as_ptr() as usize),
                                        )
                                    });
                                    let msg_v = sub_c.get().decode_slice_budget(
                                        py,
                                        v_slice,
                                        DecodeSliceOpts {
                                            out: None,
                                            depth: depth + 2,
                                            merge: false,
                                            zc_owner: v_zc,
                                        },
                                        budget,
                                    )?;
                                    (msg_v, vp)
                                }
                            };
                            p = after_v;
                            // SAFETY: GIL is held (`py`); `dict_any`, `k_obj`, and `v_obj` are valid `PyObject`s.
                            unsafe {
                                if ffi::PyDict_SetItem(
                                    dict_any.as_ptr(),
                                    k_obj.as_ptr(),
                                    v_obj.as_ptr(),
                                ) != 0
                                {
                                    return Err(PyErr::fetch(py));
                                }
                            }
                        }
                    }

                    if p != map_body.len() {
                        return Err(decode_err(
                            py,
                            format!("omnibuf: trailing map bytes on field {}", fp.wire_name),
                        ));
                    }
                }
            }
        }

        if !self.pbpy_mode && (!merge || is_fresh_raw) {
            if inner.fields.len() <= 64 {
                if seen_64 != inner.all_seen_mask_64 {
                    for fp in &inner.fields {
                        if (seen_64 & (1u64 << fp.index)) == 0
                            && let Some(def_val) = fp.make_default(py)?
                        {
                            fp.access.set_owned(py, dst_ptr, def_val)?;
                        }
                    }
                }
            } else {
                for fp in &inner.fields {
                    let was_seen = if fp.index < 64 {
                        (seen_64 & (1u64 << fp.index)) != 0
                    } else {
                        (seen_ext[fp.index >> 6] & (1u64 << (fp.index & 63))) != 0
                    };
                    if !was_seen && let Some(def_val) = fp.make_default(py)? {
                        fp.access.set_owned(py, dst_ptr, def_val)?;
                    }
                }
            }
        }

        Ok(inst)
    }

    #[inline]
    pub(crate) fn marshal_raw<'py>(
        &self,
        py: Python<'py>,
        msg_ptr: *mut ffi::PyObject,
        deterministic: bool,
        self_describing: bool,
    ) -> PyResult<Bound<'py, PyBytes>> {
        if !self_describing
            && let Some(inner) = self.inner.get()
            && inner.fast_slot_encode
        {
            // SAFETY: GIL is held (`py`) and `inner.fast_slot_encode` guarantees `HAS_GIL`.
            return unsafe { self.marshal_fast_rev_or_fallback(py, inner, msg_ptr, deterministic) };
        }
        self.marshal_raw_impl(py, msg_ptr, deterministic, self_describing, true)
    }

    #[cold]
    #[inline(never)]
    fn marshal_raw_impl<'py>(
        &self,
        py: Python<'py>,
        msg_ptr: *mut ffi::PyObject,
        deterministic: bool,
        self_describing: bool,
        allow_fast_root: bool,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let inner = self.inner_plan(py)?;
        TLS_ENCODER.with(|cell| {
            if let Ok(mut enc) = cell.try_borrow_mut() {
                let guard = TlsEncoderTrimGuard(&mut enc);
                guard.0.reset();
                if self_describing {
                    self.write_field0(py, guard.0.buf_mut(), msg_ptr, inner)?;
                }
                self.encode_msg_into_impl(py, guard.0, msg_ptr, deterministic, 0, allow_fast_root)?;
                Ok(PyBytes::new(py, guard.0.as_bytes()))
            } else {
                let mut fallback = Encoder::new(256);
                if self_describing {
                    self.write_field0(py, fallback.buf_mut(), msg_ptr, inner)?;
                }
                self.encode_msg_into_impl(
                    py,
                    &mut fallback,
                    msg_ptr,
                    deterministic,
                    0,
                    allow_fast_root,
                )?;
                Ok(PyBytes::new(py, fallback.as_bytes()))
            }
        })
    }
}

#[inline]
fn lookup_field_index(inner: &CodecInner, fnum: u32) -> Option<usize> {
    let idx = fnum as usize;
    if idx < inner.dense_by_num.len() {
        let mapped = inner.dense_by_num[idx];
        return (mapped != u16::MAX).then_some(usize::from(mapped));
    }
    inner
        .fields
        .binary_search_by_key(&fnum, |f| f.field_num)
        .ok()
}

#[pymethods]
impl CompiledCodec {
    #[new]
    #[pyo3(signature = (cls, type_name, *, fast_alloc=true, pbpy_mode=false))]
    fn new(cls: Py<PyType>, type_name: String, fast_alloc: bool, pbpy_mode: bool) -> Self {
        Self {
            cls,
            type_name,
            req_fast_alloc: fast_alloc,
            pbpy_mode,
            inner: OnceLock::new(),
            recursive: OnceLock::new(),
        }
    }

    #[classmethod]
    fn __class_getitem__<'py>(
        cls: &Bound<'py, PyType>,
        _item: &Bound<'py, PyAny>,
    ) -> Bound<'py, PyType> {
        cls.clone()
    }

    fn set_fields(
        &self,
        py: Python<'_>,
        specs: &Bound<'_, PyList>,
        field0_wire: &Bound<'_, PyBytes>,
    ) -> PyResult<()> {
        if self.inner.get().is_some() {
            return Ok(());
        }
        let cls_bound = self.cls.bind(py);
        let cls_dict = cls_bound.getattr("__dict__")?;
        let n = specs.len();
        let mut fields: Vec<FieldPlan> = Vec::with_capacity(n);
        let mut raw_siblings: Vec<(u32, Vec<u32>)> = Vec::new();
        let mut all_slots = self.req_fast_alloc && !self.pbpy_mode;

        for i in 0..n {
            let item = specs.get_item(i)?;
            let d = item.cast::<PyDict>()?;

            let field_num: u32 = d
                .get_item("number")?
                .ok_or_else(|| encode_err(py, "missing field number"))?
                .extract()?;
            let attr: String = d
                .get_item("attr")?
                .ok_or_else(|| encode_err(py, "missing attr"))?
                .extract()?;
            let wire_name: String = match d.get_item("wire_name")? {
                Some(wn) => wn.extract()?,
                None => attr.clone(),
            };
            let kind_str: String = d
                .get_item("kind")?
                .ok_or_else(|| encode_err(py, "missing kind"))?
                .extract()?;
            let wire_type: u8 = d
                .get_item("wire_type")?
                .ok_or_else(|| encode_err(py, "missing wire_type"))?
                .extract()?;
            let skip_if_none: bool = match d.get_item("skip_if_none")? {
                Some(v) => v.extract()?,
                None => false,
            };
            let pbpy_presence: bool = match d.get_item("pbpy_presence")? {
                Some(v) => v.extract()?,
                None => false,
            };
            let omitempty: bool = match d.get_item("omitempty")? {
                Some(v) => v.extract()?,
                None => false,
            };
            if let Some(sib_obj) = d.get_item("oneof_siblings")? {
                let sib_nums: Vec<u32> = sib_obj.extract()?;
                if !sib_nums.is_empty() {
                    raw_siblings.push((field_num, sib_nums));
                }
            }

            let attr_intern = PyString::intern(py, &attr).unbind();

            let pbpy_oneof_attr: Option<String> = match d.get_item("pbpy_oneof_attr")? {
                Some(v) if !v.is_none() => Some(v.extract()?),
                _ => None,
            };
            let pbpy_oneof_cls: Option<Py<PyAny>> = match d.get_item("pbpy_oneof_cls")? {
                Some(v) if !v.is_none() => Some(v.unbind()),
                _ => None,
            };

            let (access, slot_offset) = if self.pbpy_mode
                && let (Some(oo_attr), Some(oo_cls)) = (pbpy_oneof_attr, pbpy_oneof_cls)
            {
                all_slots = false;
                (
                    FieldAccess::PbpyOneof(PbpyOneofBinding {
                        oneof_attr: PyString::intern(py, &oo_attr).unbind(),
                        case_name: attr_intern.clone_ref(py),
                        oneof_cls: oo_cls,
                        field_attr: PyString::intern(py, "field").unbind(),
                        value_attr: PyString::intern(py, "value").unbind(),
                    }),
                    usize::MAX,
                )
            } else if !self.pbpy_mode
                && let Ok(descr_obj) = cls_dict.get_item(&attr)
            {
                // SAFETY: GIL is held (`py`); `PyMemberDescr_Type` and `PyType_IsSubtype` checks verify descriptor layout and class ownership before reading the offset.
                unsafe {
                    let descr_type = ffi::Py_TYPE(descr_obj.as_ptr());
                    if descr_type == std::ptr::addr_of_mut!(ffi::PyMemberDescr_Type)
                        && let Some(get_fn) = (*descr_type).tp_descr_get
                        && let Some(set_fn) = (*descr_type).tp_descr_set
                    {
                        let member_descr = descr_obj.as_ptr().cast::<ffi::PyMemberDescrObject>();
                        let owner = (*member_descr).d_common.d_type;
                        if ffi::PyType_IsSubtype(cls_bound.as_ptr().cast(), owner) == 0 {
                            return Err(encode_err(
                                py,
                                format!("omnibuf: slot {attr} belongs to an unrelated class"),
                            ));
                        }
                        let d_member = (*member_descr).d_member;
                        let (direct_offset, direct_writable) = if HAS_GIL
                            && !d_member.is_null()
                            && (*d_member).type_code == ffi::Py_T_OBJECT_EX
                            && (*d_member).offset >= 0
                            && ((*d_member).flags & (ffi::Py_RELATIVE_OFFSET | ffi::Py_AUDIT_READ))
                                == 0
                        {
                            let off = (*d_member).offset as usize;
                            let writable = ((*d_member).flags & ffi::Py_READONLY) == 0;
                            (Some(off), writable)
                        } else {
                            (None, false)
                        };
                        let raw_off = direct_offset.unwrap_or(usize::MAX);
                        (
                            FieldAccess::Slot(SlotBinding {
                                descr: descr_obj.unbind(),
                                get_fn,
                                set_fn,
                                cls_ptr: self.cls.as_ptr(),
                                direct_offset,
                                direct_writable,
                            }),
                            raw_off,
                        )
                    } else {
                        all_slots = false;
                        (FieldAccess::Attr(attr_intern.clone_ref(py)), usize::MAX)
                    }
                }
            } else {
                all_slots = false;
                (FieldAccess::Attr(attr_intern.clone_ref(py)), usize::MAX)
            };

            let enum_cls_opt: Option<Py<PyAny>> = match d.get_item("enum_cls")? {
                Some(ec) if !ec.is_none() => Some(ec.unbind()),
                _ => None,
            };

            let plan_kind = match kind_str.as_str() {
                "submsg" => {
                    let sub_c: Py<CompiledCodec> = d
                        .get_item("sub_codec")?
                        .ok_or_else(|| encode_err(py, "missing sub_codec"))?
                        .extract()?;
                    FieldPlanKind::SubMsg { codec: sub_c }
                }
                "array_scalar" | "list_scalar" => {
                    let ek_str: String = d
                        .get_item("elem_kind")?
                        .ok_or_else(|| encode_err(py, "missing elem_kind"))?
                        .extract()?;
                    let elem_kind = ScalarKind::from_name(&ek_str)
                        .ok_or_else(|| encode_err(py, format!("unknown elem_kind {ek_str}")))?;
                    let elem_wt: u8 = d
                        .get_item("elem_wt")?
                        .ok_or_else(|| encode_err(py, "missing elem_wt"))?
                        .extract()?;
                    FieldPlanKind::ArrayScalar {
                        elem_kind,
                        elem_wt,
                        enum_cls: enum_cls_opt,
                    }
                }
                "array_submsg" | "list_submsg" => {
                    let sub_c: Py<CompiledCodec> = d
                        .get_item("sub_codec")?
                        .ok_or_else(|| encode_err(py, "missing sub_codec"))?
                        .extract()?;
                    FieldPlanKind::ArraySubMsg { codec: sub_c }
                }
                "map" => {
                    let kk_str: String = d
                        .get_item("key_kind")?
                        .ok_or_else(|| encode_err(py, "missing key_kind"))?
                        .extract()?;
                    let key_kind = ScalarKind::from_name(&kk_str)
                        .ok_or_else(|| encode_err(py, format!("unknown key_kind {kk_str}")))?;
                    let key_wt: u8 = d
                        .get_item("key_wt")?
                        .ok_or_else(|| encode_err(py, "missing key_wt"))?
                        .extract()?;
                    let vk_str: String = d
                        .get_item("val_kind")?
                        .ok_or_else(|| encode_err(py, "missing val_kind"))?
                        .extract()?;
                    let val_wt: u8 = d
                        .get_item("val_wt")?
                        .ok_or_else(|| encode_err(py, "missing val_wt"))?
                        .extract()?;
                    let val_plan = if vk_str == "submsg" {
                        let sub_c: Py<CompiledCodec> = d
                            .get_item("sub_codec")?
                            .ok_or_else(|| encode_err(py, "missing map sub_codec"))?
                            .extract()?;
                        MapValPlan::SubMsg(sub_c)
                    } else {
                        let vk = ScalarKind::from_name(&vk_str)
                            .ok_or_else(|| encode_err(py, format!("unknown val_kind {vk_str}")))?;
                        MapValPlan::Scalar {
                            kind: vk,
                            enum_cls: enum_cls_opt,
                        }
                    };
                    FieldPlanKind::Map {
                        key_kind,
                        key_wt,
                        val_wt,
                        val_plan,
                    }
                }
                scalar_s => {
                    let sk = ScalarKind::from_name(scalar_s)
                        .ok_or_else(|| encode_err(py, format!("unknown scalar kind {scalar_s}")))?;
                    FieldPlanKind::Scalar {
                        kind: sk,
                        enum_cls: enum_cls_opt,
                    }
                }
            };

            let def_mode: String = match d.get_item("default_mode")? {
                Some(m) => m.extract()?,
                None => "const".to_owned(),
            };
            let default_plan = match def_mode.as_str() {
                "list" => DefaultPlan::EmptyList,
                "dict" => DefaultPlan::EmptyDict,
                "submsg" => {
                    let sub_c: Py<CompiledCodec> = d
                        .get_item("sub_codec")?
                        .ok_or_else(|| encode_err(py, "missing sub_codec for default"))?
                        .extract()?;
                    DefaultPlan::SubMsg(sub_c)
                }
                "factory" => {
                    let fac = d
                        .get_item("default_val")?
                        .ok_or_else(|| encode_err(py, "missing default_val factory"))?;
                    DefaultPlan::Factory(fac.unbind())
                }
                "pbpy" => DefaultPlan::PbpySkip,
                _ => {
                    let val = match d.get_item("default_val")? {
                        Some(v) => v.unbind(),
                        None => py.None(),
                    };
                    DefaultPlan::Const(val)
                }
            };

            let (tag_bytes, tag_len) = encode_tag_inline(field_num, wire_type);
            let (tag_false_bytes, tag_false_len) = encode_tag_inline(field_num, WIRE_BOOL_FALSE);
            let (tag_true_bytes, tag_true_len) = encode_tag_inline(field_num, WIRE_BOOL_TRUE);

            fields.push(FieldPlan {
                index: i,
                field_num,
                attr_str: attr_intern,
                wire_name,
                access,
                slot_offset,
                wire_type,
                tag_bytes,
                tag_len,
                tag_false_bytes,
                tag_false_len,
                tag_true_bytes,
                tag_true_len,
                skip_if_none,
                pbpy_presence,
                omitempty,
                oneof_siblings: Box::new([]),
                kind: plan_kind,
                default_plan,
            });
        }

        fields.sort_by_key(|f| f.field_num);
        for (idx, fp) in fields.iter_mut().enumerate() {
            fp.index = idx;
        }
        for (fnum, sib_nums) in raw_siblings {
            if let Ok(owner_idx) = fields.binary_search_by_key(&fnum, |f| f.field_num) {
                let mut sib_indices = Vec::with_capacity(sib_nums.len());
                for sn in sib_nums {
                    if sn != fnum
                        && let Ok(s_idx) = fields.binary_search_by_key(&sn, |f| f.field_num)
                    {
                        sib_indices.push(s_idx);
                    }
                }
                fields[owner_idx].oneof_siblings = sib_indices.into_boxed_slice();
            }
        }

        let fast_slot_encode = HAS_GIL
            && !self.pbpy_mode
            && fields.len() <= 2048
            && fields.iter().all(|f| {
                f.slot_offset != usize::MAX
                    && f.slot_offset <= usize::from(u16::MAX)
                    && !f.pbpy_presence
                    && !f.omitempty
                    && f.oneof_siblings.is_empty()
                    && f.tag_len <= 4
                    && f.tag_false_len <= 4
                    && !matches!(f.kind, FieldPlanKind::Map { .. })
            });

        let mut fast_encode_fields = Vec::new();
        let mut fast_scalar_budget: u16 = 0;
        if fast_slot_encode {
            fast_encode_fields.reserve_exact(fields.len());
            let mut budget_acc = 0usize;
            // Stored in reverse field order so the reverse stack encoder iterates forward sequentially.
            for fp in fields.iter().rev() {
                let (enc_kind, elem_kind, elem_wt, sub_inner) = match &fp.kind {
                    FieldPlanKind::Scalar { kind, .. } => {
                        let ek = match kind {
                            ScalarKind::Bool => FastEncKind::Bool,
                            ScalarKind::Uint32 => FastEncKind::Uint32,
                            ScalarKind::Uint64 => FastEncKind::Uint64,
                            ScalarKind::Sint32 => FastEncKind::Sint32,
                            ScalarKind::Sint64 => FastEncKind::Sint64,
                            ScalarKind::Enum => FastEncKind::Enum,
                            ScalarKind::Fixed32 => FastEncKind::Fixed32,
                            ScalarKind::Sfixed32 => FastEncKind::Sfixed32,
                            ScalarKind::Fixed64 => FastEncKind::Fixed64,
                            ScalarKind::Sfixed64 => FastEncKind::Sfixed64,
                            ScalarKind::Float32 => FastEncKind::Float32,
                            ScalarKind::Float64 => FastEncKind::Float64,
                            ScalarKind::String | ScalarKind::StrAsBytes => FastEncKind::String,
                            ScalarKind::Bytes => FastEncKind::Bytes,
                            ScalarKind::BytesAsStr => FastEncKind::BytesAsStr,
                        };
                        (ek, ScalarKind::Bool, 0u8, std::ptr::null())
                    }
                    FieldPlanKind::SubMsg { codec } => {
                        let si = codec
                            .get()
                            .inner
                            .get()
                            .filter(|i| i.fast_slot_encode)
                            .map_or(std::ptr::null(), std::ptr::from_ref);
                        (FastEncKind::SubMsg, ScalarKind::Bool, 0u8, si)
                    }
                    FieldPlanKind::ArrayScalar {
                        elem_kind, elem_wt, ..
                    } => (
                        FastEncKind::ArrayScalar,
                        *elem_kind,
                        *elem_wt,
                        std::ptr::null(),
                    ),
                    FieldPlanKind::ArraySubMsg { codec } => {
                        let si = codec
                            .get()
                            .inner
                            .get()
                            .filter(|i| i.fast_slot_encode)
                            .map_or(std::ptr::null(), std::ptr::from_ref);
                        (FastEncKind::ArraySubMsg, ScalarKind::Bool, 0u8, si)
                    }
                    FieldPlanKind::Map { .. } => unreachable!(),
                };
                budget_acc += match enc_kind {
                    FastEncKind::Bool => 4,
                    FastEncKind::Uint32
                    | FastEncKind::Uint64
                    | FastEncKind::Sint32
                    | FastEncKind::Sint64
                    | FastEncKind::Enum
                    | FastEncKind::SubMsg => 13,
                    FastEncKind::Fixed32 | FastEncKind::Sfixed32 | FastEncKind::Float32 => 8,
                    FastEncKind::Fixed64 | FastEncKind::Sfixed64 | FastEncKind::Float64 => 12,
                    FastEncKind::String | FastEncKind::Bytes | FastEncKind::BytesAsStr => 0,
                    FastEncKind::ArrayScalar | FastEncKind::ArraySubMsg => 23,
                };
                let (raw_tag, tag_len) = if enc_kind == FastEncKind::Bool {
                    (fp.tag_false_bytes, fp.tag_false_len)
                } else {
                    (fp.tag_bytes, fp.tag_len)
                };
                // Store tag bytes right-aligned in the top bytes of the LE u32 for branchless reverse writes.
                let tag_le = match tag_len {
                    1 => u32::from_le_bytes([0, 0, 0, raw_tag[0]]),
                    2 => u32::from_le_bytes([0, 0, raw_tag[0], raw_tag[1]]),
                    _ => u32::from_le_bytes([raw_tag[0], raw_tag[1], raw_tag[2], raw_tag[3]]),
                };
                let mut flags = 0u8;
                if fp.skip_if_none {
                    flags |= FEF_SKIP_IF_NONE;
                }
                match &fp.default_plan {
                    DefaultPlan::Const(_) => flags |= FEF_DEFAULT_CONST,
                    DefaultPlan::EmptyList => flags |= FEF_DEFAULT_EMPTY_LIST,
                    DefaultPlan::PbpySkip => flags |= FEF_DEFAULT_PBPY_SKIP,
                    _ => {}
                }
                fast_encode_fields.push(FastEncodeField {
                    sub_inner,
                    tag_le,
                    slot_offset: fp.slot_offset as u16,
                    field_idx: fp.index as u16,
                    tag_len,
                    kind: enc_kind,
                    elem_kind,
                    elem_wt,
                    flags,
                });
            }
            fast_scalar_budget = budget_acc as u16;
        }

        let max_dense = fields
            .iter()
            .filter_map(|f| (f.field_num <= 512).then_some(f.field_num as usize))
            .max()
            .unwrap_or(0);
        let mut dense_by_num = vec![u16::MAX; max_dense + 1];
        for fp in &fields {
            if (fp.field_num as usize) < dense_by_num.len() {
                dense_by_num[fp.field_num as usize] = fp.index as u16;
            }
        }

        let all_seen_mask_64 = if fields.len() >= 64 {
            u64::MAX
        } else if fields.is_empty() {
            0
        } else {
            (1u64 << fields.len()) - 1
        };

        // SAFETY: GIL is held (`py`) and `self.cls` is a valid `PyTypeObject`.
        let tp_alloc = unsafe {
            let cls_ptr = self.cls.as_ptr().cast::<ffi::PyTypeObject>();
            let base_new = ffi::PyBaseObject_Type.tp_new;
            let same_new = match ((*cls_ptr).tp_new, base_new) {
                (Some(a), Some(b)) => std::ptr::fn_addr_eq(a, b),
                _ => false,
            };
            let same_alloc = match (*cls_ptr).tp_alloc {
                Some(a) => std::ptr::fn_addr_eq(a, ffi::PyType_GenericAlloc as ffi::allocfunc),
                None => false,
            };
            let tp_flags = ffi::PyType_GetFlags(cls_ptr);
            if same_new && (tp_flags & ffi::Py_TPFLAGS_IS_ABSTRACT) == 0 && same_alloc {
                (*cls_ptr).tp_alloc
            } else {
                None
            }
        };

        let fast_slot_decode = HAS_GIL
            && !self.pbpy_mode
            && all_slots
            && tp_alloc.is_some()
            && fields.len() <= 64
            && fields.iter().all(|f| {
                f.slot_offset != usize::MAX
                    && f.slot_offset <= usize::from(u16::MAX)
                    && f.oneof_siblings.is_empty()
                    && matches!(&f.access, FieldAccess::Slot(sb) if sb.direct_writable)
            });

        let mut fast_decode_fields = Vec::with_capacity(fields.len());
        let mut fast_tag_map = [u8::MAX; 256];
        if fast_slot_decode {
            for fp in &fields {
                let (fk, elem_kind, elem_wt, has_enum_cls, sub_codec) = match &fp.kind {
                    FieldPlanKind::Scalar { kind, enum_cls } => {
                        let fk = match kind {
                            ScalarKind::Bool => FastKind::Bool,
                            ScalarKind::Uint32 => FastKind::Uint32,
                            ScalarKind::Uint64 => FastKind::Uint64,
                            ScalarKind::Sint32 => FastKind::Sint32,
                            ScalarKind::Sint64 => FastKind::Sint64,
                            ScalarKind::Enum => FastKind::Enum,
                            ScalarKind::Fixed32 => FastKind::Fixed32,
                            ScalarKind::Sfixed32 => FastKind::Sfixed32,
                            ScalarKind::Fixed64 => FastKind::Fixed64,
                            ScalarKind::Sfixed64 => FastKind::Sfixed64,
                            ScalarKind::Float32 => FastKind::Float32,
                            ScalarKind::Float64 => FastKind::Float64,
                            ScalarKind::String | ScalarKind::StrAsBytes => FastKind::String,
                            ScalarKind::Bytes => FastKind::Bytes,
                            ScalarKind::BytesAsStr => FastKind::BytesAsStr,
                        };
                        (
                            fk,
                            ScalarKind::Bool,
                            0u8,
                            enum_cls.is_some(),
                            std::ptr::null(),
                        )
                    }
                    FieldPlanKind::SubMsg { codec } => (
                        FastKind::SubMsg,
                        ScalarKind::Bool,
                        0u8,
                        false,
                        std::ptr::from_ref(codec.get()),
                    ),
                    FieldPlanKind::ArrayScalar {
                        elem_kind,
                        elem_wt,
                        enum_cls,
                    } => (
                        FastKind::ArrayScalar,
                        *elem_kind,
                        *elem_wt,
                        enum_cls.is_some(),
                        std::ptr::null(),
                    ),
                    FieldPlanKind::ArraySubMsg { codec } => (
                        FastKind::ArraySubMsg,
                        ScalarKind::Bool,
                        0u8,
                        false,
                        std::ptr::from_ref(codec.get()),
                    ),
                    FieldPlanKind::Map { .. } => (
                        FastKind::Map,
                        ScalarKind::Bool,
                        0u8,
                        false,
                        std::ptr::null(),
                    ),
                };
                let sub_inner = if !sub_codec.is_null() {
                    // SAFETY: `sub_codec` is a non-null pointer to a `CompiledCodec` kept alive by `fields`.
                    unsafe { (*sub_codec).inner.get() }.map_or(std::ptr::null(), std::ptr::from_ref)
                } else {
                    std::ptr::null()
                };
                let sub_fast_decode =
                    // SAFETY: `sub_inner` is a non-null pointer to a `CodecInner` owned by `sub_codec`.
                    !sub_inner.is_null() && unsafe { (*sub_inner).fast_slot_decode };
                let (expected_tag, tag_mask, tag_len) = if fk == FastKind::Bool {
                    if fp.tag_false_len == 1 {
                        (u16::from(fp.tag_false_bytes[0]), 0xFFFDu16, 1u8)
                    } else if fp.tag_false_len == 2 {
                        (
                            u16::from_le_bytes([fp.tag_false_bytes[0], fp.tag_false_bytes[1]]),
                            0xFFFBu16,
                            2u8,
                        )
                    } else {
                        (0u16, 0xFFFFu16, 0u8)
                    }
                } else if fp.tag_len == 1 {
                    (u16::from(fp.tag_bytes[0]), 0xFFFFu16, 1u8)
                } else if fp.tag_len == 2 {
                    (
                        u16::from_le_bytes([fp.tag_bytes[0], fp.tag_bytes[1]]),
                        0xFFFFu16,
                        2u8,
                    )
                } else {
                    (0u16, 0xFFFFu16, 0u8)
                };
                fast_decode_fields.push(FastDecodeField {
                    slot_offset: fp.slot_offset as u16,
                    expected_tag,
                    tag_mask,
                    tag_len,
                    kind: fk,
                    wire_type: fp.wire_type,
                    elem_kind,
                    elem_wt,
                    has_enum_cls,
                    sub_fast_decode,
                    sub_codec,
                    sub_inner,
                });
                if fp.field_num >= 1 && fp.field_num <= 15 {
                    if fk == FastKind::Bool {
                        fast_tag_map[((fp.field_num << 4) | u32::from(WIRE_BOOL_FALSE)) as usize] =
                            fp.index as u8;
                        fast_tag_map[((fp.field_num << 4) | u32::from(WIRE_BOOL_TRUE)) as usize] =
                            fp.index as u8;
                    } else {
                        fast_tag_map[((fp.field_num << 4) | u32::from(fp.wire_type)) as usize] =
                            fp.index as u8;
                    }
                }
            }
        }

        let _ = self.inner.set(CodecInner {
            fields,
            fast_decode_fields: fast_decode_fields.into_boxed_slice(),
            fast_encode_fields: fast_encode_fields.into_boxed_slice(),
            fast_scalar_budget,
            fast_tag_map,
            dense_by_num,
            field0_wire: field0_wire.as_bytes().to_vec(),
            fast_alloc: self.req_fast_alloc && !self.pbpy_mode,
            fast_slot_encode,
            fast_slot_decode,
            tp_alloc,
            tp_alloc_fn: tp_alloc.unwrap_or(ffi::PyType_GenericAlloc),
            cls_ptr: self.cls.as_ptr().cast::<ffi::PyTypeObject>(),
            empty_str: PyString::intern(py, "").unbind(),
            all_seen_mask_64,
            has_field_intern: PyString::intern(py, "has_field").unbind(),
            clear_field_intern: PyString::intern(py, "clear_field").unbind(),
        });
        Ok(())
    }

    #[pyo3(name = "field0_bytes")]
    pub fn field0_bytes_py<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.field0_bytes())
    }

    #[pyo3(name = "encode_single_field", signature = (fnum, val, *, deterministic=false))]
    pub fn encode_single_field_py<'py>(
        &self,
        py: Python<'py>,
        fnum: u32,
        val: &Bound<'py, PyAny>,
        deterministic: bool,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let mut enc = Encoder::new(64);
        self.encode_single_field(py, &mut enc, fnum, val, deterministic)?;
        Ok(PyBytes::new(py, enc.as_bytes()))
    }

    #[pyo3(signature = (msg, *, deterministic=false, self_describing=false))]
    pub fn marshal<'py>(
        &self,
        py: Python<'py>,
        msg: &Bound<'py, PyAny>,
        deterministic: bool,
        self_describing: bool,
    ) -> PyResult<Bound<'py, PyBytes>> {
        if !self_describing
            && let Some(inner) = self.inner.get()
            && inner.fast_slot_encode
        {
            // SAFETY: GIL is held (`py`) and `inner.fast_slot_encode` guarantees `HAS_GIL`.
            return unsafe {
                self.marshal_fast_rev_or_fallback(py, inner, msg.as_ptr(), deterministic)
            };
        }
        self.marshal_raw_impl(py, msg.as_ptr(), deterministic, self_describing, true)
    }

    #[pyo3(signature = (data, out=None, *, max_elements=None, zero_copy_bytes=false))]
    pub fn unmarshal<'py>(
        &self,
        py: Python<'py>,
        data: &Bound<'py, PyAny>,
        out: Option<&Bound<'py, PyAny>>,
        max_elements: Option<&Bound<'py, PyAny>>,
        zero_copy_bytes: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        if HAS_GIL
            && out.is_none()
            && max_elements.is_none()
            && !zero_copy_bytes
            // SAFETY: GIL is held (`py`) and `data` is a valid `PyObject`.
            && unsafe { ffi::PyBytes_CheckExact(data.as_ptr()) != 0 }
            && let Some(inner) = self.inner.get()
            && inner.fast_slot_decode
        {
            // SAFETY: GIL is held (`py`) and `PyBytes_CheckExact` confirmed `data` is an immutable `PyBytes`.
            let slice = unsafe {
                let obj_ptr = data.as_ptr();
                let len = ffi::PyBytes_Size(obj_ptr) as usize;
                if len == 0 {
                    &[]
                } else {
                    std::slice::from_raw_parts(ffi::PyBytes_AS_STRING(obj_ptr).cast::<u8>(), len)
                }
            };
            let mut budget = DecodeBudget::default_budget();
            // SAFETY: GIL is held (`py`, `HAS_GIL`) and `inner.fast_slot_decode` is true.
            return unsafe {
                self.try_decode_pure_fast_slots_dispatch(py, inner, slice, 0, &mut budget)
            };
        }
        let mut budget = match max_elements {
            Some(obj) => extract_max_elements(py, obj)?,
            None => DecodeBudget::default_budget(),
        };
        if zero_copy_bytes && !self.pbpy_mode {
            let owner = ByteSliceOwner::from_py_any(py, data)?;
            let slice = owner.as_slice(py);
            return self.decode_slice_budget(
                py,
                slice,
                DecodeSliceOpts {
                    out,
                    depth: 0,
                    merge: false,
                    zc_owner: Some((&owner, 0)),
                },
                &mut budget,
            );
        }
        let input = InputBytes::extract(py, data)?;
        self.decode_slice_budget(
            py,
            input.as_slice(),
            DecodeSliceOpts {
                out,
                depth: 0,
                merge: false,
                zc_owner: None,
            },
            &mut budget,
        )
    }

    #[pyo3(signature = (data, out=None, depth=0, merge=false, *, max_elements=None, zero_copy_bytes=false))]
    #[allow(clippy::too_many_arguments)]
    pub fn decode_at<'py>(
        &self,
        py: Python<'py>,
        data: &Bound<'py, PyAny>,
        out: Option<&Bound<'py, PyAny>>,
        depth: usize,
        merge: bool,
        max_elements: Option<&Bound<'py, PyAny>>,
        zero_copy_bytes: bool,
    ) -> PyResult<Bound<'py, PyAny>> {
        let mut budget = match max_elements {
            Some(obj) => extract_max_elements(py, obj)?,
            None => DecodeBudget::default_budget(),
        };
        if zero_copy_bytes && !self.pbpy_mode {
            let owner = ByteSliceOwner::from_py_any(py, data)?;
            let slice = owner.as_slice(py);
            return self.decode_slice_budget(
                py,
                slice,
                DecodeSliceOpts {
                    out,
                    depth,
                    merge,
                    zc_owner: Some((&owner, 0)),
                },
                &mut budget,
            );
        }
        let input = InputBytes::extract(py, data)?;
        self.decode_slice_budget(
            py,
            input.as_slice(),
            DecodeSliceOpts {
                out,
                depth,
                merge,
                zc_owner: None,
            },
            &mut budget,
        )
    }
}

// Keep a bounded cache of owning references. Callers retain their own reference
// while invoking Python, so eviction and reentrant registration cannot invalidate it.
const MAX_CACHED_DATACLASS_CODECS: usize = 128;

fn cache_dataclass_codec(
    _py: Python<'_>,
    cls: &Bound<'_, PyType>,
    codec: &Bound<'_, CompiledCodec>,
) {
    let mut guard = DATACLASS_CODECS.lock().unwrap_or_else(|e| e.into_inner());
    if guard.iter().any(|(c, _)| c.as_ptr() == cls.as_ptr()) {
        return;
    }
    let evicted = if guard.len() == MAX_CACHED_DATACLASS_CODECS {
        let removed = guard.remove(0);
        DATACLASS_CACHE_EPOCH.fetch_add(1, Ordering::AcqRel);
        Some(removed)
    } else {
        None
    };
    guard.push((cls.clone().unbind(), codec.clone().unbind()));
    drop(guard);
    // Dropping Python objects can run finalizers and reenter this cache.
    drop(evicted);
}

#[inline]
fn tls_put_dataclass_codec(cls_key: usize, codec_ptr: usize, epoch: u64) {
    if !HAS_GIL {
        return;
    }
    TLS_DC_CACHE.with(|cell| {
        let cur = cell.get();
        cell.set([(cls_key, codec_ptr, epoch), cur[0], cur[1], cur[2]]);
    });
}

#[cold]
#[inline(never)]
fn resolve_dataclass_codec_slow<'py>(
    py: Python<'py>,
    cls_ptr: *mut ffi::PyTypeObject,
) -> PyResult<Bound<'py, CompiledCodec>> {
    let key = cls_ptr as usize;
    let cls_obj_ptr = cls_ptr.cast::<ffi::PyObject>();
    {
        let guard = DATACLASS_CODECS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, codec)) = guard.iter().rev().find(|(c, _)| c.as_ptr() == cls_obj_ptr) {
            let epoch = DATACLASS_CACHE_EPOCH.load(Ordering::Acquire);
            let bound = codec.bind(py).clone();
            tls_put_dataclass_codec(key, bound.as_ptr() as usize, epoch);
            return Ok(bound);
        }
    }
    let resolver = DATACLASS_RESOLVER
        .get()
        .ok_or_else(|| encode_err(py, "omnibuf: dataclass codec resolver not initialized"))?;
    // SAFETY: GIL is held (`py`) and `cls_obj_ptr` is a valid `PyTypeObject` pointer from `Py_TYPE`.
    let cls_bound = unsafe { Borrowed::from_ptr(py, cls_obj_ptr).cast_unchecked::<PyType>() };
    let resolved = resolver.bind(py).call1((&*cls_bound,))?;
    let codec = resolved.cast::<CompiledCodec>()?.clone();
    cache_dataclass_codec(py, &cls_bound, &codec);
    {
        let guard = DATACLASS_CODECS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((_, cached)) = guard.iter().rev().find(|(c, _)| c.as_ptr() == cls_obj_ptr) {
            let epoch = DATACLASS_CACHE_EPOCH.load(Ordering::Acquire);
            tls_put_dataclass_codec(key, cached.as_ptr() as usize, epoch);
        }
    }
    Ok(codec)
}

#[inline(always)]
fn lookup_or_resolve_dataclass_codec<'py>(
    py: Python<'py>,
    cls_ptr: *mut ffi::PyTypeObject,
) -> PyResult<Bound<'py, CompiledCodec>> {
    if HAS_GIL {
        let key = cls_ptr as usize;
        let epoch = DATACLASS_CACHE_EPOCH.load(Ordering::Acquire);
        let codec_ptr = TLS_DC_CACHE.with(|cell| {
            let entries = cell.get();
            if entries[0].0 == key && entries[0].2 == epoch {
                return entries[0].1;
            }
            if entries[1].0 == key && entries[1].2 == epoch {
                let mut next = entries;
                next.swap(0, 1);
                cell.set(next);
                return entries[1].1;
            }
            if entries[2].0 == key && entries[2].2 == epoch {
                let mut next = entries;
                next.swap(0, 2);
                cell.set(next);
                return entries[2].1;
            }
            if entries[3].0 == key && entries[3].2 == epoch {
                let mut next = entries;
                next.swap(0, 3);
                cell.set(next);
                return entries[3].1;
            }
            0
        });
        if codec_ptr != 0 {
            // SAFETY: Under the GIL, no thread can mutate `DATACLASS_CODECS` or advance
            // `DATACLASS_CACHE_EPOCH` while `py` is held here, so the matching epoch proves
            // `DATACLASS_CODECS` still owns both `cls_ptr` and `codec_ptr`. Cloning into an
            // owning `Bound` keeps the codec alive across subsequent Python callbacks or eviction.
            let bound = unsafe {
                Borrowed::from_ptr(py, codec_ptr as *mut ffi::PyObject)
                    .cast_unchecked::<CompiledCodec>()
                    .to_owned()
            };
            return Ok(bound);
        }
    }
    resolve_dataclass_codec_slow(py, cls_ptr)
}

#[pyfunction]
pub fn register_dataclass_codec_py<'py>(
    py: Python<'py>,
    cls: &Bound<'py, PyType>,
    codec: &Bound<'py, CompiledCodec>,
) {
    cache_dataclass_codec(py, cls, codec);
}

#[pyfunction]
pub fn set_dataclass_resolver_py(resolver: &Bound<'_, PyAny>) {
    let _ = DATACLASS_RESOLVER.set(resolver.clone().unbind());
}

#[pyfunction]
#[pyo3(signature = (msg, *, deterministic=false, self_describing=false))]
pub fn marshal_dataclass_py<'py>(
    py: Python<'py>,
    msg: &Bound<'py, PyAny>,
    deterministic: bool,
    self_describing: bool,
) -> PyResult<Bound<'py, PyBytes>> {
    let msg_ptr = msg.as_ptr();
    // SAFETY: GIL is held (`py`) and `msg_ptr` is a valid non-null `PyObject*`.
    let cls_ptr = unsafe { ffi::Py_TYPE(msg_ptr) };
    let codec = lookup_or_resolve_dataclass_codec(py, cls_ptr)?;
    codec
        .get()
        .marshal_raw(py, msg_ptr, deterministic, self_describing)
}

#[pyfunction]
#[pyo3(signature = (packet, target, *, max_elements=None, zero_copy_bytes=false))]
pub fn unmarshal_dataclass_py<'py>(
    py: Python<'py>,
    packet: &Bound<'py, PyAny>,
    target: &Bound<'py, PyAny>,
    max_elements: Option<&Bound<'py, PyAny>>,
    zero_copy_bytes: bool,
) -> PyResult<Bound<'py, PyAny>> {
    let mut budget = match max_elements {
        Some(obj) => extract_max_elements(py, obj)?,
        None => DecodeBudget::default_budget(),
    };
    let target_ptr = target.as_ptr();
    let is_type = target.is_instance_of::<PyType>();
    let cls_ptr = if is_type {
        target_ptr.cast::<ffi::PyTypeObject>()
    } else {
        // SAFETY: GIL is held (`py`) and `target_ptr` is a valid non-null `PyObject*`.
        unsafe { ffi::Py_TYPE(target_ptr) }
    };
    let codec = lookup_or_resolve_dataclass_codec(py, cls_ptr)?;
    if HAS_GIL
        && is_type
        && max_elements.is_none()
        && !zero_copy_bytes
        // SAFETY: GIL is held (`py`) and `packet` is a valid `PyObject`.
        && unsafe { ffi::PyBytes_CheckExact(packet.as_ptr()) != 0 }
        && let Some(inner) = codec.get().inner.get()
        && inner.fast_slot_decode
    {
        // SAFETY: GIL is held (`py`) and `PyBytes_CheckExact` confirmed `packet` is an immutable `PyBytes`.
        let slice = unsafe {
            let obj_ptr = packet.as_ptr();
            let len = ffi::PyBytes_Size(obj_ptr) as usize;
            if len == 0 {
                &[]
            } else {
                std::slice::from_raw_parts(ffi::PyBytes_AS_STRING(obj_ptr).cast::<u8>(), len)
            }
        };
        // SAFETY: GIL is held (`py`, `HAS_GIL`) and `inner.fast_slot_decode` is true.
        return unsafe {
            codec
                .get()
                .try_decode_pure_fast_slots_dispatch(py, inner, slice, 0, &mut budget)
        };
    }
    let out_inst = if is_type { None } else { Some(target) };
    if zero_copy_bytes {
        let owner = ByteSliceOwner::from_py_any(py, packet)?;
        let slice = owner.as_slice(py);
        return codec.get().decode_slice_budget(
            py,
            slice,
            DecodeSliceOpts {
                out: out_inst,
                depth: 0,
                merge: false,
                zc_owner: Some((&owner, 0)),
            },
            &mut budget,
        );
    }
    let input = InputBytes::extract(py, packet)?;
    codec.get().decode_slice_budget(
        py,
        input.as_slice(),
        DecodeSliceOpts {
            out: out_inst,
            depth: 0,
            merge: false,
            zc_owner: None,
        },
        &mut budget,
    )
}
