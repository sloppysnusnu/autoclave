//! Zero-dependency SIMD/SWAR whole-file prefilter for autoclave.
//!
//! Returns strictly conservative bitflags over raw UTF-8 file bytes (after optional BOM strip):
//! - Bit 0 (`FLAG_INVISIBLE_CANDIDATE`): NUL (0x00), ESC (0x1B), or exact UTF-8 byte sequence
//!   of `INVISIBLE_CHARS_RE` + ZWJ (U+200D).
//! - Bit 1 (`FLAG_PEM_ANCHOR`): case-sensitive `"PRIVATE KEY"`.
//! - Bit 2 (`FLAG_URL_CRED_ANCHOR`): both `"://"` and `"@"` present anywhere in the buffer.
//! - Bit 3 (`FLAG_SECRET_PREFIX`): case-sensitive match of any of the 17 minimal prefixes
//!   covering every branch of `INLINE_SECRET_RE`.

pub const FLAG_INVISIBLE_CANDIDATE: u32 = 1 << 0;
pub const FLAG_PEM_ANCHOR: u32 = 1 << 1;
pub const FLAG_URL_CRED_ANCHOR: u32 = 1 << 2;
pub const FLAG_SECRET_PREFIX: u32 = 1 << 3;
const ALL_FLAGS: u32 =
    FLAG_INVISIBLE_CANDIDATE | FLAG_PEM_ANCHOR | FLAG_URL_CRED_ANCHOR | FLAG_SECRET_PREFIX;

pub const BACKEND_AUTO: u32 = 0;
pub const BACKEND_SWAR: u32 = 1;
pub const BACKEND_AVX2: u32 = 2;

/// FFI entrypoint: scan `ptr[..len]` and return conservative candidate bitflags.
///
/// Safety / soundness:
/// - `len == 0` returns `0` without dereferencing `ptr`.
/// - Null `ptr` with `len > 0` returns `u32::MAX` (conservative all-bits-set fallback).
/// - Wrapped in `catch_unwind` so a panic can never unwind across `extern "C"`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn autoclave_scan_flags(ptr: *const u8, len: usize, backend: u32) -> u32 {
    if len == 0 {
        return 0;
    }
    if ptr.is_null() {
        return u32::MAX;
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // SAFETY: caller guarantees `ptr` is valid for `len` readable bytes.
        let data = unsafe { std::slice::from_raw_parts(ptr, len) };
        scan_dispatch(data, backend)
    }))
    .unwrap_or(u32::MAX)
}

#[inline]
fn scan_dispatch(data: &[u8], backend: u32) -> u32 {
    match backend {
        BACKEND_SWAR => scan_swar(data),
        BACKEND_AVX2 => {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            {
                if std::is_x86_feature_detected!("avx2") {
                    // SAFETY: `avx2` feature verified above.
                    return unsafe { scan_avx2(data) };
                }
            }
            scan_swar(data)
        }
        _ => {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            {
                if std::is_x86_feature_detected!("avx2") {
                    // SAFETY: `avx2` feature verified above.
                    return unsafe { scan_avx2(data) };
                }
            }
            #[cfg(target_arch = "aarch64")]
            {
                if std::arch::is_aarch64_feature_detected!("neon") {
                    // SAFETY: `neon` feature verified above.
                    return unsafe { scan_neon(data) };
                }
            }
            scan_swar(data)
        }
    }
}

/// Exact UTF-8 byte sequence check for `INVISIBLE_CHARS_RE` + `\u200d` (U+200D).
#[inline]
fn is_invisible_utf8_at(data: &[u8], i: usize) -> bool {
    let b0 = data[i];
    match b0 {
        0x00 | 0x1B => true,
        // U+009B (C2 9B), U+00AD (C2 AD)
        0xC2 => i + 1 < data.len() && matches!(data[i + 1], 0x9B | 0xAD),
        // U+034F (CD 8F)
        0xCD => i + 1 < data.len() && data[i + 1] == 0x8F,
        // U+061C (D8 9C)
        0xD8 => i + 1 < data.len() && data[i + 1] == 0x9C,
        // U+115F..=U+1160 (E1 85 9F..=A0), U+180E (E1 A0 8E)
        0xE1 => {
            i + 2 < data.len()
                && ((data[i + 1] == 0x85 && matches!(data[i + 2], 0x9F | 0xA0))
                    || (data[i + 1] == 0xA0 && data[i + 2] == 0x8E))
        }
        // U+200B..=U+200F (E2 80 8B..=8F), U+2028..=U+202E (E2 80 A8..=AE),
        // U+2060..=U+2069 (E2 81 A0..=A9), U+2800 (E2 A0 80)
        0xE2 => {
            i + 2 < data.len()
                && match data[i + 1] {
                    0x80 => matches!(data[i + 2], 0x8B..=0x8F | 0xA8..=0xAE),
                    0x81 => matches!(data[i + 2], 0xA0..=0xA9),
                    0xA0 => data[i + 2] == 0x80,
                    _ => false,
                }
        }
        // U+3164 (E3 85 A4)
        0xE3 => i + 2 < data.len() && data[i + 1] == 0x85 && data[i + 2] == 0xA4,
        // U+FE00..=U+FE0E (EF B8 80..=8E), U+FEFF (EF BB BF), U+FFA0 (EF BE A0)
        0xEF => {
            i + 2 < data.len()
                && match data[i + 1] {
                    0xB8 => matches!(data[i + 2], 0x80..=0x8E),
                    0xBB => data[i + 2] == 0xBF,
                    0xBE => data[i + 2] == 0xA0,
                    _ => false,
                }
        }
        // U+E0000..=U+E007F (F3 A0 80..=81 80..=BF)
        // U+E0100..=U+E01EF (F3 A0 84..=87 80..=BF)
        0xF3 => {
            i + 3 < data.len()
                && data[i + 1] == 0xA0
                && matches!(data[i + 2], 0x80 | 0x81 | 0x84..=0x87)
                && matches!(data[i + 3], 0x80..=0xBF)
        }
        _ => false,
    }
}

/// Verify a 2-byte trigger hit at `data[i]` (`i + 1 < data.len()`).
#[inline]
fn verify_pair_at(data: &[u8], i: usize, flags: &mut u32, seen_css: &mut bool) {
    let b0 = data[i];
    let b1 = data[i + 1];
    match b0 {
        b':' => {
            if !*seen_css && b1 == b'/' && i + 2 < data.len() && data[i + 2] == b'/' {
                *seen_css = true;
            }
        }
        b'P' => {
            if (*flags & FLAG_PEM_ANCHOR) == 0
                && b1 == b'R'
                && data[i..].starts_with(b"PRIVATE KEY")
            {
                *flags |= FLAG_PEM_ANCHOR;
            }
        }
        b'k' => {
            if (*flags & FLAG_SECRET_PREFIX) == 0 {
                if b1 == b'-' && i >= 1 && data[i - 1] == b's' {
                    *flags |= FLAG_SECRET_PREFIX;
                } else if b1 == b'_' && data[i..].starts_with(b"k_live_") {
                    *flags |= FLAG_SECRET_PREFIX;
                }
            }
        }
        b'b' => {
            if (*flags & FLAG_SECRET_PREFIX) == 0
                && b1 == b'_'
                && i >= 5
                && data[i - 5..].starts_with(b"github_pat_")
            {
                *flags |= FLAG_SECRET_PREFIX;
            }
        }
        b'g' => {
            if (*flags & FLAG_SECRET_PREFIX) == 0
                && b1 == b'h'
                && i + 3 < data.len()
                && data[i + 3] == b'_'
                && matches!(data[i + 2], b'p' | b'o' | b'u' | b's' | b'r')
            {
                *flags |= FLAG_SECRET_PREFIX;
            }
        }
        b'x' => {
            if (*flags & FLAG_SECRET_PREFIX) == 0
                && b1 == b'o'
                && i + 2 < data.len()
                && data[i + 2] == b'x'
            {
                *flags |= FLAG_SECRET_PREFIX;
            }
        }
        b'y' => {
            if (*flags & FLAG_SECRET_PREFIX) == 0
                && b1 == b'J'
                && i >= 1
                && data[i - 1] == b'e'
            {
                *flags |= FLAG_SECRET_PREFIX;
            }
        }
        b'G' => {
            if (*flags & FLAG_SECRET_PREFIX) == 0
                && b1 == b'O'
                && data[i..].starts_with(b"GOCSPX-")
            {
                *flags |= FLAG_SECRET_PREFIX;
            }
        }
        b'A' => {
            if (*flags & FLAG_SECRET_PREFIX) == 0 {
                let tail = &data[i..];
                if tail.starts_with(b"AIza")
                    || tail.starts_with(b"AKIA")
                    || tail.starts_with(b"ASIA")
                    || tail.starts_with(b"ABIA")
                    || tail.starts_with(b"ACCA")
                    || tail.starts_with(b"A3T")
                {
                    *flags |= FLAG_SECRET_PREFIX;
                }
            }
        }
        _ => {}
    }
}

/// Exact lead-byte bitmask for bytes in `0xC0..=0xFF` that can start an invisible UTF-8 sequence:
/// `{0xC2, 0xCD, 0xD8, 0xE1, 0xE2, 0xE3, 0xEF, 0xF3}`.
const INV_LEAD_MASK_C0: u64 = (1u64 << (0xC2 - 0xC0))
    | (1u64 << (0xCD - 0xC0))
    | (1u64 << (0xD8 - 0xC0))
    | (1u64 << (0xE1 - 0xC0))
    | (1u64 << (0xE2 - 0xC0))
    | (1u64 << (0xE3 - 0xC0))
    | (1u64 << (0xEF - 0xC0))
    | (1u64 << (0xF3 - 0xC0));

#[inline]
const fn is_invisible_lead_byte(b: u8) -> bool {
    b >= 0xC0 && ((INV_LEAD_MASK_C0 >> (b - 0xC0)) & 1) != 0
}

#[inline]
const fn swar_repeat(b: u8) -> u64 {
    (b as u64) * 0x0101_0101_0101_0101u64
}

#[inline]
const fn swar_has_zero(x: u64) -> u64 {
    x.wrapping_sub(0x0101_0101_0101_0101u64) & !x & 0x8080_8080_8080_8080u64
}

/// Process one 8-byte SWAR lane at `base_pos` with `valid_len` in `1..=8`.
/// `w0` holds bytes `base_pos..base_pos+8` (zero-padded beyond `valid_len`).
/// `w1` holds bytes `base_pos+1..base_pos+9` (zero-padded beyond `valid_len`).
#[inline]
fn swar_step_8(
    data: &[u8],
    base_pos: usize,
    valid_mask: u64,
    pair_valid_mask: u64,
    w0: u64,
    w1: u64,
    flags: &mut u32,
    seen_at: &mut bool,
    seen_css: &mut bool,
) {
    // 1. NUL (0x00), ESC (0x1B), and invisible UTF-8 lead bytes only
    if (*flags & FLAG_INVISIBLE_CANDIDATE) == 0 {
        let ctl = (swar_has_zero(w0) | swar_has_zero(w0 ^ swar_repeat(0x1B))) & valid_mask;
        if ctl != 0 {
            *flags |= FLAG_INVISIBLE_CANDIDATE;
        } else {
            let mut non_ascii = w0 & valid_mask;
            while non_ascii != 0 {
                let lane = (non_ascii.trailing_zeros() / 8) as usize;
                non_ascii &= non_ascii - 1;
                let idx = base_pos + lane;
                if is_invisible_lead_byte(data[idx]) && is_invisible_utf8_at(data, idx) {
                    *flags |= FLAG_INVISIBLE_CANDIDATE;
                    break;
                }
            }
        }
    }

    // 2. '@' for URL cred anchor
    if !*seen_at && (swar_has_zero(w0 ^ swar_repeat(b'@')) & valid_mask) != 0 {
        *seen_at = true;
    }

    // 3. 2-byte pair candidates
    if pair_valid_mask == 0 {
        return;
    }

    let m_k = swar_has_zero(w0 ^ swar_repeat(b'k'))
        & (swar_has_zero(w1 ^ swar_repeat(b'-')) | swar_has_zero(w1 ^ swar_repeat(b'_')));
    let m_gh = swar_has_zero(w0 ^ swar_repeat(b'g')) & swar_has_zero(w1 ^ swar_repeat(b'h'));
    let m_b = swar_has_zero(w0 ^ swar_repeat(b'b')) & swar_has_zero(w1 ^ swar_repeat(b'_'));
    let m_xo = swar_has_zero(w0 ^ swar_repeat(b'x')) & swar_has_zero(w1 ^ swar_repeat(b'o'));
    let m_yj = swar_has_zero(w0 ^ swar_repeat(b'y')) & swar_has_zero(w1 ^ swar_repeat(b'J'));
    let m_go = swar_has_zero(w0 ^ swar_repeat(b'G')) & swar_has_zero(w1 ^ swar_repeat(b'O'));
    let m_pr = swar_has_zero(w0 ^ swar_repeat(b'P')) & swar_has_zero(w1 ^ swar_repeat(b'R'));
    let m_cs = swar_has_zero(w0 ^ swar_repeat(b':')) & swar_has_zero(w1 ^ swar_repeat(b'/'));
    let m_a = swar_has_zero(w0 ^ swar_repeat(b'A'))
        & (swar_has_zero(w1 ^ swar_repeat(b'I'))
            | swar_has_zero(w1 ^ swar_repeat(b'K'))
            | swar_has_zero(w1 ^ swar_repeat(b'S'))
            | swar_has_zero(w1 ^ swar_repeat(b'B'))
            | swar_has_zero(w1 ^ swar_repeat(b'C'))
            | swar_has_zero(w1 ^ swar_repeat(b'3')));

    let mut hits = (m_k | m_gh | m_b | m_xo | m_yj | m_go | m_pr | m_cs | m_a) & pair_valid_mask;
    while hits != 0 {
        let lane = (hits.trailing_zeros() / 8) as usize;
        hits &= hits - 1;
        verify_pair_at(data, base_pos + lane, flags, seen_css);
    }
}

/// Portable 64-bit SWAR scanner (64B chunks + zero-padded `[u8; 64]` tail buffer).
fn scan_swar(data: &[u8]) -> u32 {
    const FULL_MASK: u64 = 0x8080_8080_8080_8080u64;
    let len = data.len();
    let mut flags: u32 = 0;
    let mut seen_at = false;
    let mut seen_css = false;
    let mut pos: usize = 0;

    // Main loop: process 64 bytes per iteration while `pos + 65 <= len`
    // so `w1` at `pos + 56..pos + 64` can read `data[pos + 64]` without over-reading.
    while pos + 65 <= len {
        let mut off = 0usize;
        while off < 64 {
            let p = pos + off;
            let w0 = u64::from_le_bytes(data[p..p + 8].try_into().unwrap());
            let w1 = (w0 >> 8) | ((data[p + 8] as u64) << 56);
            swar_step_8(
                data,
                p,
                FULL_MASK,
                FULL_MASK,
                w0,
                w1,
                &mut flags,
                &mut seen_at,
                &mut seen_css,
            );
            off += 8;
        }
        if seen_at && seen_css {
            flags |= FLAG_URL_CRED_ANCHOR;
        }
        if flags == ALL_FLAGS {
            return flags;
        }
        pos += 64;
    }

    // Tail: `1..=64` bytes copied into a zero-padded stack `[u8; 64]` buffer.
    let rem = len - pos;
    if rem > 0 {
        let mut tail = [0u8; 64];
        tail[..rem].copy_from_slice(&data[pos..len]);
        let mut off = 0usize;
        while off < rem {
            let base_pos = pos + off;
            let valid = (rem - off).min(8);
            let valid_mask: u64 = if valid >= 8 {
                FULL_MASK
            } else {
                FULL_MASK >> ((8 - valid) * 8)
            };
            let pair_len = len.saturating_sub(1).saturating_sub(base_pos).min(valid);
            let pair_valid_mask: u64 = if pair_len == 0 {
                0
            } else if pair_len >= 8 {
                FULL_MASK
            } else {
                FULL_MASK >> ((8 - pair_len) * 8)
            };
            let w0 = u64::from_le_bytes(tail[off..off + 8].try_into().unwrap());
            let next_b = if off + 8 < 64 { tail[off + 8] } else { 0 };
            let w1 = (w0 >> 8) | ((next_b as u64) << 56);
            swar_step_8(
                data,
                base_pos,
                valid_mask,
                pair_valid_mask,
                w0,
                w1,
                &mut flags,
                &mut seen_at,
                &mut seen_css,
            );
            off += 8;
        }
    }

    if seen_at && seen_css {
        flags |= FLAG_URL_CRED_ANCHOR;
    }
    flags
}

// ============================================================================
// x86 / x86_64 AVX2 2-byte nibble-LUT scanner
// ============================================================================
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
#[target_feature(enable = "avx2")]
fn scan_avx2(data: &[u8]) -> u32 {
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    // Pair class bit assignments (8 bits):
    // bit 0 (0x01): b0 in {'k'(0x6B), 'b'(0x62)}  & b1 in {'-'(0x2D), '_'(0x5F)}
    // bit 1 (0x02): b0 == 'A'(0x41)               & b1 in {'I'(0x49),'K'(0x4B),'S'(0x53),'B'(0x42),'C'(0x43),'3'(0x33)}
    // bit 2 (0x04): b0 == 'g'(0x67)               & b1 == 'h'(0x68)
    // bit 3 (0x08): b0 == 'x'(0x78)               & b1 == 'o'(0x6F)
    // bit 4 (0x10): b0 == 'y'(0x79)               & b1 == 'J'(0x4A)
    // bit 5 (0x20): b0 == 'G'(0x47)               & b1 == 'O'(0x4F)
    // bit 6 (0x40): b0 == 'P'(0x50)               & b1 == 'R'(0x52)
    // bit 7 (0x80): b0 == ':'(0x3A)               & b1 == '/'(0x2F)
    const C0_LO_16: [u8; 16] = [
        0x40, // 0x0: P(0x50)
        0x02, // 0x1: A(0x41)
        0x01, // 0x2: b(0x62)
        0x00, // 0x3
        0x00, // 0x4
        0x00, // 0x5
        0x00, // 0x6
        0x24, // 0x7: g(0x67)=0x04 | G(0x47)=0x20
        0x08, // 0x8: x(0x78)
        0x10, // 0x9: y(0x79)
        0x80, // 0xA: :(0x3A)
        0x01, // 0xB: k(0x6B)
        0x00, // 0xC
        0x00, // 0xD
        0x00, // 0xE
        0x00, // 0xF
    ];
    const C0_HI_16: [u8; 16] = [
        0x00, // 0x00
        0x00, // 0x10
        0x00, // 0x20
        0x80, // 0x30: :(0x3A)
        0x22, // 0x40: A(0x41)=0x02 | G(0x47)=0x20
        0x40, // 0x50: P(0x50)
        0x05, // 0x60: b(0x62)=0x01 | g(0x67)=0x04 | k(0x6B)=0x01
        0x18, // 0x70: x(0x78)=0x08 | y(0x79)=0x10
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    const C1_LO_16: [u8; 16] = [
        0x00, // 0x0
        0x00, // 0x1
        0x42, // 0x2: B(0x42)=0x02 | R(0x52)=0x40
        0x02, // 0x3: 3(0x33)=0x02 | C(0x43)=0x02 | S(0x53)=0x02
        0x00, // 0x4
        0x00, // 0x5
        0x00, // 0x6
        0x00, // 0x7
        0x04, // 0x8: h(0x68)
        0x02, // 0x9: I(0x49)
        0x10, // 0xA: J(0x4A)
        0x02, // 0xB: K(0x4B)
        0x00, // 0xC
        0x01, // 0xD: -(0x2D)
        0x00, // 0xE
        0xA9, // 0xF: _(0x5F)=0x01 | o(0x6F)=0x08 | O(0x4F)=0x20 | /(0x2F)=0x80
    ];
    const C1_HI_16: [u8; 16] = [
        0x00, // 0x00
        0x00, // 0x10
        0x81, // 0x20: -(0x2D)=0x01 | /(0x2F)=0x80
        0x02, // 0x30: 3(0x33)
        0x32, // 0x40: B,C,I,K=0x02 | J(0x4A)=0x10 | O(0x4F)=0x20
        0x43, // 0x50: _(0x5F)=0x01 | S(0x53)=0x02 | R(0x52)=0x40
        0x0C, // 0x60: h(0x68)=0x04 | o(0x6F)=0x08
        0x00, // 0x70
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    // Invisible UTF-8 lead-byte LUT: {0xC2, 0xCD, 0xD8, 0xE1, 0xE2, 0xE3, 0xEF, 0xF3}.
    const INV_LO_16: [u8; 16] = [
        0x00, 0x08, 0x11, 0xA0, 0x00, 0x00, 0x00, 0x00,
        0x04, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x40,
    ];
    const INV_HI_16: [u8; 16] = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x03, 0x04, 0x78, 0x80,
    ];

    let c0_lo = _mm256_broadcastsi128_si256(unsafe { _mm_loadu_si128(C0_LO_16.as_ptr() as *const __m128i) });
    let c0_hi = _mm256_broadcastsi128_si256(unsafe { _mm_loadu_si128(C0_HI_16.as_ptr() as *const __m128i) });
    let c1_lo = _mm256_broadcastsi128_si256(unsafe { _mm_loadu_si128(C1_LO_16.as_ptr() as *const __m128i) });
    let c1_hi = _mm256_broadcastsi128_si256(unsafe { _mm_loadu_si128(C1_HI_16.as_ptr() as *const __m128i) });
    let inv_lo = _mm256_broadcastsi128_si256(unsafe { _mm_loadu_si128(INV_LO_16.as_ptr() as *const __m128i) });
    let inv_hi = _mm256_broadcastsi128_si256(unsafe { _mm_loadu_si128(INV_HI_16.as_ptr() as *const __m128i) });
    let low_nib = _mm256_set1_epi8(0x0F);
    let zero = _mm256_setzero_si256();
    let v_esc = _mm256_set1_epi8(0x1B);
    let v_at = _mm256_set1_epi8(b'@' as i8);

    let len = data.len();
    let mut flags: u32 = 0;
    let mut seen_at = false;
    let mut seen_css = false;
    let mut pos: usize = 0;

    macro_rules! check_invis_non_ascii {
        ($v0:expr, $base_pos:expr, $mask:expr) => {{
            let v0 = $v0;
            let lo = _mm256_and_si256(v0, low_nib);
            let hi = _mm256_and_si256(_mm256_srli_epi16(v0, 4), low_nib);
            let lead = _mm256_and_si256(
                _mm256_shuffle_epi8(inv_lo, lo),
                _mm256_shuffle_epi8(inv_hi, hi),
            );
            let mut hits = (!(_mm256_movemask_epi8(_mm256_cmpeq_epi8(lead, zero)) as u32)) & $mask;
            while hits != 0 {
                let lane = hits.trailing_zeros() as usize;
                hits &= hits - 1;
                if is_invisible_utf8_at(data, $base_pos + lane) {
                    flags |= FLAG_INVISIBLE_CANDIDATE;
                    break;
                }
            }
        }};
    }

    macro_rules! pair_hits_32 {
        ($v0:expr, $v1:expr) => {{
            let v0 = $v0;
            let v1 = $v1;
            let v0_lo = _mm256_and_si256(v0, low_nib);
            let v0_hi = _mm256_and_si256(_mm256_srli_epi16(v0, 4), low_nib);
            let cl0 = _mm256_and_si256(
                _mm256_shuffle_epi8(c0_lo, v0_lo),
                _mm256_shuffle_epi8(c0_hi, v0_hi),
            );

            let v1_lo = _mm256_and_si256(v1, low_nib);
            let v1_hi = _mm256_and_si256(_mm256_srli_epi16(v1, 4), low_nib);
            let cl1 = _mm256_and_si256(
                _mm256_shuffle_epi8(c1_lo, v1_lo),
                _mm256_shuffle_epi8(c1_hi, v1_hi),
            );

            let both = _mm256_and_si256(cl0, cl1);
            !(_mm256_movemask_epi8(_mm256_cmpeq_epi8(both, zero)) as u32)
        }};
    }

    macro_rules! step32 {
        ($base_pos:expr, $valid_len:expr, $v0:expr, $v1:expr) => {{
            let base_pos: usize = $base_pos;
            let valid_len: usize = $valid_len;
            let v0 = $v0;
            let v1 = $v1;
            let valid_mask: u32 = if valid_len >= 32 {
                u32::MAX
            } else {
                (1u32 << valid_len) - 1
            };

            if (flags & FLAG_INVISIBLE_CANDIDATE) == 0 {
                let ctl = _mm256_or_si256(_mm256_cmpeq_epi8(v0, zero), _mm256_cmpeq_epi8(v0, v_esc));
                if ((_mm256_movemask_epi8(ctl) as u32) & valid_mask) != 0 {
                    flags |= FLAG_INVISIBLE_CANDIDATE;
                } else if ((_mm256_movemask_epi8(v0) as u32) & valid_mask) != 0 {
                    check_invis_non_ascii!(v0, base_pos, valid_mask);
                }
            }

            if !seen_at && ((_mm256_movemask_epi8(_mm256_cmpeq_epi8(v0, v_at)) as u32) & valid_mask) != 0 {
                seen_at = true;
            }

            let pair_len = len.saturating_sub(1).saturating_sub(base_pos).min(valid_len);
            if pair_len > 0 {
                let pair_mask: u32 = if pair_len >= 32 {
                    u32::MAX
                } else {
                    (1u32 << pair_len) - 1
                };
                let mut hits = pair_hits_32!(v0, v1) & pair_mask;
                while hits != 0 {
                    let lane = hits.trailing_zeros() as usize;
                    hits &= hits - 1;
                    verify_pair_at(data, base_pos + lane, &mut flags, &mut seen_css);
                }
            }
        }};
    }

    // Specialized 64-byte main loop: single 32B load per chunk, cross-lane alignr for shifted `v1`,
    // and combined 64B mask checks to minimize branch overhead on clean files.
    while pos + 96 <= len {
        let p = unsafe { data.as_ptr().add(pos) };
        let v0a = unsafe { _mm256_loadu_si256(p as *const __m256i) };
        let v0b = unsafe { _mm256_loadu_si256(p.add(32) as *const __m256i) };
        let v0c = unsafe { _mm256_loadu_si256(p.add(64) as *const __m256i) };
        let v1a = _mm256_alignr_epi8(_mm256_permute2x128_si256(v0a, v0b, 0x21), v0a, 1);
        let v1b = _mm256_alignr_epi8(_mm256_permute2x128_si256(v0b, v0c, 0x21), v0b, 1);

        if (flags & FLAG_INVISIBLE_CANDIDATE) == 0 {
            let ctl_a = _mm256_or_si256(_mm256_cmpeq_epi8(v0a, zero), _mm256_cmpeq_epi8(v0a, v_esc));
            let ctl_b = _mm256_or_si256(_mm256_cmpeq_epi8(v0b, zero), _mm256_cmpeq_epi8(v0b, v_esc));
            if _mm256_movemask_epi8(_mm256_or_si256(ctl_a, ctl_b)) != 0 {
                flags |= FLAG_INVISIBLE_CANDIDATE;
            } else {
                let na_a = _mm256_movemask_epi8(v0a) as u32;
                let na_b = _mm256_movemask_epi8(v0b) as u32;
                if (na_a | na_b) != 0 {
                    if na_a != 0 {
                        check_invis_non_ascii!(v0a, pos, u32::MAX);
                    }
                    if (flags & FLAG_INVISIBLE_CANDIDATE) == 0 && na_b != 0 {
                        check_invis_non_ascii!(v0b, pos + 32, u32::MAX);
                    }
                }
            }
        }

        if !seen_at {
            let at_both = _mm256_or_si256(
                _mm256_cmpeq_epi8(v0a, v_at),
                _mm256_cmpeq_epi8(v0b, v_at),
            );
            if _mm256_movemask_epi8(at_both) != 0 {
                seen_at = true;
            }
        }

        let mut hits: u64 = (pair_hits_32!(v0a, v1a) as u64) | ((pair_hits_32!(v0b, v1b) as u64) << 32);
        while hits != 0 {
            let lane = hits.trailing_zeros() as usize;
            hits &= hits - 1;
            verify_pair_at(data, pos + lane, &mut flags, &mut seen_css);
        }

        if seen_at && seen_css {
            flags |= FLAG_URL_CRED_ANCHOR;
        }
        if flags == ALL_FLAGS {
            return flags;
        }
        pos += 64;
    }

    // Remaining >= 65 bytes (single 64B chunk)
    if pos + 65 <= len {
        let p = unsafe { data.as_ptr().add(pos) };
        let v0a = unsafe { _mm256_loadu_si256(p as *const __m256i) };
        let v0b = unsafe { _mm256_loadu_si256(p.add(32) as *const __m256i) };
        let v1a = _mm256_alignr_epi8(_mm256_permute2x128_si256(v0a, v0b, 0x21), v0a, 1);
        let v1b = unsafe { _mm256_loadu_si256(p.add(33) as *const __m256i) };
        step32!(pos, 32, v0a, v1a);
        step32!(pos + 32, 32, v0b, v1b);
        if seen_at && seen_css {
            flags |= FLAG_URL_CRED_ANCHOR;
        }
        if flags == ALL_FLAGS {
            return flags;
        }
        pos += 64;
    }

    // Zero-padded tail buffer (64 bytes + 1 zero sentinel for shifted `v1` load).
    let rem = len - pos;
    if rem > 0 {
        let mut tail = [0u8; 65];
        tail[..rem].copy_from_slice(&data[pos..len]);
        let tp = tail.as_ptr();
        let v0a = unsafe { _mm256_loadu_si256(tp as *const __m256i) };
        let v1a = unsafe { _mm256_loadu_si256(tp.add(1) as *const __m256i) };
        step32!(pos, rem.min(32), v0a, v1a);
        if rem > 32 {
            let v0b = unsafe { _mm256_loadu_si256(tp.add(32) as *const __m256i) };
            let v1b = unsafe { _mm256_loadu_si256(tp.add(33) as *const __m256i) };
            step32!(pos + 32, rem - 32, v0b, v1b);
        }
    }

    if seen_at && seen_css {
        flags |= FLAG_URL_CRED_ANCHOR;
    }
    flags
}

// ============================================================================
// ARM64 NEON scanner (optional tier, no `aes` / `pclmulqdq` gating)
// ============================================================================
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn scan_neon(data: &[u8]) -> u32 {
    // Delegate to portable SWAR until NEON hardware verification is available;
    // keeps aarch64 builds warning-free and strictly parity-guaranteed.
    scan_swar(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scalar_oracle(data: &[u8]) -> u32 {
        let mut flags = 0u32;
        let mut seen_at = false;
        let mut seen_css = false;
        for i in 0..data.len() {
            if is_invisible_utf8_at(data, i) {
                flags |= FLAG_INVISIBLE_CANDIDATE;
            }
            if data[i] == b'@' {
                seen_at = true;
            }
            if i + 1 < data.len() {
                verify_pair_at(data, i, &mut flags, &mut seen_css);
            }
        }
        if seen_at && seen_css {
            flags |= FLAG_URL_CRED_ANCHOR;
        }
        flags
    }

    fn assert_all_backends(data: &[u8], expected: u32) {
        let oracle = scalar_oracle(data);
        assert_eq!(oracle, expected, "oracle mismatch");
        let swar = scan_dispatch(data, BACKEND_SWAR);
        assert_eq!(swar, expected, "SWAR mismatch");
        let auto = scan_dispatch(data, BACKEND_AUTO);
        assert_eq!(auto, expected, "AUTO mismatch");
        let avx2 = scan_dispatch(data, BACKEND_AVX2);
        assert_eq!(avx2, expected, "AVX2 mismatch");
    }

    #[test]
    fn test_empty_and_null_guards() {
        assert_eq!(unsafe { autoclave_scan_flags(std::ptr::null(), 0, 0) }, 0);
        assert_eq!(unsafe { autoclave_scan_flags(std::ptr::null(), 10, 0) }, u32::MAX);
        assert_all_backends(b"", 0);
        assert_all_backends(b"hello world, normal ASCII prose 1234567890", 0);
    }

    #[test]
    fn test_all_17_secret_prefixes_across_64b_boundaries() {
        let prefixes: &[&[u8]] = &[
            b"sk-",
            b"ghp_",
            b"gho_",
            b"ghu_",
            b"ghs_",
            b"ghr_",
            b"github_pat_",
            b"xox",
            b"k_live_",
            b"AIza",
            b"GOCSPX-",
            b"AKIA",
            b"ASIA",
            b"ABIA",
            b"ACCA",
            b"A3T",
            b"eyJ",
        ];
        for &pfx in prefixes {
            for &offset in &[0usize, 1, 30, 31, 32, 60, 61, 62, 63, 64, 65, 66, 127] {
                let mut buf = vec![b' '; offset];
                buf.extend_from_slice(pfx);
                assert_all_backends(&buf, FLAG_SECRET_PREFIX);
                buf.extend_from_slice(b"   trailing   ");
                assert_all_backends(&buf, FLAG_SECRET_PREFIX);
            }
        }
    }

    #[test]
    fn test_pem_and_url_cred_across_boundaries() {
        for &offset in &[0usize, 60, 61, 62, 63, 64, 65, 66] {
            let mut pem = vec![b'a'; offset];
            pem.extend_from_slice(b"PRIVATE KEY");
            assert_all_backends(&pem, FLAG_PEM_ANCHOR);

            let mut url = vec![b'a'; offset];
            url.extend_from_slice(b"://");
            assert_all_backends(&url, 0);
            url.push(b'@');
            assert_all_backends(&url, FLAG_URL_CRED_ANCHOR);
        }
    }

    #[test]
    fn test_invisible_chars_and_normal_utf8() {
        // Normal UTF-8 (smart quotes, em-dash, emoji, CJK, accented) must NOT trigger invisible bit
        let normal = "Hello \u{2014} \u{201C}world\u{201D} \u{00E9} \u{4E2D}\u{6587} \u{1F600}".repeat(20);
        assert_all_backends(normal.as_bytes(), 0);

        // Every invisible sequence must trigger at every boundary offset
        let samples: &[&[u8]] = &[
            b"\x00",
            b"\x1b",
            "\u{009b}".as_bytes(),
            "\u{00ad}".as_bytes(),
            "\u{034f}".as_bytes(),
            "\u{061c}".as_bytes(),
            "\u{115f}".as_bytes(),
            "\u{1160}".as_bytes(),
            "\u{180e}".as_bytes(),
            "\u{200b}".as_bytes(),
            "\u{200c}".as_bytes(),
            "\u{200d}".as_bytes(),
            "\u{200e}".as_bytes(),
            "\u{200f}".as_bytes(),
            "\u{2028}".as_bytes(),
            "\u{2029}".as_bytes(),
            "\u{202a}".as_bytes(),
            "\u{202e}".as_bytes(),
            "\u{2060}".as_bytes(),
            "\u{2069}".as_bytes(),
            "\u{2800}".as_bytes(),
            "\u{3164}".as_bytes(),
            "\u{fe00}".as_bytes(),
            "\u{fe0e}".as_bytes(),
            "\u{feff}".as_bytes(),
            "\u{ffa0}".as_bytes(),
            "\u{e0000}".as_bytes(),
            "\u{e007f}".as_bytes(),
            "\u{e0100}".as_bytes(),
            "\u{e01ef}".as_bytes(),
        ];
        for &s in samples {
            for &offset in &[0usize, 61, 62, 63, 64, 65, 66] {
                let mut buf = vec![b'x'; offset];
                buf.extend_from_slice(s);
                assert_all_backends(&buf, FLAG_INVISIBLE_CANDIDATE);
            }
        }
    }

    #[test]
    fn test_after_embedded_nul() {
        let mut buf = vec![b' '; 70];
        buf[10] = 0;
        buf.extend_from_slice(b"ghp_1234567890");
        assert_all_backends(&buf, FLAG_INVISIBLE_CANDIDATE | FLAG_SECRET_PREFIX);
    }
}
