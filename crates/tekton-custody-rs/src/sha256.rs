//! Zero-dependency FIPS 180-4 SHA-256 implementation in pure safe Rust.
//!
//! Uses a rolling 16-word message schedule with unrolled rounds so `rustc -O` keeps
//! the entire working state (`a..h` + `w[0..16]`) in CPU registers with zero bounds checks.
//! Verified byte-for-byte against NIST FIPS 180-4 test vectors and Node.js `node:crypto`.

const INITIAL_STATE: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Streaming FIPS 180-4 SHA-256 hasher.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: INITIAL_STATE,
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);

        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buf;
            compress(&mut self.state, &block);
            self.buf_len = 0;
            data = &data[need..];
        }

        let mut chunks = data.chunks_exact(64);
        for chunk in &mut chunks {
            let block: &[u8; 64] = chunk.try_into().expect("64-byte chunk");
            compress(&mut self.state, block);
        }

        let rem = chunks.remainder();
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;

        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            compress(&mut self.state, &block);
            self.buf_len = 0;
        }

        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        compress(&mut self.state, &block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn finalize_hex(self) -> String {
        to_hex(&self.finalize())
    }
}

macro_rules! sha256_round {
    ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $k:expr, $w:expr) => {{
        let s1 = $e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25);
        let ch = ($e & $f) ^ ((!$e) & $g);
        let t1 = $h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add($k)
            .wrapping_add($w);
        let s0 = $a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22);
        let maj = ($a & $b) ^ ($a & $c) ^ ($b & $c);
        $d = $d.wrapping_add(t1);
        $h = t1.wrapping_add(s0.wrapping_add(maj));
    }};
}

macro_rules! sha256_sched {
    ($w:ident, $i:expr) => {{
        let w15 = $w[($i + 1) & 15];
        let w2 = $w[($i + 14) & 15];
        let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
        let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
        $w[$i] = $w[$i]
            .wrapping_add(s0)
            .wrapping_add($w[($i + 9) & 15])
            .wrapping_add(s1);
        $w[$i]
    }};
}

#[inline(always)]
fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [
        u32::from_be_bytes([block[0], block[1], block[2], block[3]]),
        u32::from_be_bytes([block[4], block[5], block[6], block[7]]),
        u32::from_be_bytes([block[8], block[9], block[10], block[11]]),
        u32::from_be_bytes([block[12], block[13], block[14], block[15]]),
        u32::from_be_bytes([block[16], block[17], block[18], block[19]]),
        u32::from_be_bytes([block[20], block[21], block[22], block[23]]),
        u32::from_be_bytes([block[24], block[25], block[26], block[27]]),
        u32::from_be_bytes([block[28], block[29], block[30], block[31]]),
        u32::from_be_bytes([block[32], block[33], block[34], block[35]]),
        u32::from_be_bytes([block[36], block[37], block[38], block[39]]),
        u32::from_be_bytes([block[40], block[41], block[42], block[43]]),
        u32::from_be_bytes([block[44], block[45], block[46], block[47]]),
        u32::from_be_bytes([block[48], block[49], block[50], block[51]]),
        u32::from_be_bytes([block[52], block[53], block[54], block[55]]),
        u32::from_be_bytes([block[56], block[57], block[58], block[59]]),
        u32::from_be_bytes([block[60], block[61], block[62], block[63]]),
    ];

    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];

    // Rounds 0..16
    sha256_round!(a, b, c, d, e, f, g, h, K[0], w[0]);
    sha256_round!(h, a, b, c, d, e, f, g, K[1], w[1]);
    sha256_round!(g, h, a, b, c, d, e, f, K[2], w[2]);
    sha256_round!(f, g, h, a, b, c, d, e, K[3], w[3]);
    sha256_round!(e, f, g, h, a, b, c, d, K[4], w[4]);
    sha256_round!(d, e, f, g, h, a, b, c, K[5], w[5]);
    sha256_round!(c, d, e, f, g, h, a, b, K[6], w[6]);
    sha256_round!(b, c, d, e, f, g, h, a, K[7], w[7]);
    sha256_round!(a, b, c, d, e, f, g, h, K[8], w[8]);
    sha256_round!(h, a, b, c, d, e, f, g, K[9], w[9]);
    sha256_round!(g, h, a, b, c, d, e, f, K[10], w[10]);
    sha256_round!(f, g, h, a, b, c, d, e, K[11], w[11]);
    sha256_round!(e, f, g, h, a, b, c, d, K[12], w[12]);
    sha256_round!(d, e, f, g, h, a, b, c, K[13], w[13]);
    sha256_round!(c, d, e, f, g, h, a, b, K[14], w[14]);
    sha256_round!(b, c, d, e, f, g, h, a, K[15], w[15]);

    // Rounds 16..64 in 3 unrolled 16-round groups
    for base in [16usize, 32, 48] {
        let w0 = sha256_sched!(w, 0);
        sha256_round!(a, b, c, d, e, f, g, h, K[base], w0);
        let w1 = sha256_sched!(w, 1);
        sha256_round!(h, a, b, c, d, e, f, g, K[base + 1], w1);
        let w2 = sha256_sched!(w, 2);
        sha256_round!(g, h, a, b, c, d, e, f, K[base + 2], w2);
        let w3 = sha256_sched!(w, 3);
        sha256_round!(f, g, h, a, b, c, d, e, K[base + 3], w3);
        let w4 = sha256_sched!(w, 4);
        sha256_round!(e, f, g, h, a, b, c, d, K[base + 4], w4);
        let w5 = sha256_sched!(w, 5);
        sha256_round!(d, e, f, g, h, a, b, c, K[base + 5], w5);
        let w6 = sha256_sched!(w, 6);
        sha256_round!(c, d, e, f, g, h, a, b, K[base + 6], w6);
        let w7 = sha256_sched!(w, 7);
        sha256_round!(b, c, d, e, f, g, h, a, K[base + 7], w7);
        let w8 = sha256_sched!(w, 8);
        sha256_round!(a, b, c, d, e, f, g, h, K[base + 8], w8);
        let w9 = sha256_sched!(w, 9);
        sha256_round!(h, a, b, c, d, e, f, g, K[base + 9], w9);
        let w10 = sha256_sched!(w, 10);
        sha256_round!(g, h, a, b, c, d, e, f, K[base + 10], w10);
        let w11 = sha256_sched!(w, 11);
        sha256_round!(f, g, h, a, b, c, d, e, K[base + 11], w11);
        let w12 = sha256_sched!(w, 12);
        sha256_round!(e, f, g, h, a, b, c, d, K[base + 12], w12);
        let w13 = sha256_sched!(w, 13);
        sha256_round!(d, e, f, g, h, a, b, c, K[base + 13], w13);
        let w14 = sha256_sched!(w, 14);
        sha256_round!(c, d, e, f, g, h, a, b, K[base + 14], w14);
        let w15 = sha256_sched!(w, 15);
        sha256_round!(b, c, d, e, f, g, h, a, K[base + 15], w15);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

pub fn sha256_hex(data: &[u8]) -> String {
    to_hex(&sha256_bytes(data))
}

pub fn to_hex(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for &b in digest {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    out
}

/// Parses a 64-character lowercase hex string into a 32-byte digest.
/// Strictly requires lowercase hex to match Node `digest("hex")` exact equality.
pub fn from_lower_hex_64(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = match bytes[i * 2] {
            b'0'..=b'9' => bytes[i * 2] - b'0',
            b'a'..=b'f' => bytes[i * 2] - b'a' + 10,
            _ => return None,
        };
        let lo = match bytes[i * 2 + 1] {
            b'0'..=b'9' => bytes[i * 2 + 1] - b'0',
            b'a'..=b'f' => bytes[i * 2 + 1] - b'a' + 10,
            _ => return None,
        };
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"[]"),
            "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        assert_eq!(
            sha256_hex(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            ),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
    }

    #[test]
    fn nist_one_million_a() {
        let mut h = Sha256::new();
        let chunk = [b'a'; 1000];
        for _ in 0..1000 {
            h.update(&chunk);
        }
        assert_eq!(
            h.finalize_hex(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn streaming_boundary_chunk_sizes() {
        let payload: Vec<u8> = (0..512).map(|i| (i % 251) as u8).collect();
        let full = sha256_bytes(&payload);
        for step in [1usize, 3, 7, 55, 56, 57, 63, 64, 65, 128] {
            let mut h = Sha256::new();
            for chunk in payload.chunks(step) {
                h.update(chunk);
            }
            assert_eq!(h.finalize(), full, "chunk size {step} diverged");
        }
    }

    #[test]
    fn hex_roundtrip_and_strict_lower() {
        let digest = sha256_bytes(b"sophos");
        let hex = to_hex(&digest);
        assert_eq!(from_lower_hex_64(&hex), Some(digest));
        assert_eq!(from_lower_hex_64(&hex.to_uppercase()), None);
        assert_eq!(from_lower_hex_64("short"), None);
    }
}
