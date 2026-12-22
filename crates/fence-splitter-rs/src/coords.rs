//! Exact UTF-16 code-unit offset and 1-based line/column coordinate mapping
//! matching JavaScript `String` indices and `lineColFromOffset`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineCol {
    pub line: usize,
    pub column: usize,
}

/// Precomputed line-start table + UTF-8 byte -> UTF-16 code unit offset table.
/// Gives O(1) byte->utf16 and O(log L) line/col lookup with exact JS parity.
pub struct CoordIndex {
    is_ascii: bool,
    utf16_len: usize,
    /// For non-ASCII inputs, `byte_to_utf16[b]` gives UTF-16 code-unit offset for char boundary `b`.
    byte_to_utf16: Vec<usize>,
    /// UTF-16 start offset of each 1-based line (`line_starts[0] == 0` is line 1).
    line_starts_utf16: Vec<usize>,
}

impl CoordIndex {
    pub fn new(src: &str) -> Self {
        let is_ascii = src.is_ascii();
        let mut line_starts_utf16 = vec![0usize];
        if is_ascii {
            for (i, &b) in src.as_bytes().iter().enumerate() {
                if b == b'\n' {
                    line_starts_utf16.push(i + 1);
                }
            }
            return Self {
                is_ascii: true,
                utf16_len: src.len(),
                byte_to_utf16: Vec::new(),
                line_starts_utf16,
            };
        }

        let mut byte_to_utf16 = vec![0usize; src.len() + 1];
        let mut u16_pos = 0usize;
        for (b_idx, ch) in src.char_indices() {
            byte_to_utf16[b_idx] = u16_pos;
            let len_u16 = ch.len_utf16();
            if ch == '\n' {
                line_starts_utf16.push(u16_pos + 1);
            }
            u16_pos += len_u16;
        }
        byte_to_utf16[src.len()] = u16_pos;

        Self {
            is_ascii: false,
            utf16_len: u16_pos,
            byte_to_utf16,
            line_starts_utf16,
        }
    }

    #[inline]
    pub fn utf16_len(&self) -> usize {
        self.utf16_len
    }

    #[inline]
    pub fn byte_to_u16(&self, byte_offset: usize) -> usize {
        if self.is_ascii {
            byte_offset.min(self.utf16_len)
        } else if byte_offset >= self.byte_to_utf16.len() {
            self.utf16_len
        } else {
            self.byte_to_utf16[byte_offset]
        }
    }

    #[inline]
    pub fn line_col_from_u16(&self, u16_offset: usize) -> LineCol {
        let clamped = u16_offset.min(self.utf16_len);
        let idx = match self.line_starts_utf16.binary_search(&clamped) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        let line_start = self.line_starts_utf16[idx];
        LineCol {
            line: idx + 1,
            column: clamped - line_start + 1,
        }
    }

    #[inline]
    pub fn line_col_from_byte(&self, byte_offset: usize) -> LineCol {
        self.line_col_from_u16(self.byte_to_u16(byte_offset))
    }
}
