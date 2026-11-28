//! The header of a GGUF file: the count of the parameters of a model
//! (`docs/design/pent.md`, section 8.1).
//!
//! Pent refuses a judge model above its limit before llama.cpp reads the
//! file. The count comes from the shape of each tensor, not from a label
//! of the metadata, so a file cannot claim a smaller size than it has.
//!
//! The format (versions 2 and 3, little endian): the magic `GGUF`, the
//! version (`u32`), the number of tensors and of key-value pairs (`u64`
//! each), the pairs, then one entry for each tensor: its name, its number
//! of dimensions (`u32`), each dimension (`u64`), its type (`u32`) and its
//! offset (`u64`). The reader skips each value of the metadata: it reads
//! the lengths, and it never keeps more than one fixed field in memory.
//!
//! Each count has a limit, the arithmetic is checked, and a file that ends
//! too early gives an error, so a file that an attacker made cannot make
//! the reader panic or use memory without a limit.

use std::io::{Read, Seek, SeekFrom};

use thiserror::Error;

/// The first four bytes of a GGUF file.
pub const GGUF_MAGIC: [u8; 4] = *b"GGUF";

/// The most tensors in one file.
pub const MAX_TENSORS: u64 = 1 << 20;

/// The most key-value pairs in one file.
pub const MAX_KEYS: u64 = 1 << 20;

/// The most dimensions of one tensor (`GGML_MAX_DIMS`).
pub const MAX_DIMS: u32 = 4;

/// The most bytes of one string (a key, a value or the name of a tensor).
pub const MAX_STRING: u64 = 1 << 24;

/// The most entries of one array of the metadata.
pub const MAX_ARRAY: u64 = 1 << 28;

/// The deepest array of arrays.
const MAX_DEPTH: u32 = 2;

/// An error of the header of a GGUF file.
#[derive(Debug, Error)]
pub enum GgufError {
    /// The file could not be read, or it ends inside the header.
    #[error("the GGUF header cannot be read: {0}")]
    Io(#[from] std::io::Error),
    /// The file does not start with `GGUF`.
    #[error("the file is not a GGUF file")]
    NotGguf,
    /// The version is not 2 or 3.
    #[error("GGUF version {0} is not supported (only 2 and 3)")]
    Version(u32),
    /// A count, a length or a type is out of its range.
    #[error("the GGUF header is not valid: {0}")]
    Invalid(&'static str),
}

/// The key of the metadata that names the number of files of a split
/// model.
pub const SPLIT_COUNT_KEY: &str = "split.count";

/// The longest key that the reader compares with [`SPLIT_COUNT_KEY`]; a
/// longer key is only skipped.
const MAX_COMPARED_KEY: u64 = 64;

/// A skip up to this size reads the bytes; a longer one seeks. A seek of a
/// `BufReader` drops its buffer, and the header has many short fields.
const READ_SKIP: u64 = 64 * 1024;

/// What pent reads from the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GgufSummary {
    /// The version of the format.
    pub version: u32,
    /// The number of tensors.
    pub tensors: u64,
    /// The number of parameters of this file: the sum of the elements of
    /// each tensor.
    pub parameters: u64,
    /// The number of files of the model (`split.count`), 1 for a model in
    /// one file. llama.cpp loads each file of a split model, so the count
    /// of this file alone is not the size of the model.
    pub splits: u64,
}

/// The reader with its position and the length of the data, so a skip
/// past the end is an error with no extra seek.
struct Input<R> {
    inner: std::io::BufReader<R>,
    pos: u64,
    len: u64,
}

impl<R: Read + Seek> Input<R> {
    fn new(mut inner: R) -> Result<Self, GgufError> {
        let start = inner.stream_position()?;
        let end = inner.seek(SeekFrom::End(0))?;
        inner.seek(SeekFrom::Start(start))?;
        Ok(Self {
            inner: std::io::BufReader::new(inner),
            pos: start,
            len: end,
        })
    }

    fn read_exact(&mut self, buf: &mut [u8]) -> Result<(), GgufError> {
        self.inner.read_exact(buf)?;
        let n = u64::try_from(buf.len()).map_err(|_| GgufError::Invalid("a field is too long"))?;
        self.pos = self.pos.saturating_add(n);
        Ok(())
    }

    fn u32(&mut self) -> Result<u32, GgufError> {
        let mut bytes = [0_u8; 4];
        self.read_exact(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, GgufError> {
        let mut bytes = [0_u8; 8];
        self.read_exact(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    /// Move forward `count` bytes. A count past the end of the data is an
    /// error.
    fn skip(&mut self, count: u64) -> Result<(), GgufError> {
        let at = self
            .pos
            .checked_add(count)
            .ok_or(GgufError::Invalid("a length is too large"))?;
        if at > self.len {
            return Err(GgufError::Io(std::io::ErrorKind::UnexpectedEof.into()));
        }
        if count <= READ_SKIP {
            let copied = std::io::copy(&mut (&mut self.inner).take(count), &mut std::io::sink())?;
            if copied != count {
                return Err(GgufError::Io(std::io::ErrorKind::UnexpectedEof.into()));
            }
        } else {
            let offset =
                i64::try_from(count).map_err(|_| GgufError::Invalid("a length is too large"))?;
            self.inner.seek_relative(offset)?;
        }
        self.pos = at;
        Ok(())
    }

    /// The length of a string, checked against its limit.
    fn string_len(&mut self) -> Result<u64, GgufError> {
        let len = self.u64()?;
        if len > MAX_STRING {
            return Err(GgufError::Invalid("a string is too long"));
        }
        Ok(len)
    }

    fn skip_string(&mut self) -> Result<(), GgufError> {
        let len = self.string_len()?;
        self.skip(len)
    }

    /// Read a key: true when it is [`SPLIT_COUNT_KEY`]. A long key is only
    /// skipped.
    fn key_is_split_count(&mut self) -> Result<bool, GgufError> {
        let len = self.string_len()?;
        if len > MAX_COMPARED_KEY {
            self.skip(len)?;
            return Ok(false);
        }
        let mut key = [0_u8; 64];
        let size = usize::try_from(len).map_err(|_| GgufError::Invalid("a key is too long"))?;
        let field = key
            .get_mut(..size)
            .ok_or(GgufError::Invalid("a key is too long"))?;
        self.read_exact(field)?;
        Ok(field == SPLIT_COUNT_KEY.as_bytes())
    }

    /// Read an integer value of the type `kind` (any width, signed or not).
    fn integer(&mut self, kind: u32) -> Result<u64, GgufError> {
        let value = match kind {
            0 | 1 => {
                let mut b = [0_u8; 1];
                self.read_exact(&mut b)?;
                u64::from(u8::from_le_bytes(b))
            }
            2 | 3 => {
                let mut b = [0_u8; 2];
                self.read_exact(&mut b)?;
                u64::from(u16::from_le_bytes(b))
            }
            4 | 5 => u64::from(self.u32()?),
            10 | 11 => self.u64()?,
            _ => return Err(GgufError::Invalid("split.count is not an integer")),
        };
        Ok(value)
    }

    /// Skip one value of the type `kind`.
    fn skip_value(&mut self, kind: u32, depth: u32) -> Result<(), GgufError> {
        if let Some(size) = fixed_size(kind) {
            return self.skip(size);
        }
        match kind {
            8 => self.skip_string(),
            9 => {
                if depth >= MAX_DEPTH {
                    return Err(GgufError::Invalid("the arrays are nested too deep"));
                }
                let inner = self.u32()?;
                let len = self.u64()?;
                if len > MAX_ARRAY {
                    return Err(GgufError::Invalid("an array is too long"));
                }
                if let Some(size) = fixed_size(inner) {
                    let bytes = size
                        .checked_mul(len)
                        .ok_or(GgufError::Invalid("an array is too long"))?;
                    return self.skip(bytes);
                }
                for _ in 0..len {
                    self.skip_value(inner, depth.saturating_add(1))?;
                }
                Ok(())
            }
            _ => Err(GgufError::Invalid("a value has an unknown type")),
        }
    }
}

/// Read the header of a GGUF file from `reader`, from its current place.
///
/// # Errors
/// Returns `GgufError::NotGguf` for another file, `GgufError::Version` for
/// an unknown version, `GgufError::Invalid` for a count, a length, a type or
/// a sum out of its range, and `GgufError::Io` for a file that ends too
/// early.
pub fn read_summary<R: Read + Seek>(reader: R) -> Result<GgufSummary, GgufError> {
    let mut input = Input::new(reader)?;
    let mut magic = [0_u8; 4];
    input.read_exact(&mut magic)?;
    if magic != GGUF_MAGIC {
        return Err(GgufError::NotGguf);
    }
    let version = input.u32()?;
    if !(2..=3).contains(&version) {
        return Err(GgufError::Version(version));
    }
    let tensors = input.u64()?;
    if tensors > MAX_TENSORS {
        return Err(GgufError::Invalid("too many tensors"));
    }
    let keys = input.u64()?;
    if keys > MAX_KEYS {
        return Err(GgufError::Invalid("too many keys"));
    }
    let mut splits = 1;
    for _ in 0..keys {
        let split_key = input.key_is_split_count()?;
        let kind = input.u32()?;
        if split_key {
            splits = input.integer(kind)?;
        } else {
            input.skip_value(kind, 0)?;
        }
    }
    let mut parameters: u64 = 0;
    for _ in 0..tensors {
        input.skip_string()?;
        let dims = input.u32()?;
        if dims == 0 || dims > MAX_DIMS {
            return Err(GgufError::Invalid(
                "a tensor has a bad number of dimensions",
            ));
        }
        let mut elements: u64 = 1;
        for _ in 0..dims {
            let dim = input.u64()?;
            elements = elements
                .checked_mul(dim)
                .ok_or(GgufError::Invalid("a tensor has too many elements"))?;
        }
        // The type and the offset of the data.
        input.skip(4 + 8)?;
        parameters = parameters
            .checked_add(elements)
            .ok_or(GgufError::Invalid("the model has too many parameters"))?;
    }
    Ok(GgufSummary {
        version,
        tensors,
        parameters,
        splits,
    })
}

/// The size of one value of a fixed-size type, or `None` for a string or
/// an array.
const fn fixed_size(kind: u32) -> Option<u64> {
    match kind {
        // u8, i8, bool
        0 | 1 | 7 => Some(1),
        // u16, i16
        2 | 3 => Some(2),
        // u32, i32, f32
        4..=6 => Some(4),
        // u64, i64, f64
        10..=12 => Some(8),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::panic)] // a test that reaches a branch it must not reach fails
mod tests {
    use super::*;
    use std::io::Cursor;

    /// A small builder of GGUF headers for the tests.
    #[derive(Default)]
    struct Header {
        keys: Vec<Vec<u8>>,
        tensors: Vec<Vec<u64>>,
    }

    fn string(out: &mut Vec<u8>, text: &str) {
        out.extend_from_slice(&(text.len() as u64).to_le_bytes());
        out.extend_from_slice(text.as_bytes());
    }

    impl Header {
        fn key(mut self, name: &str, kind: u32, value: &[u8]) -> Self {
            let mut pair = Vec::new();
            string(&mut pair, name);
            pair.extend_from_slice(&kind.to_le_bytes());
            pair.extend_from_slice(value);
            self.keys.push(pair);
            self
        }

        fn tensor(mut self, dims: &[u64]) -> Self {
            self.tensors.push(dims.to_vec());
            self
        }

        fn bytes(&self, version: u32) -> Vec<u8> {
            let mut out = GGUF_MAGIC.to_vec();
            out.extend_from_slice(&version.to_le_bytes());
            out.extend_from_slice(&(self.tensors.len() as u64).to_le_bytes());
            out.extend_from_slice(&(self.keys.len() as u64).to_le_bytes());
            for pair in &self.keys {
                out.extend_from_slice(pair);
            }
            for (i, dims) in self.tensors.iter().enumerate() {
                string(&mut out, &format!("blk.{i}.weight"));
                out.extend_from_slice(&(dims.len() as u32).to_le_bytes());
                for dim in dims {
                    out.extend_from_slice(&dim.to_le_bytes());
                }
                out.extend_from_slice(&0_u32.to_le_bytes());
                out.extend_from_slice(&0_u64.to_le_bytes());
            }
            out
        }
    }

    fn summary(bytes: &[u8]) -> Result<GgufSummary, GgufError> {
        read_summary(Cursor::new(bytes))
    }

    /// A header like the one of a real model: a string, a number, an array
    /// of strings (the tokens) and an array of numbers before the tensors.
    fn model() -> Header {
        let mut arch = Vec::new();
        string(&mut arch, "llama");
        let mut tokens = Vec::new();
        tokens.extend_from_slice(&8_u32.to_le_bytes());
        tokens.extend_from_slice(&3_u64.to_le_bytes());
        for t in ["<s>", "a", "allow"] {
            string(&mut tokens, t);
        }
        let mut scores = Vec::new();
        scores.extend_from_slice(&6_u32.to_le_bytes());
        scores.extend_from_slice(&3_u64.to_le_bytes());
        scores.extend_from_slice(&[0_u8; 12]);
        Header::default()
            .key("general.architecture", 8, &arch)
            .key("llama.block_count", 4, &16_u32.to_le_bytes())
            .key("tokenizer.ggml.tokens", 9, &tokens)
            .key("tokenizer.ggml.scores", 9, &scores)
            .tensor(&[4096, 32000])
            .tensor(&[4096])
            .tensor(&[2, 3, 4, 5])
    }

    #[test]
    fn the_parameters_are_the_elements_of_each_tensor() {
        for version in [2, 3] {
            let got = summary(&model().bytes(version)).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(
                got,
                GgufSummary {
                    version,
                    tensors: 3,
                    parameters: 4096 * 32000 + 4096 + 120,
                    splits: 1,
                }
            );
        }
    }

    #[test]
    fn a_file_that_is_not_gguf_or_has_another_version_is_refused() {
        assert!(matches!(
            summary(b"GGML\x03\0\0\0"),
            Err(GgufError::NotGguf)
        ));
        assert!(matches!(summary(b"GG"), Err(GgufError::Io(_))));
        for version in [0, 1, 4, u32::MAX] {
            assert!(matches!(
                summary(&model().bytes(version)),
                Err(GgufError::Version(v)) if v == version
            ));
        }
    }

    #[test]
    fn each_cut_of_a_header_is_an_error_and_no_panic() {
        let bytes = model().bytes(3);
        for len in 0..bytes.len() {
            assert!(
                summary(bytes.get(..len).unwrap_or_default()).is_err(),
                "{len}"
            );
        }
    }

    #[test]
    fn a_count_or_a_sum_out_of_range_is_refused() {
        // A tensor with too many elements for a u64.
        let huge = Header::default().tensor(&[u64::MAX, 2]).bytes(3);
        assert!(matches!(summary(&huge), Err(GgufError::Invalid(_))));
        // Two tensors whose sum overflows.
        let sum = Header::default().tensor(&[u64::MAX]).tensor(&[1]).bytes(3);
        assert!(matches!(summary(&sum), Err(GgufError::Invalid(_))));
        // No dimension, or five.
        for dims in [&[][..], &[1, 1, 1, 1, 1][..]] {
            let bad = Header::default().tensor(dims).bytes(3);
            assert!(matches!(summary(&bad), Err(GgufError::Invalid(_))));
        }
        // An unknown type of a value, a string that is too long, an array
        // that is too long, and arrays nested too deep.
        let unknown = Header::default().key("x", 13, &[]).bytes(3);
        assert!(matches!(summary(&unknown), Err(GgufError::Invalid(_))));
        let long = Header::default()
            .key("x", 8, &(MAX_STRING + 1).to_le_bytes())
            .bytes(3);
        assert!(matches!(summary(&long), Err(GgufError::Invalid(_))));
        let mut array = 4_u32.to_le_bytes().to_vec();
        array.extend_from_slice(&(MAX_ARRAY + 1).to_le_bytes());
        let long_array = Header::default().key("x", 9, &array).bytes(3);
        assert!(matches!(summary(&long_array), Err(GgufError::Invalid(_))));
        // Each level is an array (type 9) of one array; the level at the
        // limit is refused before it reads any more.
        let mut nested = Vec::new();
        for _ in 0..MAX_DEPTH {
            nested.extend_from_slice(&9_u32.to_le_bytes());
            nested.extend_from_slice(&1_u64.to_le_bytes());
        }
        let deep = Header::default().key("x", 9, &nested).bytes(3);
        assert!(matches!(summary(&deep), Err(GgufError::Invalid(_))));
        // A count of tensors above the limit, with no data behind it.
        let mut many = GGUF_MAGIC.to_vec();
        many.extend_from_slice(&3_u32.to_le_bytes());
        many.extend_from_slice(&(MAX_TENSORS + 1).to_le_bytes());
        many.extend_from_slice(&0_u64.to_le_bytes());
        assert!(matches!(summary(&many), Err(GgufError::Invalid(_))));
    }

    /// `split.count` names a split model: llama.cpp loads each file, so
    /// the caller must know it. A long skip seeks, and the result is the
    /// same.
    #[test]
    fn the_count_of_the_files_of_a_split_model_is_read() {
        for (kind, value) in [
            (2_u32, 20_u16.to_le_bytes().to_vec()),
            (4, 20_u32.to_le_bytes().to_vec()),
        ] {
            let split = model().key(SPLIT_COUNT_KEY, kind, &value).bytes(3);
            assert_eq!(summary(&split).unwrap_or_else(|e| panic!("{e}")).splits, 20);
        }
        let not_int = Header::default().key(SPLIT_COUNT_KEY, 6, &[0; 4]).bytes(3);
        assert!(matches!(summary(&not_int), Err(GgufError::Invalid(_))));
        // A string of 100 KiB is skipped with a seek.
        let mut long = Vec::new();
        string(&mut long, &"x".repeat(100 * 1024));
        let sought = model().key("general.license", 8, &long).bytes(3);
        let got = summary(&sought).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((got.tensors, got.splits), (3, 1));
    }

    /// A string length that points past the end of the file is an error,
    /// also when the seek itself does not fail.
    #[test]
    fn a_length_past_the_end_of_the_file_is_an_error() {
        let past = Header::default()
            .key("x", 8, &100_u64.to_le_bytes())
            .bytes(3);
        assert!(matches!(summary(&past), Err(GgufError::Io(_))));
        // A long string (a seek) as the last field, with no bytes behind it.
        let far = (READ_SKIP + 1).to_le_bytes();
        let sought = Header::default().key("x", 8, &far).bytes(3);
        assert!(matches!(summary(&sought), Err(GgufError::Io(_))));
    }
}
