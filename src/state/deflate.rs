//! Raw DEFLATE, as RFC 1951 defines it: the compression of the kept state.
//!
//! The decoder reads every block type: stored, and Huffman-coded with the
//! fixed or a dynamic code. It reads in two passes. The first only counts
//! the output, so the caller can allocate a buffer of the exact size, and
//! the second writes the output into that buffer. Neither pass allocates,
//! so the memory a stream can take is the size of its output, which the
//! caller limits.
//!
//! The encoder finds repeated strings with hash chains, defers each match
//! by one byte in case a longer one starts there, and writes each block
//! with whichever of a dynamic code, the fixed code or no compression is
//! shortest.

use zeroize::Zeroize as _;

/// Why a stream could not be decompressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    /// The input ended before the final block did.
    Truncated,
    /// The input is not a DEFLATE stream, or has bytes after its final
    /// block.
    Malformed,
    /// The output would be longer than allowed.
    TooLong,
}

/// The base length of each length symbol, 257 to 285.
const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];

/// The number of extra bits that follow each length symbol.
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

/// The base distance of each distance symbol, 0 to 29.
const DISTANCE_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];

/// The number of extra bits that follow each distance symbol.
const DISTANCE_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// The order in which a dynamic block gives the lengths of the code for
/// code lengths.
const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// The symbol that ends a block.
const END_OF_BLOCK: usize = 256;

/// The longest code DEFLATE allows for literals, lengths and distances.
const MAX_BITS: usize = 15;

/// The longest code it allows for code lengths.
const MAX_CODE_LENGTH_BITS: usize = 7;

/// The most bytes a stored block holds.
const MAX_STORED: usize = 0xFFFF;

/// Returns the code lengths of the fixed literal and length code, and of
/// the fixed distance code, as section 3.2.6 defines them.
fn fixed_lengths() -> ([u8; 288], [u8; 32]) {
    let mut literals = [8; 288];
    literals[144..256].fill(9);
    literals[256..280].fill(7);
    (literals, [5; 32])
}

// The decoder.

/// Returns the length of what `compressed` decompresses to, without
/// keeping any of it.
///
/// # Errors
///
/// Fails if `compressed` is not one whole DEFLATE stream, or if what it
/// decompresses to is longer than `limit`.
pub(crate) fn inflated_length(compressed: &[u8], limit: usize) -> Result<usize, Error> {
    let mut count = Count { length: 0, limit };
    inflate_with(compressed, &mut count)?;
    Ok(count.length)
}

/// Decompresses `compressed` into `output`, which must be exactly as long
/// as what it decompresses to.
///
/// # Errors
///
/// Fails if `compressed` is not one whole DEFLATE stream, if it is longer
/// than `output` when decompressed ([`Error::TooLong`]), or shorter
/// ([`Error::Truncated`]).
pub(crate) fn inflate_into(compressed: &[u8], output: &mut [u8]) -> Result<(), Error> {
    let mut fill = Fill { output, at: 0 };
    inflate_with(compressed, &mut fill)?;
    if fill.at == fill.output.len() {
        Ok(())
    } else {
        Err(Error::Truncated)
    }
}

/// Where decompressed bytes go.
trait Output {
    /// Appends `bytes`.
    fn extend(&mut self, bytes: &[u8]) -> Result<(), Error>;
    /// Appends `length` bytes copied from `distance` bytes back, where the
    /// copy may overlap what it appends.
    fn copy(&mut self, distance: usize, length: usize) -> Result<(), Error>;
}

/// Counts the output and keeps none of it.
struct Count {
    length: usize,
    limit: usize,
}

impl Output for Count {
    fn extend(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.grow(bytes.len())
    }

    fn copy(&mut self, distance: usize, length: usize) -> Result<(), Error> {
        if distance > self.length {
            return Err(Error::Malformed);
        }
        self.grow(length)
    }
}

impl Count {
    fn grow(&mut self, by: usize) -> Result<(), Error> {
        self.length = self
            .length
            .checked_add(by)
            .filter(|length| *length <= self.limit)
            .ok_or(Error::TooLong)?;
        Ok(())
    }
}

/// Writes the output into a buffer of a fixed size.
struct Fill<'a> {
    output: &'a mut [u8],
    at: usize,
}

impl Output for Fill<'_> {
    fn extend(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let room = self
            .output
            .get_mut(self.at..)
            .and_then(|room| room.get_mut(..bytes.len()))
            .ok_or(Error::TooLong)?;
        room.copy_from_slice(bytes);
        self.at += bytes.len();
        Ok(())
    }

    fn copy(&mut self, distance: usize, length: usize) -> Result<(), Error> {
        if distance > self.at || distance == 0 {
            return Err(Error::Malformed);
        }
        if length > self.output.len() - self.at {
            return Err(Error::TooLong);
        }
        // Byte by byte, since the copy may read what it has just written.
        for _ in 0..length {
            self.output[self.at] = self.output[self.at - distance];
            self.at += 1;
        }
        Ok(())
    }
}

/// Decompresses `compressed` into `output`.
fn inflate_with(compressed: &[u8], output: &mut dyn Output) -> Result<(), Error> {
    let mut bits = Bits::new(compressed);
    loop {
        let last = bits.take(1)? == 1;
        match bits.take(2)? {
            0 => stored(&mut bits, output)?,
            1 => {
                let (literals, distances) = fixed_lengths();
                let literals = Code::new(&literals)?;
                let distances = Code::new(&distances)?;
                coded(&mut bits, output, &literals, &distances)?;
            }
            2 => {
                let (literals, distances) = dynamic_codes(&mut bits)?;
                coded(&mut bits, output, &literals, &distances)?;
            }
            _ => return Err(Error::Malformed),
        }
        if last {
            break;
        }
    }
    if bits.at_end() {
        Ok(())
    } else {
        Err(Error::Malformed)
    }
}

/// Reads a stored block.
fn stored(bits: &mut Bits<'_>, output: &mut dyn Output) -> Result<(), Error> {
    bits.align();
    let length = bits.take(16)?;
    let complement = bits.take(16)?;
    if length != !complement & 0xFFFF {
        return Err(Error::Malformed);
    }
    let bytes = bits.bytes(usize::try_from(length).map_err(|_| Error::Malformed)?)?;
    output.extend(bytes)
}

/// Reads the code lengths of a dynamic block's two codes, and returns the
/// codes.
fn dynamic_codes(bits: &mut Bits<'_>) -> Result<(Code, Code), Error> {
    let literal_count = usize::from(bits.take_u8(5)?) + 257;
    let distance_count = usize::from(bits.take_u8(5)?) + 1;
    let code_length_count = usize::from(bits.take_u8(4)?) + 4;
    if literal_count > 286 {
        return Err(Error::Malformed);
    }
    let mut code_lengths = [0; 19];
    for &symbol in &CODE_LENGTH_ORDER[..code_length_count] {
        code_lengths[symbol] = bits.take_u8(3)?;
    }
    let code_lengths = Code::new(&code_lengths)?;
    // The literal and distance lengths form one sequence, and a repeat may
    // run from one into the other.
    let total = literal_count + distance_count;
    let mut lengths = [0_u8; 286 + 32];
    let mut filled = 0;
    while filled < total {
        let symbol = bits.decode(&code_lengths)?;
        let (value, times) = match symbol {
            0..=15 => (u8::try_from(symbol).map_err(|_| Error::Malformed)?, 1),
            16 => {
                let previous = *filled
                    .checked_sub(1)
                    .and_then(|at| lengths.get(at))
                    .ok_or(Error::Malformed)?;
                (previous, 3 + usize::from(bits.take_u8(2)?))
            }
            17 => (0, 3 + usize::from(bits.take_u8(3)?)),
            18 => (0, 11 + usize::from(bits.take_u8(7)?)),
            _ => return Err(Error::Malformed),
        };
        let run = lengths
            .get_mut(filled..filled + times)
            .filter(|_| filled + times <= total)
            .ok_or(Error::Malformed)?;
        run.fill(value);
        filled += times;
    }
    let (literals, distances) = lengths[..total].split_at(literal_count);
    // A block that cannot end is not a block.
    if literals[END_OF_BLOCK] == 0 {
        return Err(Error::Malformed);
    }
    Ok((Code::new(literals)?, Code::new(distances)?))
}

/// Reads the symbols of a Huffman-coded block, up to its end.
fn coded(
    bits: &mut Bits<'_>,
    output: &mut dyn Output,
    literals: &Code,
    distances: &Code,
) -> Result<(), Error> {
    loop {
        let symbol = usize::from(bits.decode(literals)?);
        match symbol {
            0..=255 => output.extend(&[u8::try_from(symbol).map_err(|_| Error::Malformed)?])?,
            END_OF_BLOCK => return Ok(()),
            257..=285 => {
                let at = symbol - 257;
                let length = usize::from(LENGTH_BASE[at])
                    + usize::try_from(bits.take(LENGTH_EXTRA[at])?)
                        .map_err(|_| Error::Malformed)?;
                let symbol = usize::from(bits.decode(distances)?);
                let (Some(&base), Some(&extra)) =
                    (DISTANCE_BASE.get(symbol), DISTANCE_EXTRA.get(symbol))
                else {
                    return Err(Error::Malformed);
                };
                let distance = usize::from(base)
                    + usize::try_from(bits.take(extra)?).map_err(|_| Error::Malformed)?;
                output.copy(distance, length)?;
            }
            _ => return Err(Error::Malformed),
        }
    }
}

/// The number of bits [`Code`] looks up at once.
const FAST_BITS: usize = 10;

/// A canonical Huffman code, for decoding.
struct Code {
    /// The number of symbols with a code of each length.
    counts: [u16; MAX_BITS + 1],
    /// The symbols with a code, by the length of their code and then by
    /// their value.
    symbols: [u16; 288],
    /// For each value of the next [`FAST_BITS`] bits, the symbol whose code
    /// they start with and the code's length (`length << 12 | symbol`), or
    /// 0 where the code is longer or there is none.
    fast: [u16; 1 << FAST_BITS],
}

impl Code {
    /// Builds the code with the code lengths `lengths`, one per symbol, 0
    /// for a symbol with no code.
    ///
    /// A code may leave codes unused, as one with a single symbol must,
    /// but none may be used twice.
    fn new(lengths: &[u8]) -> Result<Self, Error> {
        let mut code = Code {
            counts: [0; MAX_BITS + 1],
            symbols: [0; 288],
            fast: [0; 1 << FAST_BITS],
        };
        if lengths.len() > code.symbols.len() {
            return Err(Error::Malformed);
        }
        for &length in lengths {
            *code
                .counts
                .get_mut(usize::from(length))
                .ok_or(Error::Malformed)? += 1;
        }
        code.counts[0] = 0;
        let mut left = 1_i32;
        for &count in &code.counts[1..] {
            left = 2 * left - i32::from(count);
            if left < 0 {
                return Err(Error::Malformed);
            }
        }
        let mut offsets = [0_u16; MAX_BITS + 2];
        for length in 1..=MAX_BITS {
            offsets[length + 1] = offsets[length] + code.counts[length];
        }
        let mut next = [0_u16; MAX_BITS + 1];
        let mut first = 0_u16;
        for length in 1..=MAX_BITS {
            first = (first + code.counts[length - 1]) << 1;
            next[length] = first;
        }
        for (symbol, &length) in (0_u16..).zip(lengths) {
            let length = usize::from(length);
            if length == 0 {
                continue;
            }
            code.symbols[usize::from(offsets[length])] = symbol;
            offsets[length] += 1;
            let value = next[length];
            next[length] += 1;
            if length <= FAST_BITS {
                let reversed = usize::from(reverse(value, length));
                let entry = u16::try_from(length << 12).map_err(|_| Error::Malformed)? | symbol;
                for slot in code.fast.iter_mut().skip(reversed).step_by(1 << length) {
                    *slot = entry;
                }
            }
        }
        Ok(code)
    }
}

/// Returns the lowest `length` bits of `value` in reverse order: Huffman
/// codes are packed starting with their most significant bit, and
/// everything else starting with its least significant one.
fn reverse(value: u16, length: usize) -> u16 {
    value.reverse_bits() >> (16 - length)
}

/// Reads bits from the input, least significant bit of each byte first.
struct Bits<'a> {
    input: &'a [u8],
    /// The position of the next byte not yet in `held`.
    at: usize,
    held: u64,
    count: usize,
}

impl<'a> Bits<'a> {
    fn new(input: &'a [u8]) -> Self {
        Bits {
            input,
            at: 0,
            held: 0,
            count: 0,
        }
    }

    fn refill(&mut self) {
        while self.count <= 56 {
            let Some(&byte) = self.input.get(self.at) else {
                return;
            };
            self.held |= u64::from(byte) << self.count;
            self.at += 1;
            self.count += 8;
        }
    }

    /// Takes the next `count` bits, at most 16, as a number.
    fn take(&mut self, count: u8) -> Result<u32, Error> {
        let count = usize::from(count);
        self.refill();
        if self.count < count {
            return Err(Error::Truncated);
        }
        let value = self.held & ((1 << count) - 1);
        self.held >>= count;
        self.count -= count;
        u32::try_from(value).map_err(|_| Error::Malformed)
    }

    /// Takes the next `count` bits, at most 8.
    fn take_u8(&mut self, count: u8) -> Result<u8, Error> {
        u8::try_from(self.take(count)?).map_err(|_| Error::Malformed)
    }

    /// Skips to the start of the next byte.
    fn align(&mut self) {
        let partial = self.count % 8;
        self.held >>= partial;
        self.count -= partial;
    }

    /// Takes the next `length` bytes, once aligned to a byte.
    fn bytes(&mut self, length: usize) -> Result<&'a [u8], Error> {
        // The bytes already read ahead are given back, so the run can be
        // taken from the input whole.
        let back = self.count / 8;
        let start = self.at - back;
        self.held = 0;
        self.count = 0;
        let bytes = self
            .input
            .get(start..)
            .and_then(|rest| rest.get(..length))
            .ok_or(Error::Truncated)?;
        self.at = start + length;
        Ok(bytes)
    }

    /// Returns whether nothing but the padding of the last byte is left.
    fn at_end(&self) -> bool {
        self.at == self.input.len() && self.count < 8
    }

    /// Decodes the next symbol of `code`.
    fn decode(&mut self, code: &Code) -> Result<u16, Error> {
        self.refill();
        let entry = code.fast[usize::try_from(self.held & ((1 << FAST_BITS) - 1)).unwrap_or(0)];
        if entry != 0 {
            let length = usize::from(entry >> 12);
            if length > self.count {
                return Err(Error::Truncated);
            }
            self.held >>= length;
            self.count -= length;
            return Ok(entry & 0x0FFF);
        }
        // A longer code, or none: walked one bit at a time, comparing the
        // code so far with the first code of each length.
        let mut value = 0_u32;
        let mut first = 0_u32;
        let mut index = 0_u32;
        for length in 1..=MAX_BITS {
            value |= self.take(1)?;
            let count = u32::from(code.counts[length]);
            if value < first + count {
                let at = usize::try_from(index + value - first).map_err(|_| Error::Malformed)?;
                return code.symbols.get(at).copied().ok_or(Error::Malformed);
            }
            index += count;
            first = (first + count) << 1;
            value <<= 1;
        }
        Err(Error::Malformed)
    }
}

// The encoder.

/// The size of the window that matches may reach back over.
const WINDOW: usize = 32 * 1024;

/// The shortest and the longest match DEFLATE can express.
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;

/// The number of bits of the hash of a match's first three bytes.
const HASH_BITS: u32 = 15;

/// How many earlier positions with the same hash are tried for a match.
const MAX_CHAIN: usize = 32;

/// A match at least this long is taken without looking for a longer one
/// at the next byte.
const GOOD_MATCH: usize = 32;

/// A match of the shortest length that reaches further back than this
/// costs more than its three literals would.
const FAR_MIN_MATCH: usize = 4096;

/// The number of literals and matches a block holds.
const BLOCK_SYMBOLS: usize = 16 * 1024;

/// No position.
const NONE: u32 = u32::MAX;

/// A literal byte (`distance` 0, the byte in `length`) or a match.
#[derive(Clone, Copy)]
struct Symbol {
    length: u16,
    distance: u16,
}

impl zeroize::Zeroize for Symbol {
    fn zeroize(&mut self) {
        self.length.zeroize();
        self.distance.zeroize();
    }
}

/// Compresses `data` as one raw DEFLATE stream, appended to `output`.
///
/// The output is at most a few bytes per block longer than `data`, which
/// lets the caller allocate `output` at its full size beforehand. The
/// encoder's working memory is cleared before it returns.
pub(crate) fn deflate(data: &[u8], output: &mut Vec<u8>) {
    let mut encoder = Encoder {
        data,
        head: vec![NONE; 1 << HASH_BITS],
        chain: vec![NONE; WINDOW],
        // One more than a block holds: the match held back at the end.
        symbols: Vec::with_capacity(BLOCK_SYMBOLS + 1),
        block_start: 0,
        bits: BitWriter {
            output,
            held: 0,
            count: 0,
        },
    };
    encoder.run();
    encoder.bits.finish();
    // The symbols hold the data's bytes, and the hash chains where its
    // strings repeat.
    encoder.symbols.zeroize();
    encoder.head.zeroize();
    encoder.chain.zeroize();
}

struct Encoder<'a, 'o> {
    data: &'a [u8],
    /// The last position at which each hash was seen.
    head: Vec<u32>,
    /// For each position in the window, the previous position with the
    /// same hash.
    chain: Vec<u32>,
    /// The symbols of the block being gathered.
    symbols: Vec<Symbol>,
    /// Where in `data` the block being gathered starts.
    block_start: usize,
    bits: BitWriter<'o>,
}

impl Encoder<'_, '_> {
    fn run(&mut self) {
        let data = self.data;
        let mut at = 0;
        // A match found at the byte before `at`, held back in case a
        // longer one starts at `at`.
        let mut held: Option<(usize, usize)> = None;
        while at < data.len() {
            if self.symbols.len() >= BLOCK_SYMBOLS {
                // A match held back starts at the byte before `at`, and
                // goes in the next block.
                self.block(if held.is_some() { at - 1 } else { at }, false);
            }
            let (length, distance) = self.longest(at);
            self.insert(at);
            if let Some((held_length, held_distance)) = held {
                if length > held_length {
                    self.literal(data[at - 1]);
                    held = Some((length, distance));
                    at += 1;
                } else {
                    self.matched(held_length, held_distance);
                    let end = at - 1 + held_length;
                    for position in at + 1..end {
                        self.insert(position);
                    }
                    held = None;
                    at = end;
                }
                continue;
            }
            if length >= GOOD_MATCH {
                self.matched(length, distance);
                for position in at + 1..at + length {
                    self.insert(position);
                }
                at += length;
            } else if length >= MIN_MATCH {
                held = Some((length, distance));
                at += 1;
            } else {
                self.literal(data[at]);
                at += 1;
            }
        }
        if let Some((length, distance)) = held {
            self.matched(length, distance);
        }
        self.block(data.len(), true);
    }

    fn hash(&self, at: usize) -> Option<usize> {
        let bytes = self.data.get(at..at + MIN_MATCH)?;
        let value = u32::from(bytes[0]) | u32::from(bytes[1]) << 8 | u32::from(bytes[2]) << 16;
        usize::try_from(value.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)).ok()
    }

    fn insert(&mut self, at: usize) {
        let (Some(hash), Ok(position)) = (self.hash(at), u32::try_from(at)) else {
            return;
        };
        self.chain[at % WINDOW] = self.head[hash];
        self.head[hash] = position;
    }

    /// Returns the longest match for the bytes at `at` among the earlier
    /// positions with the same hash, as its length and distance, or a
    /// length of 0.
    fn longest(&self, at: usize) -> (usize, usize) {
        let Some(hash) = self.hash(at) else {
            return (0, 0);
        };
        let data = self.data;
        let most = MAX_MATCH.min(data.len() - at);
        let here = &data[at..at + most];
        let (mut best, mut distance) = (0, 0);
        let mut candidate = self.head[hash];
        for _ in 0..MAX_CHAIN {
            let Ok(earlier) = usize::try_from(candidate) else {
                break;
            };
            if candidate == NONE || earlier >= at || at - earlier > WINDOW {
                break;
            }
            let there = &data[earlier..earlier + most];
            if there[best] == here[best] {
                let length = common_prefix(there, here);
                if length > best {
                    best = length;
                    distance = at - earlier;
                    if length == most {
                        break;
                    }
                }
            }
            let next = self.chain[earlier % WINDOW];
            if next >= candidate {
                break;
            }
            candidate = next;
        }
        if best < MIN_MATCH || (best == MIN_MATCH && distance > FAR_MIN_MATCH) {
            return (0, 0);
        }
        (best, distance)
    }

    fn literal(&mut self, byte: u8) {
        self.symbols.push(Symbol {
            length: u16::from(byte),
            distance: 0,
        });
    }

    fn matched(&mut self, length: usize, distance: usize) {
        // Both fit: a match is at most 258 bytes long and reaches at most
        // 32768 back.
        self.symbols.push(Symbol {
            length: u16::try_from(length).unwrap_or(0),
            distance: u16::try_from(distance).unwrap_or(0),
        });
    }

    /// Writes the symbols gathered, which stand for the data from
    /// `block_start` to `end`, as the shortest of a dynamic block, a fixed
    /// one, or stored blocks.
    fn block(&mut self, end: usize, last: bool) {
        let mut literal_counts = [0_u32; 286];
        let mut distance_counts = [0_u32; 30];
        for symbol in &self.symbols {
            if symbol.distance == 0 {
                literal_counts[usize::from(symbol.length)] += 1;
            } else {
                literal_counts[257 + length_symbol(symbol.length)] += 1;
                distance_counts[distance_symbol(symbol.distance)] += 1;
            }
        }
        literal_counts[END_OF_BLOCK] = 1;

        let literal_lengths = code_lengths(&literal_counts, MAX_BITS);
        let distance_lengths = code_lengths(&distance_counts, MAX_BITS);
        let header = DynamicHeader::new(&literal_lengths, &distance_lengths);
        let (fixed_literals, fixed_distances) = fixed_lengths();
        let dynamic_cost = header.cost()
            + symbols_cost(
                &literal_counts,
                &distance_counts,
                &literal_lengths,
                &distance_lengths,
            );
        let fixed_cost = 3 + symbols_cost(
            &literal_counts,
            &distance_counts,
            &fixed_literals,
            &fixed_distances,
        );
        let stored = &self.data[self.block_start..end];
        let stored_cost = stored_cost(stored.len(), self.bits.count);

        if stored_cost <= dynamic_cost.min(fixed_cost) {
            self.bits.stored(stored, last);
        } else if fixed_cost <= dynamic_cost {
            self.bits.put(u32::from(last) | 1 << 1, 3);
            let literals = Writing::new(&fixed_literals);
            let distances = Writing::new(&fixed_distances);
            self.write_symbols(&literals, &distances);
        } else {
            self.bits.put(u32::from(last) | 2 << 1, 3);
            header.write(&mut self.bits);
            let literals = Writing::new(&literal_lengths);
            let distances = Writing::new(&distance_lengths);
            self.write_symbols(&literals, &distances);
        }
        self.symbols.clear();
        self.block_start = end;
    }

    fn write_symbols(&mut self, literals: &Writing, distances: &Writing) {
        for symbol in &self.symbols {
            if symbol.distance == 0 {
                literals.put(&mut self.bits, usize::from(symbol.length));
                continue;
            }
            let at = length_symbol(symbol.length);
            literals.put(&mut self.bits, 257 + at);
            self.bits
                .put(u32::from(symbol.length - LENGTH_BASE[at]), LENGTH_EXTRA[at]);
            let at = distance_symbol(symbol.distance);
            distances.put(&mut self.bits, at);
            self.bits.put(
                u32::from(symbol.distance - DISTANCE_BASE[at]),
                DISTANCE_EXTRA[at],
            );
        }
        literals.put(&mut self.bits, END_OF_BLOCK);
    }
}

/// Returns the bits the block's symbols and its end take with the
/// given code lengths.
fn symbols_cost(
    literal_counts: &[u32],
    distance_counts: &[u32],
    literal_lengths: &[u8],
    distance_lengths: &[u8],
) -> u64 {
    let mut cost = 0;
    for (symbol, &count) in literal_counts.iter().enumerate() {
        let extra = symbol.checked_sub(257).map_or(0, |at| LENGTH_EXTRA[at]);
        cost += u64::from(count) * u64::from(literal_lengths[symbol] + extra);
    }
    for (symbol, &count) in distance_counts.iter().enumerate() {
        cost += u64::from(count) * u64::from(distance_lengths[symbol] + DISTANCE_EXTRA[symbol]);
    }
    cost
}

/// Returns the length of the common start of `a` and `b`, which have the
/// same length.
fn common_prefix(a: &[u8], b: &[u8]) -> usize {
    let mut length = 0;
    while let (Some(x), Some(y)) = (
        a[length..].first_chunk::<8>(),
        b[length..].first_chunk::<8>(),
    ) {
        let differ = u64::from_le_bytes(*x) ^ u64::from_le_bytes(*y);
        if differ != 0 {
            return length + (differ.trailing_zeros() / 8) as usize;
        }
        length += 8;
    }
    length
        + a[length..]
            .iter()
            .zip(&b[length..])
            .take_while(|(x, y)| x == y)
            .count()
}

/// Returns the position of the length symbol for a match of `length`
/// bytes, counted from symbol 257.
fn length_symbol(length: u16) -> usize {
    LENGTH_BASE.partition_point(|&base| base <= length) - 1
}

/// Returns the distance symbol for a match `distance` bytes back.
fn distance_symbol(distance: u16) -> usize {
    DISTANCE_BASE.partition_point(|&base| base <= distance) - 1
}

/// Returns the bits that `length` bytes take as stored blocks, starting
/// `pending` bits into the output.
fn stored_cost(length: usize, pending: usize) -> u64 {
    let blocks = length.div_ceil(MAX_STORED).max(1);
    // Each block has a three-bit header, padding to the next byte, and
    // four bytes of lengths. Only the first can start within a byte.
    let first = 3 + (8 - (pending + 3) % 8) % 8 + 32;
    let others = (blocks - 1) * (8 + 32);
    u64::try_from(first + others + 8 * length).unwrap_or(u64::MAX)
}

/// Returns the lengths of a Huffman code for symbols that occur `counts`
/// times, none longer than `limit`.
///
/// The code is always complete and has at least two codes, as some
/// decoders require: where fewer than two symbols occur, codes of one bit
/// are given to unused symbols.
fn code_lengths(counts: &[u32], limit: usize) -> Vec<u8> {
    let mut lengths = vec![0_u8; counts.len()];
    let mut used: Vec<usize> = (0..counts.len())
        .filter(|&symbol| counts[symbol] > 0)
        .collect();
    if used.len() < 2 {
        for symbol in 0..counts.len() {
            if used.len() == 2 {
                break;
            }
            if !used.contains(&symbol) {
                used.push(symbol);
            }
        }
        for &symbol in &used {
            lengths[symbol] = 1;
        }
        return lengths;
    }
    // Huffman's algorithm with two queues: the leaves in order of count,
    // and the joined nodes, which are made in order of count.
    used.sort_by_key(|&symbol| (counts[symbol], symbol));
    let leaves = used.len();
    let mut weight: Vec<u64> = used
        .iter()
        .map(|&symbol| u64::from(counts[symbol]))
        .collect();
    let mut parent = vec![0_usize; 2 * leaves - 1];
    let (mut next_leaf, mut next_joined) = (0, leaves);
    for joined in leaves..2 * leaves - 1 {
        let mut smallest = || {
            let leaf_first = next_leaf < leaves
                && (next_joined >= joined || weight[next_leaf] <= weight[next_joined]);
            if leaf_first {
                next_leaf += 1;
                next_leaf - 1
            } else {
                next_joined += 1;
                next_joined - 1
            }
        };
        let (a, b) = (smallest(), smallest());
        weight.push(weight[a] + weight[b]);
        parent[a] = joined;
        parent[b] = joined;
    }
    // The depth of each node, from the root down: a parent is always made
    // after its children.
    let root = 2 * leaves - 2;
    let mut depth = vec![0_usize; 2 * leaves - 1];
    for node in (0..root).rev() {
        depth[node] = depth[parent[node]] + 1;
    }
    let deepest = depth[..leaves].iter().copied().max().unwrap_or(0);
    let mut per_length = vec![0_usize; deepest.max(limit) + 1];
    for &leaf_depth in &depth[..leaves] {
        per_length[leaf_depth] += 1;
    }
    // Codes longer than the limit are shortened, keeping the code
    // complete: two leaves at the deepest level become one a level up,
    // and a leaf higher up becomes two below it.
    for length in (limit + 1..per_length.len()).rev() {
        while per_length[length] > 0 {
            let mut higher = length - 2;
            while per_length[higher] == 0 {
                higher -= 1;
            }
            per_length[length] -= 2;
            per_length[length - 1] += 1;
            per_length[higher + 1] += 2;
            per_length[higher] -= 1;
        }
    }
    // The most frequent symbols get the shortest codes.
    let mut by_count = used;
    by_count.reverse();
    let mut symbols = by_count.into_iter();
    for (length, &count) in per_length.iter().enumerate().take(limit + 1) {
        for symbol in symbols.by_ref().take(count) {
            lengths[symbol] = u8::try_from(length).unwrap_or(0);
        }
    }
    lengths
}

/// The canonical codes of a code, reversed for writing.
struct Writing {
    codes: Vec<u16>,
    lengths: Vec<u8>,
}

impl Writing {
    fn new(lengths: &[u8]) -> Self {
        let mut per_length = [0_u16; MAX_BITS + 1];
        for &length in lengths {
            per_length[usize::from(length)] += 1;
        }
        per_length[0] = 0;
        let mut next = [0_u16; MAX_BITS + 1];
        let mut first = 0;
        for length in 1..=MAX_BITS {
            first = (first + per_length[length - 1]) << 1;
            next[length] = first;
        }
        let codes = lengths
            .iter()
            .map(|&length| {
                let length = usize::from(length);
                if length == 0 {
                    return 0;
                }
                let code = next[length];
                next[length] += 1;
                reverse(code, length)
            })
            .collect();
        Writing {
            codes,
            lengths: lengths.to_vec(),
        }
    }

    fn put(&self, bits: &mut BitWriter<'_>, symbol: usize) {
        bits.put(u32::from(self.codes[symbol]), self.lengths[symbol]);
    }
}

/// What a dynamic block's header holds: its code lengths, run-length
/// coded with the code for code lengths.
struct DynamicHeader {
    literal_count: usize,
    distance_count: usize,
    /// The run-length coded lengths: each a symbol 0 to 18 and the value
    /// of its extra bits.
    runs: Vec<(u8, u8)>,
    code_lengths: Vec<u8>,
    code_length_count: usize,
}

impl DynamicHeader {
    fn new(literal_lengths: &[u8], distance_lengths: &[u8]) -> Self {
        let used = |lengths: &[u8], least: usize| {
            lengths
                .iter()
                .rposition(|&length| length != 0)
                .map_or(least, |last| (last + 1).max(least))
        };
        let literal_count = used(literal_lengths, 257);
        let distance_count = used(distance_lengths, 1);
        let all: Vec<u8> = literal_lengths[..literal_count]
            .iter()
            .chain(&distance_lengths[..distance_count])
            .copied()
            .collect();
        let runs = runs(&all);
        let mut counts = [0_u32; 19];
        for &(symbol, _) in &runs {
            counts[usize::from(symbol)] += 1;
        }
        let code_lengths = code_lengths(&counts, MAX_CODE_LENGTH_BITS);
        let code_length_count = CODE_LENGTH_ORDER
            .iter()
            .rposition(|&symbol| code_lengths[symbol] != 0)
            .map_or(4, |last| (last + 1).max(4));
        DynamicHeader {
            literal_count,
            distance_count,
            runs,
            code_lengths,
            code_length_count,
        }
    }

    /// Returns the bits the header takes, with the block's own three.
    fn cost(&self) -> u64 {
        let mut cost = 3 + 5 + 5 + 4 + 3 * self.code_length_count as u64;
        for &(symbol, _) in &self.runs {
            cost +=
                u64::from(self.code_lengths[usize::from(symbol)]) + u64::from(run_extra(symbol));
        }
        cost
    }

    fn write(&self, bits: &mut BitWriter<'_>) {
        // The counts fit their fields: at most 286 literal and length
        // codes, 30 distance codes and 19 code length codes.
        let field = |value: usize| u32::try_from(value).unwrap_or(0);
        bits.put(field(self.literal_count - 257), 5);
        bits.put(field(self.distance_count - 1), 5);
        bits.put(field(self.code_length_count - 4), 4);
        for &symbol in &CODE_LENGTH_ORDER[..self.code_length_count] {
            bits.put(u32::from(self.code_lengths[symbol]), 3);
        }
        let code = Writing::new(&self.code_lengths);
        for &(symbol, extra) in &self.runs {
            code.put(bits, usize::from(symbol));
            bits.put(u32::from(extra), run_extra(symbol));
        }
    }
}

/// Returns the number of extra bits after a symbol of the code for code
/// lengths.
fn run_extra(symbol: u8) -> u8 {
    match symbol {
        16 => 2,
        17 => 3,
        18 => 7,
        _ => 0,
    }
}

/// Run-length codes a sequence of code lengths: runs of zeros as symbols
/// 17 and 18, and repeats of another length as symbol 16.
fn runs(lengths: &[u8]) -> Vec<(u8, u8)> {
    let mut runs = Vec::new();
    let mut at = 0;
    while at < lengths.len() {
        let value = lengths[at];
        let same = lengths[at..]
            .iter()
            .take_while(|&&length| length == value)
            .count();
        let mut left = same;
        if value == 0 {
            while left >= 11 {
                let times = left.min(138);
                runs.push((18, u8::try_from(times - 11).unwrap_or(0)));
                left -= times;
            }
            if left >= 3 {
                runs.push((17, u8::try_from(left - 3).unwrap_or(0)));
                left = 0;
            }
        } else {
            runs.push((value, 0));
            left -= 1;
            while left >= 3 {
                let times = left.min(6);
                runs.push((16, u8::try_from(times - 3).unwrap_or(0)));
                left -= times;
            }
        }
        runs.extend(std::iter::repeat_n((value, 0), left));
        at += same;
    }
    runs
}

/// Writes bits, least significant first, into the output.
struct BitWriter<'o> {
    output: &'o mut Vec<u8>,
    held: u64,
    count: usize,
}

impl BitWriter<'_> {
    /// Writes the lowest `count` bits of `value`.
    fn put(&mut self, value: u32, count: u8) {
        self.held |= u64::from(value) << self.count;
        self.count += usize::from(count);
        while self.count >= 8 {
            self.output.push(self.held.to_le_bytes()[0]);
            self.held >>= 8;
            self.count -= 8;
        }
    }

    /// Writes the bits held, padded to a whole byte.
    fn finish(&mut self) {
        if self.count > 0 {
            self.put(0, u8::try_from(8 - self.count).unwrap_or(0));
        }
        self.held = 0;
    }

    /// Writes `data` as stored blocks, the last of them final if `last`.
    fn stored(&mut self, data: &[u8], last: bool) {
        let blocks = data.len().div_ceil(MAX_STORED).max(1);
        for block in 0..blocks {
            let chunk = data
                .get(block * MAX_STORED..)
                .map_or(&[][..], |rest| &rest[..rest.len().min(MAX_STORED)]);
            self.put(u32::from(last && block + 1 == blocks), 3);
            self.finish();
            let length = u16::try_from(chunk.len()).unwrap_or(0);
            self.output.extend_from_slice(&length.to_le_bytes());
            self.output.extend_from_slice(&(!length).to_le_bytes());
            self.output.extend_from_slice(chunk);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small deterministic pseudo-random number generator (xorshift).
    struct Numbers(u64);

    impl Numbers {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, limit: u64) -> u64 {
            self.next() % limit
        }
    }

    /// Text in the shape of a Tor directory: many similar lines, with
    /// names, digests, addresses and flags that vary.
    fn directory(length: usize) -> Vec<u8> {
        const FLAGS: &[&str] = &[
            "Fast", "Guard", "HSDir", "Running", "Stable", "V2Dir", "Valid",
        ];
        const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut numbers = Numbers(0x2545_f491_4f6c_dd1d);
        let mut text = Vec::with_capacity(length + 256);
        while text.len() < length {
            let digest: String = (0..27)
                .map(|_| char::from(DIGITS[usize::try_from(numbers.below(64)).unwrap()]))
                .collect();
            text.extend_from_slice(
                format!(
                    "r relay{} {digest} 2026-11-{:02} {:02}:{:02}:00 {}.{}.{}.{} {} 0\n",
                    numbers.below(5000),
                    1 + numbers.below(28),
                    numbers.below(24),
                    numbers.below(60),
                    numbers.below(256),
                    numbers.below(256),
                    numbers.below(256),
                    numbers.below(256),
                    [443, 9001, 9030, 8080][usize::try_from(numbers.below(4)).unwrap()],
                )
                .as_bytes(),
            );
            text.extend_from_slice(b"s");
            for flag in FLAGS {
                if numbers.below(3) > 0 {
                    text.push(b' ');
                    text.extend_from_slice(flag.as_bytes());
                }
            }
            text.extend_from_slice(
                format!(
                    "\nv Tor 0.4.{}.{}\nw Bandwidth={}\n",
                    7 + numbers.below(3),
                    numbers.below(20),
                    numbers.below(100_000)
                )
                .as_bytes(),
            );
        }
        text.truncate(length);
        text
    }

    /// Bytes that mix runs, random stretches and repeated pieces.
    fn mixed(length: usize) -> Vec<u8> {
        let mut numbers = Numbers(0x9e37_79b9_7f4a_7c15);
        let mut data = Vec::with_capacity(length + 70_000);
        while data.len() < length {
            match numbers.below(4) {
                0 => data.extend(std::iter::repeat_n(
                    numbers.next().to_le_bytes()[0],
                    usize::try_from(numbers.below(300)).unwrap(),
                )),
                1 => {
                    for _ in 0..numbers.below(2000) {
                        data.push(numbers.next().to_le_bytes()[0]);
                    }
                }
                _ if data.len() > 10 => {
                    let start =
                        usize::try_from(numbers.below(u64::try_from(data.len()).unwrap())).unwrap();
                    let end =
                        (start + usize::try_from(numbers.below(1000)).unwrap()).min(data.len());
                    data.extend_from_within(start..end);
                }
                _ => data.extend_from_slice(b"seed"),
            }
        }
        data.truncate(length);
        data
    }

    fn random(length: usize) -> Vec<u8> {
        let mut numbers = Numbers(0x1234_5678_9abc_def1);
        (0..length)
            .map(|_| numbers.next().to_le_bytes()[5])
            .collect()
    }

    fn compressed(data: &[u8]) -> Vec<u8> {
        let mut output = Vec::with_capacity(data.len() + data.len() / 8 + 1024);
        let room = output.capacity();
        deflate(data, &mut output);
        assert!(output.len() <= room, "the output outgrew its room");
        output
    }

    fn inflated(compressed: &[u8]) -> Result<Vec<u8>, Error> {
        let length = inflated_length(compressed, 1 << 30)?;
        let mut output = vec![0; length];
        inflate_into(compressed, &mut output)?;
        Ok(output)
    }

    fn round_trip(data: &[u8]) -> usize {
        let stream = compressed(data);
        assert!(inflated(&stream).unwrap() == data);
        stream.len()
    }

    #[test]
    fn what_is_compressed_decompresses_to_the_same() {
        assert_eq!(round_trip(b""), 2);
        round_trip(b"a");
        round_trip(b"abc");
        round_trip(b"hello hello hello hello");
        round_trip(&directory(1_000_000));
        round_trip(&mixed(300_000));
        // Text compresses to a fraction of its size, and repeats to almost
        // nothing.
        assert!(round_trip(&directory(200_000)) < 200_000 / 2);
        assert!(round_trip(&vec![0; 1_000_000]) < 2_000);
        assert!(round_trip(&b"ab".repeat(100_000)) < 1_000);
        // Data that does not compress is stored, five bytes longer for
        // each block.
        assert!(round_trip(&random(200_000)) <= 200_000 + 5 * (200_000 / BLOCK_SYMBOLS + 1));
    }

    #[test]
    fn streams_from_another_encoder_are_read() {
        // Streams `flate2` wrote at levels 0, 1, 6 and 9: stored blocks,
        // fixed ones and dynamic ones. Each record is the input's number,
        // the level, the stream's length (four bytes, big-endian) and the
        // stream.
        let mut fixture: &[u8] = include_bytes!("../../tests/fixtures/flate2-streams.bin");
        let mut read = 0;
        while let Some((&[number, level, a, b, c, d], rest)) = fixture.split_first_chunk::<6>() {
            let length = usize::try_from(u32::from_be_bytes([a, b, c, d])).unwrap();
            let (stream, rest) = rest.split_at(length);
            assert!(
                inflated(stream).unwrap() == fixture_input(number),
                "input {number} at level {level}"
            );
            fixture = rest;
            read += 1;
        }
        assert_eq!(fixture.len(), 0);
        assert_eq!(read, 17);
    }

    #[test]
    fn every_block_type_and_code_shape_is_read() {
        // A fixed block, then an empty stored block, then a dynamic block
        // whose distance code has a single one-bit code, which leaves the
        // code incomplete as RFC 1951 allows.
        let mut stream = Vec::new();
        let mut bits = BitWriter {
            output: &mut stream,
            held: 0,
            count: 0,
        };
        let (fixed_literals, fixed_distances) = fixed_lengths();
        let (literals, distances) = (
            Writing::new(&fixed_literals),
            Writing::new(&fixed_distances),
        );
        bits.put(1 << 1, 3);
        literals.put(&mut bits, usize::from(b'x'));
        literals.put(&mut bits, END_OF_BLOCK);
        bits.stored(&[], false);
        let mut literal_lengths = [0; 286];
        literal_lengths[usize::from(b'y')] = 2;
        literal_lengths[END_OF_BLOCK] = 2;
        literal_lengths[257] = 1;
        let mut distance_lengths = [0; 30];
        distance_lengths[0] = 1;
        let header = DynamicHeader::new(&literal_lengths, &distance_lengths);
        bits.put(1 | 2 << 1, 3);
        header.write(&mut bits);
        let (literals, distances_used) = (
            Writing::new(&literal_lengths),
            Writing::new(&distance_lengths),
        );
        literals.put(&mut bits, usize::from(b'y'));
        // A match of three bytes, one back.
        literals.put(&mut bits, 257);
        distances_used.put(&mut bits, 0);
        literals.put(&mut bits, END_OF_BLOCK);
        bits.finish();
        drop(distances);
        assert_eq!(inflated(&stream).unwrap(), b"xyyyy");
    }

    #[test]
    fn a_stream_cut_short_or_with_more_after_it_fails() {
        for data in [
            &b""[..],
            b"hello hello hello",
            &directory(20_000),
            &random(70_000),
        ] {
            let stream = compressed(data);
            for length in 0..stream.len() {
                assert_eq!(
                    inflated_length(&stream[..length], 1 << 30),
                    Err(Error::Truncated),
                    "cut at {length}"
                );
            }
            let mut longer = stream.clone();
            longer.push(0);
            assert_eq!(inflated_length(&longer, 1 << 30), Err(Error::Malformed));
        }
        // A block that is not the last, and nothing after it.
        assert_eq!(inflated_length(&[0x02, 0x00], 10), Err(Error::Truncated));
    }

    #[test]
    fn malformed_streams_fail() {
        // Block type 3.
        assert_eq!(inflated_length(&[0x07], 10), Err(Error::Malformed));
        // A stored block whose length and its complement disagree.
        assert_eq!(
            inflated_length(&[0x01, 0x01, 0x00, 0x00, 0x00, b'a'], 10),
            Err(Error::Malformed)
        );
        // A fixed block whose first symbol is a match, reaching back
        // before the start.
        let mut stream = Vec::new();
        let mut bits = BitWriter {
            output: &mut stream,
            held: 0,
            count: 0,
        };
        let (fixed_literals, fixed_distances) = fixed_lengths();
        let (literals, distances) = (
            Writing::new(&fixed_literals),
            Writing::new(&fixed_distances),
        );
        bits.put(1 | 1 << 1, 3);
        literals.put(&mut bits, 257);
        distances.put(&mut bits, 0);
        literals.put(&mut bits, END_OF_BLOCK);
        bits.finish();
        assert_eq!(inflated_length(&stream, 10), Err(Error::Malformed));
        let mut output = [0; 3];
        assert_eq!(inflate_into(&stream, &mut output), Err(Error::Malformed));
        // A code with more codes of a length than there is room for.
        assert!(Code::new(&[1, 1, 1]).is_err());
        assert!(Code::new(&[1, 2, 2]).is_ok());
    }

    #[test]
    fn the_output_stops_at_its_limit() {
        let stream = compressed(&vec![0; 100_000]);
        assert_eq!(inflated_length(&stream, 100_000), Ok(100_000));
        assert_eq!(inflated_length(&stream, 99_999), Err(Error::TooLong));
        let mut short = vec![0; 99_999];
        assert_eq!(inflate_into(&stream, &mut short), Err(Error::TooLong));
        let mut long = vec![0; 100_001];
        assert_eq!(inflate_into(&stream, &mut long), Err(Error::Truncated));
        let stored = compressed(&random(1_000));
        assert_eq!(inflated_length(&stored, 999), Err(Error::TooLong));
    }

    #[test]
    fn nothing_mangled_panics_as_it_is_decompressed() {
        for data in [directory(3_000), b"hello hello hello".to_vec(), random(300)] {
            let stream = compressed(&data);
            crate::mangle::never_panics(&stream, &mut |stream| {
                if let Ok(length) = inflated_length(stream, 1 << 20) {
                    let mut output = vec![0; length];
                    assert_eq!(inflate_into(stream, &mut output), Ok(()));
                }
            });
        }
    }

    #[test]
    fn codes_never_exceed_their_limit_and_stay_complete() {
        // Counts that grow like the Fibonacci numbers give the deepest
        // Huffman trees.
        let mut counts = vec![1_u32, 1];
        while counts.len() < 30 {
            counts.push(counts[counts.len() - 1] + counts[counts.len() - 2]);
        }
        for limit in [MAX_CODE_LENGTH_BITS, MAX_BITS] {
            let lengths = code_lengths(&counts[..19], limit);
            assert!(
                lengths
                    .iter()
                    .all(|&length| (1..=limit).contains(&usize::from(length)))
            );
            let room: u64 = lengths
                .iter()
                .map(|&length| 1 << (limit - usize::from(length)))
                .sum();
            assert_eq!(room, 1 << limit);
        }
        let lengths = code_lengths(&counts, MAX_BITS);
        let room: u64 = lengths
            .iter()
            .map(|&length| 1 << (MAX_BITS - usize::from(length)))
            .sum();
        assert_eq!(room, 1 << MAX_BITS);
        // One symbol, or none, still gets a code of two one-bit codes.
        assert_eq!(code_lengths(&[0, 5, 0], MAX_BITS), [1, 1, 0]);
        assert_eq!(code_lengths(&[0, 0, 0], MAX_BITS), [1, 1, 0]);
    }

    /// The inputs of the streams in the fixture, by their number there.
    fn fixture_input(number: u8) -> Vec<u8> {
        match number {
            0 => Vec::new(),
            1 => b"hello hello hello, a short text with a few repeats in it".to_vec(),
            2 => directory(40_000),
            3 => mixed(20_000),
            _ => random(5_000),
        }
    }
}
