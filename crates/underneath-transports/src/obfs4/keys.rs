//! The key pair of a handshake, and the encoding that sends its public key
//! as bytes that look random.
//!
//! The curve is Curve25519 (RFC 7748, section 4.1), `v^2 = g(u)` with
//! `g(u) = u^3 + A u^2 + u` and `A = 486662`, over the field of
//! `p = 2^255 - 19` elements.
//!
//! # From a representative to a point
//!
//! This is the Elligator 2 map of RFC 9380, section 6.7.1, with `J = A`,
//! `K = 1` and `Z = 2`. A representative `r` gives two candidates:
//!
//! ```text
//! x1 = -A / (1 + 2 r^2)
//! x2 = -x1 - A = 2 r^2 x1
//! ```
//!
//! The denominator is never zero: `-1` is a square, since `p = 1 (mod 4)`,
//! and 2 is not, so `r^2 = -1/2` has no solution. `u^2 + A u` is the same
//! for both candidates, so `g(x2) = 2 r^2 g(x1)`. For `r != 0`, exactly one
//! of `g(x1)` and `g(x2)` is therefore a square, and that candidate is the
//! u-coordinate of a point. For `r = 0`, `g(x1) = g(-A) = -A` is not a
//! square, and the result is `x2 = 0`, the point of order 2.
//!
//! # From a point to a representative
//!
//! Solving each formula for `r^2` gives, for a point with coordinate `u`:
//!
//! ```text
//! u = x1:  r^2 = -(u + A) / (2 u)
//! u = x2:  r^2 = -u / (2 (u + A))
//! ```
//!
//! The product of the two is `(1/2)^2`, a square, so either both have a
//! solution or neither has, and about half of all points have one. The map
//! takes `x1` with one sign of `v` and `x2` with the other (steps 6 and 7),
//! so the first solution belongs to one of the points `(u, v)` and `(u, -v)`
//! and the second to the other. This is the inverse map of the Elligator
//! paper, section 5.3.
//!
//! The representatives of one point are `r` and `-r` (section 5.3). One of
//! them is at most `(p - 1) / 2 = 2^254 - 10` and is the one that is sent
//! (section 5.4). A uniformly random point that has a representative thus
//! gives a uniformly random number from 0 to `2^254 - 10`, which differs
//! from 254 random bits by a probability of less than `2^-250`.

use core::ops::Add;
use std::io;

use curve25519_dalek::constants::EIGHT_TORSION;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::traits::Identity;
use fiat_crypto::curve25519_64::{
    fiat_25519_add, fiat_25519_carry, fiat_25519_carry_mul, fiat_25519_carry_square,
    fiat_25519_from_bytes, fiat_25519_loose_field_element, fiat_25519_opp, fiat_25519_relax,
    fiat_25519_tight_field_element, fiat_25519_to_bytes,
};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, CtOption};
use zeroize::Zeroizing;

use super::random;

/// How many secrets are tried before giving up. Each has a representative
/// with a probability of about one half, so all of them fail with a
/// probability of about `2^-128`.
const TRIES: usize = 128;

/// A key pair for one handshake.
pub(crate) struct Keys {
    pub(super) secret: Zeroizing<[u8; 32]>,
    pub(super) public: [u8; 32],
    /// The public key as it is sent.
    pub(super) representative: [u8; 32],
}

impl Keys {
    /// Makes a new key pair.
    ///
    /// # Errors
    ///
    /// Fails if the system gives no random bytes, or if no secret that was
    /// tried has a public key with a representative.
    pub(crate) fn generate() -> io::Result<Self> {
        for _ in 0..TRIES {
            let mut secret = Zeroizing::new([0; 32]);
            random::fill(secret.as_mut_slice())?;
            // Bits 0 to 2 choose the point of low order, bit 3 the preimage,
            // and bits 6 and 7 are the free bits of the representative.
            let mut choices = Zeroizing::new([0; 1]);
            random::fill(choices.as_mut_slice())?;
            let [choices] = *choices;

            let public = public_key(&secret, choices & 0b111);
            let from_x1 = Choice::from((choices >> 3) & 1);
            // This branch shows only that a secret is discarded, and nothing
            // of the one that is kept.
            if let Some(mut representative) = representative_of(&public, from_x1).into_option() {
                if let Some(highest) = representative.last_mut() {
                    *highest |= choices & 0b1100_0000;
                }
                return Ok(Self {
                    secret,
                    public,
                    representative,
                });
            }
        }
        Err(io::Error::other(
            "no secret that was tried has a public key that can be encoded",
        ))
    }
}

/// Returns the public key that `representative` stands for. Every value
/// stands for one.
pub(super) fn public_from(representative: &[u8; 32]) -> [u8; 32] {
    let mut low_bits = *representative;
    if let Some(highest) = low_bits.last_mut() {
        *highest &= 0b0011_1111;
    }
    let r = Field::from_bytes(low_bits);

    // RFC 9380, section 6.7.1. Step 2 is not needed, since the denominator
    // is never zero.
    let r2 = r.square();
    let denominator = Field::ONE.add(r2.add(r2));
    let x1 = Field::A.negate().mul(denominator.invert());
    let x2 = x1.add(Field::A).negate();
    Field::select(x2, x1, curve(x1).is_square()).to_bytes()
}

/// Returns the public key of `secret`, plus the point of low order with the
/// number `low_order`, from 0 to 7.
///
/// A multiple of the base point alone is in the subgroup of prime order.
/// Someone who maps representatives back to points can test for that, and
/// only one random point in eight passes. With a random point of low order
/// added, the public key can be any point of the curve. X25519 multiplies
/// it by a clamped scalar, a multiple of 8 (RFC 7748, section 5), which
/// takes the added point to the identity and leaves the shared secret as it
/// is.
///
/// Clamping leaves `2^251` scalars, which reach about half of the subgroup of
/// prime order. To tell that half from the other is to learn something of the
/// discrete logarithm of the key, which X25519 already relies on being hard.
fn public_key(secret: &[u8; 32], low_order: u8) -> [u8; 32] {
    let mut added = EdwardsPoint::identity();
    for (number, point) in (0_u8..).zip(&EIGHT_TORSION) {
        added.conditional_assign(point, number.ct_eq(&low_order));
    }
    EdwardsPoint::mul_base_clamped(*secret)
        .add(added)
        .to_montgomery()
        .to_bytes()
}

/// Returns the representative of a point with the u-coordinate `public`, if
/// it has one, with the two highest bits zero. It is the representative
/// that gives `public` as `x1` if `from_x1` is set, and as `x2` otherwise.
///
/// `public` must be the u-coordinate of a point of the curve other than
/// `(0, 0)`. A public key always is: a clamped scalar is not a multiple of
/// the order of the base point, so the key is never a point of low order.
/// Neither denominator is then zero, as `u = -A` is not on the curve.
fn representative_of(public: &[u8; 32], from_x1: Choice) -> CtOption<[u8; 32]> {
    let u = Field::from_bytes(*public);
    let u_plus_a = u.add(Field::A);
    let numerator = Field::select(u, u_plus_a, from_x1).negate();
    let divisor = Field::select(u_plus_a, u, from_x1);
    let (r, exists) = numerator.mul(divisor.add(divisor).invert()).sqrt();

    // For r <= (p - 1) / 2, 2 r is less than p and is even. For any larger r,
    // 2 r is reduced by p once and is odd.
    let is_upper = r.add(r).is_odd();
    CtOption::new(Field::select(r, r.negate(), is_upper).to_bytes(), exists)
}

/// Returns `g(u) = u^3 + A u^2 + u`, computed as `((u + A) u + 1) u`.
fn curve(u: Field) -> Field {
    u.add(Field::A).mul(u).add(Field::ONE).mul(u)
}

/// An element of the field of `p = 2^255 - 19` elements.
///
/// The operations take constant time. Each result is carried, so that every
/// value is within the bounds that the next operation needs.
#[derive(Clone, Copy)]
struct Field(fiat_25519_tight_field_element);

impl Field {
    const ZERO: Self = Self::small(0);
    const ONE: Self = Self::small(1);
    const TWO: Self = Self::small(2);
    /// The coefficient `A` of the curve.
    const A: Self = Self::small(486_662);

    /// Returns `value`, which must be below `2^51`, the size of a limb.
    const fn small(value: u64) -> Self {
        Self(fiat_25519_tight_field_element([value, 0, 0, 0, 0]))
    }

    /// Reads a little-endian number modulo `p`, without its highest bit, as
    /// RFC 7748, section 5, reads a u-coordinate.
    fn from_bytes(mut bytes: [u8; 32]) -> Self {
        if let Some(highest) = bytes.last_mut() {
            *highest &= 0b0111_1111;
        }
        let mut out = Self::ZERO;
        fiat_25519_from_bytes(&mut out.0, &bytes);
        out
    }

    /// Returns the little-endian bytes of the number, reduced below `p`.
    fn to_bytes(self) -> [u8; 32] {
        let mut out = [0; 32];
        fiat_25519_to_bytes(&mut out, &self.0);
        out
    }

    fn carry(loose: &fiat_25519_loose_field_element) -> Self {
        let mut out = Self::ZERO;
        fiat_25519_carry(&mut out.0, loose);
        out
    }

    fn relax(self) -> fiat_25519_loose_field_element {
        let mut out = fiat_25519_loose_field_element([0; 5]);
        fiat_25519_relax(&mut out, &self.0);
        out
    }

    fn add(self, other: Self) -> Self {
        let mut out = fiat_25519_loose_field_element([0; 5]);
        fiat_25519_add(&mut out, &self.0, &other.0);
        Self::carry(&out)
    }

    fn negate(self) -> Self {
        let mut out = fiat_25519_loose_field_element([0; 5]);
        fiat_25519_opp(&mut out, &self.0);
        Self::carry(&out)
    }

    fn mul(self, other: Self) -> Self {
        let mut out = Self::ZERO;
        fiat_25519_carry_mul(&mut out.0, &self.relax(), &other.relax());
        out
    }

    fn square(self) -> Self {
        let mut out = Self::ZERO;
        fiat_25519_carry_square(&mut out.0, &self.relax());
        out
    }

    /// Raises to the power whose highest byte is `high`, whose lowest is
    /// `low`, and whose 30 bytes between them are all ones. Every power used
    /// here has this form. The time depends on the power, which is a
    /// constant, and not on the number raised.
    fn pow(self, high: u8, low: u8) -> Self {
        let middle = core::iter::repeat_n(0xff, 30);
        let mut out = Self::ONE;
        for byte in core::iter::once(high).chain(middle).chain([low]) {
            for bit in [0x80_u8, 0x40, 0x20, 0x10, 0x08, 0x04, 0x02, 0x01] {
                out = out.square();
                if byte & bit != 0 {
                    out = out.mul(self);
                }
            }
        }
        out
    }

    /// Returns the inverse, and 0 for 0: `a^(p - 2)`, by Fermat's theorem,
    /// with `p - 2 = 2^255 - 21`.
    fn invert(self) -> Self {
        self.pow(0x7f, 0xeb)
    }

    /// Tells whether this is a square, 0 included, by Euler's criterion:
    /// `a^((p - 1) / 2)` is `-1` if and only if `a` is not a square, with
    /// `(p - 1) / 2 = 2^254 - 10`.
    fn is_square(self) -> Choice {
        !self.pow(0x3f, 0xf6).ct_eq(&Self::ONE.negate())
    }

    /// Returns a square root, and whether there is one. Without one, the
    /// number returned has no meaning.
    ///
    /// Let `c = a^((p + 3) / 8)`, which is a whole power since
    /// `p = 5 (mod 8)`. Then `c^2 = a * a^((p - 1) / 4)`. If `a` is a square,
    /// the second factor is a square root of 1, so `c^2` is `a` or `-a`. In
    /// the second case the root is `i c` with `i^2 = -1`. Such an `i` is
    /// `2^((p - 1) / 4)`, since 2 is not a square and so
    /// `2^((p - 1) / 2) = -1`.
    ///
    /// The powers are `(p + 3) / 8 = 2^252 - 2` and
    /// `(p - 1) / 4 = 2^253 - 5`.
    fn sqrt(self) -> (Self, Choice) {
        let c = self.pow(0x0f, 0xfe);
        let i = Self::TWO.pow(0x1f, 0xfb);
        let root = Self::select(c.mul(i), c, c.square().ct_eq(&self));
        (root, root.square().ct_eq(&self))
    }

    /// Tells whether the number, reduced below `p`, is odd.
    fn is_odd(self) -> Choice {
        let [lowest, ..] = self.to_bytes();
        Choice::from(lowest & 1)
    }

    /// Returns `if_set` if `choice` is set, and `if_not` otherwise.
    fn select(if_not: Self, if_set: Self, choice: Choice) -> Self {
        Self(fiat_25519_tight_field_element(
            <[u64; 5]>::conditional_select(&if_not.0.0, &if_set.0.0, choice),
        ))
    }
}

impl ConstantTimeEq for Field {
    /// Compares the numbers reduced below `p`, since one number has several
    /// forms in limbs.
    fn ct_eq(&self, other: &Self) -> Choice {
        self.to_bytes().ct_eq(&other.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use curve25519_dalek::{MontgomeryPoint, Scalar};

    use super::super::vectors::MAPPED;
    use super::*;

    /// The base point of RFC 7748, section 4.1: `u` is 9, and this is `v`.
    const BASE_V: &str = "d9d3ce7ea2c5e929b2617c6d7e4d3d924cd148772cdd1ee0b486a0b8a119ae20";
    /// The bytes 1 to 32, a square.
    const COUNT: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

    fn bytes(hex: &str) -> [u8; 32] {
        assert_eq!(hex.len(), 64);
        let mut out = [0; 32];
        for (byte, digits) in out.iter_mut().zip(hex.as_bytes().chunks(2)) {
            *byte = u8::from_str_radix(core::str::from_utf8(digits).unwrap(), 16).unwrap();
        }
        out
    }

    fn field(hex: &str) -> Field {
        Field::from_bytes(bytes(hex))
    }

    fn random() -> [u8; 32] {
        let mut out = [0; 32];
        random::fill(&mut out).unwrap();
        out
    }

    fn masked(mut representative: [u8; 32]) -> [u8; 32] {
        *representative.last_mut().unwrap() &= 0x3f;
        representative
    }

    fn is_on_curve(public: &[u8; 32]) -> bool {
        curve(Field::from_bytes(*public)).is_square().into()
    }

    /// Tells whether the map of `representative` takes `x1`.
    fn is_from_x1(representative: &[u8; 32]) -> bool {
        let r2 = Field::from_bytes(masked(*representative)).square();
        let x1 = Field::A
            .negate()
            .mul(Field::ONE.add(r2.add(r2)).invert())
            .to_bytes();
        x1 == public_from(representative)
    }

    #[test]
    fn field_matches_known_values() {
        let a = field(COUNT);
        let v = field(BASE_V);
        for (result, expected) in [
            (
                a.mul(v),
                "e3ab7e15acc874666782e12ebd875e9fbb224d82ad84dedb1e37778d114e2706",
            ),
            (
                a.add(v),
                "dad5d182a7cbf031bb6b87798b5b4ca25de35b8b41f335f8cda0bbd4be37cd40",
            ),
            (
                a.negate(),
                "ecfdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e05f",
            ),
            (
                a.invert(),
                "e5faf5a435158b4cc68d583058fece071d8b8d20ed6abf17651a73c28fec414d",
            ),
            (
                Field::TWO.invert(),
                "f7ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff3f",
            ),
        ] {
            assert_eq!(result.to_bytes(), bytes(expected));
        }
        assert_eq!(v.square().to_bytes(), curve(Field::small(9)).to_bytes());
        assert_eq!(a.square().to_bytes(), a.mul(a).to_bytes());
        assert_eq!(Field::ZERO.invert().to_bytes(), [0; 32]);
        assert_eq!(a.negate().add(a).to_bytes(), [0; 32]);
    }

    #[test]
    fn field_bytes_are_reduced() {
        assert_eq!(field(COUNT).to_bytes(), bytes(COUNT));
        let p = "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f";
        assert_eq!(field(p).to_bytes(), [0; 32]);
        // 2^255 - 1 is 18, and the highest bit is ignored.
        assert_eq!(
            Field::from_bytes([0xff; 32]).to_bytes(),
            Field::small(18).to_bytes()
        );
        assert!(bool::from(Field::ONE.is_odd()));
        assert!(!bool::from(Field::ONE.negate().is_odd()));
    }

    #[test]
    fn squares_are_told_apart_and_have_roots() {
        for (value, square) in [
            (Field::ZERO, true),
            (Field::ONE, true),
            (Field::ONE.negate(), true),
            (Field::small(4), true),
            (field(COUNT), true),
            (Field::TWO, false),
            (Field::A.negate(), false),
            // The discriminant of u^2 + A u + 1, so that g(u) is 0 for u = 0
            // alone.
            (Field::A.square().add(Field::small(4).negate()), false),
        ] {
            assert_eq!(bool::from(value.is_square()), square);
            assert_eq!(bool::from(value.sqrt().1), square);
        }
        for _ in 0..64 {
            let square = Field::from_bytes(random()).square();
            let (root, exists) = square.sqrt();
            assert!(bool::from(exists));
            assert_eq!(root.square().to_bytes(), square.to_bytes());
        }
    }

    #[test]
    fn select_takes_the_chosen_number() {
        let select = |choice| Field::select(Field::ONE, Field::TWO, Choice::from(choice));
        assert_eq!(select(0).to_bytes(), Field::ONE.to_bytes());
        assert_eq!(select(1).to_bytes(), Field::TWO.to_bytes());
    }

    #[test]
    fn recorded_representatives_map_to_their_keys() {
        assert_ne!(MAPPED, []);
        for (representative, public) in MAPPED {
            assert_eq!(public_from(&bytes(representative)), bytes(public));
        }
    }

    /// The pairs `u[0]` and `Q.x` of RFC 9380, appendix J.4.2, which are
    /// written with the highest byte first.
    #[test]
    fn standard_vectors_map_to_their_points() {
        for (r, u) in [
            (
                "608d892b641f0328523802a6603427c26e55e6f27e71a91a478148d45b5093cd",
                "51125222da5e763d97f3c10fcc92ea6860b9ccbbd2eb1285728f566721c1e65b",
            ),
            (
                "46f5b22494bfeaa7f232cc8d054be68561af50230234d7d1d63d1d9abeca8da5",
                "7d56d1e08cb0ccb92baf069c18c49bb5a0dcd927eff8dcf75ca921ef7f3e6eeb",
            ),
            (
                "235fe40c443766ce7e18111c33862d66c3b33267efa50d50f9e8e5d252a40aaa",
                "3fbe66b9c9883d79e8407150e7c2a1c8680bee496c62fabe4619a72b3cabe90f",
            ),
            (
                "001e92a544463bda9bd04ddbe3d6eed248f82de32f522669efc5ddce95f46f5b",
                "227e0bb89de700385d19ec40e857db6e6a3e634b1c32962f370d26f84ff19683",
            ),
            (
                "1a68a1af9f663592291af987203393f707305c7bac9c8d63d6a729bdc553dc19",
                "3bcd651ee54d5f7b6013898aab251ee8ecc0688166fce6e9548d38472f6bd196",
            ),
        ] {
            let mut r = bytes(r);
            r.reverse();
            // A number above (p - 1) / 2 does not fit in 254 bits. Its
            // negative maps to the same point.
            let r = Field::from_bytes(r);
            let r = Field::select(r, r.negate(), r.add(r).is_odd());
            let mut u = bytes(u);
            u.reverse();
            assert_eq!(public_from(&r.to_bytes()), u);
        }
    }

    #[test]
    fn every_input_maps_to_the_curve() {
        assert_eq!(public_from(&[0; 32]), [0; 32]);
        let mut inputs = vec![[0; 32], [0xff; 32], bytes(COUNT)];
        inputs.extend((0..256).map(|_| random()));
        for input in inputs {
            let public = public_from(&input);
            assert!(is_on_curve(&public));
            assert!(MontgomeryPoint(public).to_edwards(0).is_some());
        }
    }

    #[test]
    fn the_two_highest_bits_are_ignored() {
        let mut representative = masked(random());
        let public = public_from(&representative);
        for _ in 0..3 {
            let highest = representative.last_mut().unwrap();
            *highest = highest.checked_add(0x40).unwrap();
            assert_eq!(public_from(&representative), public);
        }
    }

    #[test]
    fn a_point_has_both_preimages_or_none() {
        let mut encoded = 0_u32;
        for _ in 0..256 {
            let public = public_key(&random(), 0);
            let from_x1 = representative_of(&public, Choice::from(1)).into_option();
            let from_x2 = representative_of(&public, Choice::from(0)).into_option();
            assert_eq!(from_x1.is_some(), from_x2.is_some());
            if let (Some(from_x1), Some(from_x2)) = (from_x1, from_x2) {
                encoded = encoded.checked_add(1).unwrap();
                assert_ne!(from_x1, from_x2);
                for (representative, is_x1) in [(from_x1, true), (from_x2, false)] {
                    assert_eq!(public_from(&representative), public);
                    assert_eq!(is_from_x1(&representative), is_x1);
                }
            }
        }
        // The mean is 128 and the standard deviation 8.
        assert!((64..=192).contains(&encoded), "{encoded} of 256");
    }

    /// Mapping a random number and back gives the number again, so that no
    /// representative is left out or sent in another form.
    #[test]
    fn every_representative_can_be_sent() {
        for _ in 0..256 {
            let representative = masked(random());
            let public = public_from(&representative);
            let from_x1 = Choice::from(u8::from(is_from_x1(&representative)));
            assert_eq!(
                representative_of(&public, from_x1).into_option(),
                Some(representative)
            );
        }
    }

    #[test]
    fn every_point_of_low_order_can_be_added() {
        let secret = random();
        let clean = EdwardsPoint::mul_base_clamped(secret);
        let keys: Vec<_> = (0..8).map(|number| public_key(&secret, number)).collect();
        for (key, point) in keys.iter().zip(&EIGHT_TORSION) {
            assert_eq!(*key, clean.add(*point).to_montgomery().to_bytes());
        }
        assert_eq!(keys.iter().collect::<HashSet<_>>().len(), 8);
    }

    #[test]
    fn generated_keys_agree_and_look_random() {
        let peer = random();
        let peer_public = MontgomeryPoint::mul_base_clamped(peer);
        // Multiplying by the order of the base point, which is odd, leaves
        // only a point of low order.
        let order_less_one = Scalar::ZERO - Scalar::ONE;
        let mut low_order = HashSet::new();
        let mut free_bits = HashSet::new();
        let mut preimages = HashSet::new();
        let mut set_in_any = [0_u8; 32];
        let mut set_in_all = [0xff_u8; 32];

        for _ in 0..256 {
            let keys = Keys::generate().unwrap();
            assert_eq!(public_from(&keys.representative), keys.public);

            let public = MontgomeryPoint(keys.public);
            let shared = public.mul_clamped(peer);
            assert_eq!(shared, peer_public.mul_clamped(*keys.secret));
            assert_ne!(shared.to_bytes(), [0; 32]);
            // The same holds between two generated keys.
            let other = Keys::generate().unwrap();
            assert_eq!(
                public.mul_clamped(*other.secret),
                MontgomeryPoint(other.public).mul_clamped(*keys.secret)
            );

            let point = public.to_edwards(0).unwrap();
            let mut y = (point * order_less_one).add(point).compress().to_bytes();
            *y.last_mut().unwrap() &= 0x7f;
            low_order.insert(y);
            free_bits.insert(keys.representative.last().unwrap() >> 6);
            preimages.insert(is_from_x1(&keys.representative));
            for ((any, all), byte) in set_in_any
                .iter_mut()
                .zip(&mut set_in_all)
                .zip(keys.representative)
            {
                *any |= byte;
                *all &= byte;
            }
        }

        // The key does not tell a point from its negative, which has the same
        // y-coordinate on the Edwards curve. The eight points of low order
        // have five y-coordinates.
        assert_eq!(low_order.len(), 5);
        assert_eq!(free_bits.len(), 4);
        assert_eq!(preimages.len(), 2);
        // Every bit is set in some representatives and clear in others.
        assert_eq!(set_in_any, [0xff; 32]);
        assert_eq!(set_in_all, [0; 32]);
    }
}
