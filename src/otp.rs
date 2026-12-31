//! TOTP code generation (RFC 6238) built on HOTP (RFC 4226).

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl Algorithm {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().replace('-', "").as_str() {
            "SHA1" => Some(Self::Sha1),
            "SHA256" => Some(Self::Sha256),
            "SHA512" => Some(Self::Sha512),
            _ => None,
        }
    }
}

fn hmac_digest(algo: Algorithm, key: &[u8], msg: &[u8]) -> Vec<u8> {
    macro_rules! digest {
        ($h:ty) => {{
            let mut mac = <Hmac<$h>>::new_from_slice(key).expect("HMAC accepts keys of any length");
            mac.update(msg);
            mac.finalize().into_bytes().to_vec()
        }};
    }
    match algo {
        Algorithm::Sha1 => digest!(Sha1),
        Algorithm::Sha256 => digest!(Sha256),
        Algorithm::Sha512 => digest!(Sha512),
    }
}

/// Computes the HOTP code for a given counter.
pub fn hotp(algo: Algorithm, key: &[u8], counter: u64, digits: u32) -> String {
    let hash = hmac_digest(algo, key, &counter.to_be_bytes());
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let bin = u32::from_be_bytes([
        hash[offset] & 0x7f,
        hash[offset + 1],
        hash[offset + 2],
        hash[offset + 3],
    ]);
    let code = bin as u64 % 10u64.pow(digits);
    format!("{:0width$}", code, width = digits as usize)
}

/// Computes the TOTP code for the given UNIX timestamp.
pub fn totp(algo: Algorithm, key: &[u8], unix_time: u64, period: u64, digits: u32) -> String {
    hotp(algo, key, unix_time / period, digits)
}

/// Decodes a Base32 secret (spaces, dashes, lowercase and padding are tolerated).
pub fn decode_secret(s: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        return Err("empty secret".into());
    }
    data_encoding::BASE32_NOPAD
        .decode(cleaned.as_bytes())
        .map_err(|e| format!("invalid Base32 secret: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test vectors from RFC 6238, Appendix B.
    const SEED20: &[u8] = b"12345678901234567890";
    const SEED32: &[u8] = b"12345678901234567890123456789012";
    const SEED64: &[u8] = b"1234567890123456789012345678901234567890123456789012345678901234";

    #[test]
    fn rfc6238_vectors() {
        let cases: &[(u64, &str, &str, &str)] = &[
            (59, "94287082", "46119246", "90693936"),
            (1111111109, "07081804", "68084774", "25091201"),
            (1111111111, "14050471", "67062674", "99943326"),
            (1234567890, "89005924", "91819424", "93441116"),
            (2000000000, "69279037", "90698825", "38618901"),
            (20000000000, "65353130", "77737706", "47863826"),
        ];
        for &(t, s1, s256, s512) in cases {
            assert_eq!(totp(Algorithm::Sha1, SEED20, t, 30, 8), s1);
            assert_eq!(totp(Algorithm::Sha256, SEED32, t, 30, 8), s256);
            assert_eq!(totp(Algorithm::Sha512, SEED64, t, 30, 8), s512);
        }
    }

    #[test]
    fn base32_decoding() {
        assert_eq!(decode_secret("GEZD GNBV-gy3t qojq").unwrap(), b"1234567890");
        assert_eq!(decode_secret("GEZDGNBVGY3TQOJQ====").unwrap(), b"1234567890");
        assert!(decode_secret("").is_err());
        assert!(decode_secret("!!!").is_err());
    }
}
