// Copyright 2026 Censgate LLC.
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

//! Validation functions for PII patterns.
//!
//! These functions provide additional validation beyond regex matching
//! to reduce false positives. For example, credit card numbers must
//! pass the Luhn checksum, and IBANs have country-specific formats.

use crate::types::EntityType;

/// Validate a detected entity value based on its type.
///
/// Returns a confidence adjustment factor:
/// - 1.0: Validation passed or not applicable
/// - 0.0-0.99: Validation partially passed (reduces confidence)
/// - 0.0: Validation failed (entity should be rejected)
pub fn validate_entity(entity_type: &EntityType, value: &str) -> f32 {
    match entity_type {
        EntityType::CreditCard => validate_credit_card(value),
        EntityType::IbanCode | EntityType::Iban => validate_iban(value),
        EntityType::UsSsn => validate_us_ssn(value),
        EntityType::UkNino => validate_uk_nino(value),
        EntityType::UkNhs => validate_uk_nhs(value),
        EntityType::Isbn => validate_isbn(value),
        EntityType::IpAddress => validate_ip_address(value),
        EntityType::HttpBasicAuth => validate_http_basic_auth(value),
        EntityType::DatabaseConnectionString => validate_database_url(value),
        _ => 1.0, // No validation available
    }
}

/// Reject a database link whose password is a variable or a placeholder, as in
/// `postgres://app:${DB_PASSWORD}@db/app`.
///
/// Returns 1.0 whenever the link may hold a password: also a default inside
/// the variable, one in the query, and a well-known one such as `postgres`.
pub fn validate_database_url(value: &str) -> f32 {
    let Some((_, rest)) = value.split_once("://") else {
        return 1.0;
    };
    let (credentials, place) = match rest.split_once('@') {
        // A second `@` may belong to the password.
        Some((_, place)) if place.contains('@') => return 1.0,
        Some(parts) => parts,
        None => return 1.0,
    };
    let Some((_, password)) = credentials.split_once(':') else {
        return 1.0;
    };
    let names_a_secret = |text: &str| {
        let text = text.to_ascii_lowercase();
        ["pass", "pw", "secret", "token", "key"]
            .iter()
            .any(|name| text.contains(name))
    };
    let more = place
        .splitn(2, '?')
        .flat_map(|part| part.split(['&', ';']))
        .filter_map(|part| part.split_once('='))
        .any(|(name, value)| {
            name.contains('%')
                || names_a_secret(name)
                || (name.eq_ignore_ascii_case("options")
                    || name.eq_ignore_ascii_case("authMechanismProperties"))
                    && value
                        .to_ascii_lowercase()
                        .replace("%20", " ")
                        .replace("%2c", ",")
                        .replace("%3d", "=")
                        .replace("%3a", ":")
                        .split([',', '+', ' '])
                        .filter_map(|option| option.split_once(['=', ':']))
                        .any(|(name, _)| name.contains('%') || names_a_secret(name))
        });
    if is_placeholder(password) && !more {
        0.0
    } else {
        1.0
    }
}

/// Whether the whole of `password` names a secret instead of being one.
fn is_placeholder(password: &str) -> bool {
    let named = |open: &str, close: &str| {
        password
            .strip_prefix(open)
            .and_then(|rest| rest.strip_suffix(close))
            .is_some_and(is_name)
    };
    // `$ECRET1` and `$DEMO_PASS1` are likely passwords, `$DB_PASSWORD` is not.
    let shell = password.strip_prefix('$').is_some_and(|name| {
        is_name(name)
            && !name.chars().any(|c| c.is_ascii_lowercase())
            && name.split('_').any(|word| {
                matches!(
                    word,
                    "PASSWORD" | "PASSWD" | "PASS" | "PWD" | "PW" | "SECRET" | "TOKEN" | "KEY"
                )
            })
    });
    let capitals = matches!(
        password,
        "PASSWORD"
            | "PASSWD"
            | "PASS"
            | "PWD"
            | "DB_PASSWORD"
            | "DB_PASS"
            | "DATABASE_PASSWORD"
            | "YOUR_PASSWORD"
            | "MY_PASSWORD"
            | "USER_PASSWORD"
    );
    // In a shell, what follows a `-` in `${DB_PASSWORD-…}` is a default.
    shell
        || capitals
        || (named("${", "}") && !password.contains('-'))
        || named("{{", "}}")
        || named("{", "}")
        || named("<", ">")
        || named("%", "%")
        || named("%(", ")s")
        || matches!(password, "%s" | "%v" | "{}" | "…")
        || (!password.is_empty() && password.chars().all(|c| c == '•'))
}

/// A variable's name, such as `DB_PASSWORD`, `env.DB_PASSWORD` or `your-password`.
fn is_name(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Decode-validate an HTTP Basic credential token (the value after `Basic `).
///
/// Requires canonical base64 padding, UTF-8 printable ASCII with no NUL, and
/// a `user:password` split where both sides are non-empty.
pub fn validate_http_basic_auth(value: &str) -> f32 {
    let token = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))
        .unwrap_or(value);
    if !is_canonical_b64(token) {
        return 0.0;
    }
    let Ok(bytes) = decode_base64(token) else {
        return 0.0;
    };
    let Ok(plain) = std::str::from_utf8(&bytes) else {
        return 0.0;
    };
    if plain.contains('\0') || !plain.chars().all(|c| c.is_ascii() && !c.is_ascii_control()) {
        return 0.0;
    }
    let Some((user, password)) = plain.split_once(':') else {
        return 0.0;
    };
    if user.is_empty() || password.is_empty() {
        return 0.0;
    }
    1.0
}

fn is_canonical_b64(token: &str) -> bool {
    if token.is_empty() || !token.len().is_multiple_of(4) {
        return false;
    }
    let pad = token.bytes().rev().take_while(|&b| b == b'=').count();
    if pad > 2 {
        return false;
    }
    let body_len = token.len() - pad;
    if !token.as_bytes()[..body_len]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'+' || *b == b'/')
    {
        return false;
    }
    // Reject non-canonical unused padding bits (`dTpwYXN=` vs `dTpwYXM=`).
    let Ok(bytes) = decode_base64(token) else {
        return false;
    };
    encode_base64(&bytes) == token
}

fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i];
        let b1 = bytes.get(i + 1).copied();
        let b2 = bytes.get(i + 2).copied();
        out.push(TABLE[(b0 >> 2) as usize] as char);
        match (b1, b2) {
            (Some(b1), Some(b2)) => {
                out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            }
            (Some(b1), None) => {
                out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
                out.push(TABLE[((b1 & 0x0f) << 2) as usize] as char);
                out.push('=');
            }
            (None, _) => {
                out.push(TABLE[((b0 & 0x03) << 4) as usize] as char);
                out.push('=');
                out.push('=');
            }
        }
        i += 3;
    }
    out
}

fn decode_base64(token: &str) -> Result<Vec<u8>, ()> {
    const TABLE: [i8; 256] = {
        let mut t = [-1i8; 256];
        let mut i = 0;
        while i < 26 {
            t[(b'A' + i as u8) as usize] = i;
            t[(b'a' + i as u8) as usize] = 26 + i;
            i += 1;
        }
        i = 0;
        while i < 10 {
            t[(b'0' + i as u8) as usize] = 52 + i;
            i += 1;
        }
        t[b'+' as usize] = 62;
        t[b'/' as usize] = 63;
        t
    };
    let mut out = Vec::with_capacity(token.len() / 4 * 3);
    let bytes = token.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let a = TABLE[bytes[i] as usize];
        let b = TABLE[bytes[i + 1] as usize];
        if a < 0 || b < 0 {
            return Err(());
        }
        out.push(((a as u8) << 2) | ((b as u8) >> 4));
        if bytes[i + 2] != b'=' {
            let c = TABLE[bytes[i + 2] as usize];
            if c < 0 {
                return Err(());
            }
            out.push(((b as u8) << 4) | ((c as u8) >> 2));
            if bytes[i + 3] != b'=' {
                let d = TABLE[bytes[i + 3] as usize];
                if d < 0 {
                    return Err(());
                }
                out.push(((c as u8) << 6) | (d as u8));
            }
        } else if bytes[i + 3] != b'=' {
            return Err(());
        }
        i += 4;
    }
    Ok(out)
}

/// Validate credit card number using Luhn algorithm.
///
/// The Luhn algorithm (mod 10) is used by most credit card issuers.
pub fn validate_credit_card(value: &str) -> f32 {
    let digits: Vec<u32> = value
        .chars()
        .filter(|c| c.is_ascii_digit())
        .filter_map(|c| c.to_digit(10))
        .collect();

    if digits.len() < 13 || digits.len() > 19 {
        return 0.0;
    }

    if luhn_check(&digits) {
        1.0
    } else {
        0.0
    }
}

/// Luhn algorithm implementation
fn luhn_check(digits: &[u32]) -> bool {
    let mut sum = 0;
    let mut double = false;

    for &digit in digits.iter().rev() {
        let mut d = digit;
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }

    sum.is_multiple_of(10)
}

/// Validate IBAN format and checksum.
///
/// IBAN validation:
/// 1. Check length matches country-specific requirements
/// 2. Verify mod-97 checksum
pub fn validate_iban(value: &str) -> f32 {
    let cleaned: String = value.chars().filter(|c| c.is_alphanumeric()).collect();

    if !cleaned.is_ascii() || !(15..=34).contains(&cleaned.len()) {
        return 0.0;
    }

    let Some((country_code, rest)) = cleaned.split_at_checked(2) else {
        return 0.0;
    };
    if !country_code.bytes().all(|byte| byte.is_ascii_alphabetic())
        || !rest.bytes().take(2).all(|byte| byte.is_ascii_digit())
    {
        return 0.0;
    }

    // Validate length for known countries
    let expected_length = get_iban_length(country_code);
    if expected_length > 0 && cleaned.len() != expected_length {
        return 0.5; // Partial match - wrong length for country
    }

    // Mod-97 checksum validation
    if validate_iban_checksum(&cleaned) {
        1.0
    } else {
        0.0
    }
}

/// Get expected IBAN length for a country
fn get_iban_length(country_code: &str) -> usize {
    match country_code.to_uppercase().as_str() {
        "GB" => 22,
        "DE" => 22,
        "FR" => 27,
        "ES" => 24,
        "IT" => 27,
        "NL" => 18,
        "BE" => 16,
        "AT" => 20,
        "CH" => 21,
        "IE" => 22,
        "PL" => 28,
        "PT" => 25,
        "SE" => 24,
        "NO" => 15,
        "DK" => 18,
        "FI" => 18,
        _ => 0, // Unknown country
    }
}

/// Validate IBAN mod-97 checksum
fn validate_iban_checksum(iban: &str) -> bool {
    let Some((prefix, body)) = iban.split_at_checked(4) else {
        return false;
    };

    // Convert letters to numbers (A=10, B=11, etc.)
    let mut numeric = String::new();
    for c in body.chars().chain(prefix.chars()) {
        if c.is_ascii_digit() {
            numeric.push(c);
        } else if c.is_ascii_alphabetic() {
            let val = c.to_ascii_uppercase() as u32 - 'A' as u32 + 10;
            numeric.push_str(&val.to_string());
        }
    }

    // Calculate mod 97 (handle large numbers by processing in chunks)
    let mut remainder: u64 = 0;
    for chunk in numeric.as_bytes().chunks(9) {
        let chunk_str: String = std::str::from_utf8(chunk).unwrap_or("0").to_string();
        let combined = format!("{}{}", remainder, chunk_str);
        remainder = combined.parse::<u64>().unwrap_or(0) % 97;
    }

    remainder == 1
}

/// Validate US Social Security Number format.
///
/// SSN rules:
/// - Cannot start with 000, 666, or 900-999
/// - Middle group cannot be 00
/// - Last group cannot be 0000
pub fn validate_us_ssn(value: &str) -> f32 {
    let digits: String = value.chars().filter(|c| c.is_ascii_digit()).collect();

    if digits.len() != 9 {
        return 0.0;
    }

    let area: u32 = digits[0..3].parse().unwrap_or(0);
    let group: u32 = digits[3..5].parse().unwrap_or(0);
    let serial: u32 = digits[5..9].parse().unwrap_or(0);

    // Invalid area numbers
    if area == 0 || area == 666 || area >= 900 {
        return 0.0;
    }

    // Invalid group or serial
    if group == 0 || serial == 0 {
        return 0.0;
    }

    1.0
}

/// Validate UK National Insurance Number format.
///
/// NINO format: 2 letters + 6 digits + 1 letter (A-D)
/// First letter cannot be D, F, I, Q, U, V
/// Second letter cannot be D, F, I, O, Q, U, V
/// Prefixes BG, GB, NK, KN, TN, NT, ZZ are invalid
pub fn validate_uk_nino(value: &str) -> f32 {
    let cleaned: String = value
        .chars()
        .filter(|c| c.is_alphanumeric())
        .collect::<String>()
        .to_uppercase();

    if cleaned.len() != 9 {
        return 0.0;
    }

    let prefix: String = cleaned.chars().take(2).collect();
    let suffix = cleaned.chars().last().unwrap_or('X');

    // Check invalid prefixes
    let invalid_prefixes = ["BG", "GB", "NK", "KN", "TN", "NT", "ZZ"];
    if invalid_prefixes.contains(&prefix.as_str()) {
        return 0.0;
    }

    // Check first letter restrictions
    let first = prefix.chars().next().unwrap_or('X');
    if "DFIQUV".contains(first) {
        return 0.0;
    }

    // Check second letter restrictions
    let second = prefix.chars().nth(1).unwrap_or('X');
    if "DFIOQUV".contains(second) {
        return 0.0;
    }

    // Check suffix is A-D
    if !"ABCD".contains(suffix) {
        return 0.0;
    }

    // Check middle 6 characters are digits
    let middle: String = cleaned.chars().skip(2).take(6).collect();
    if !middle.chars().all(|c| c.is_ascii_digit()) {
        return 0.0;
    }

    1.0
}

/// Validate UK NHS Number using mod-11 checksum.
pub fn validate_uk_nhs(value: &str) -> f32 {
    let digits: Vec<u32> = value
        .chars()
        .filter(|c| c.is_ascii_digit())
        .filter_map(|c| c.to_digit(10))
        .collect();

    if digits.len() != 10 {
        return 0.0;
    }

    // Mod-11 checksum: multiply first 9 digits by weights 10-2
    let weights = [10, 9, 8, 7, 6, 5, 4, 3, 2];
    let sum: u32 = digits
        .iter()
        .take(9)
        .zip(weights.iter())
        .map(|(d, w)| d * w)
        .sum();

    let remainder = 11 - (sum % 11);
    let check_digit = if remainder == 11 { 0 } else { remainder };

    if check_digit == 10 {
        return 0.0; // Invalid NHS number
    }

    if digits[9] == check_digit {
        1.0
    } else {
        0.0
    }
}

/// Validate ISBN-10 or ISBN-13 checksum.
pub fn validate_isbn(value: &str) -> f32 {
    let cleaned: String = value
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == 'X' || *c == 'x')
        .collect();

    match cleaned.len() {
        10 => validate_isbn10(&cleaned),
        13 => validate_isbn13(&cleaned),
        _ => 0.0,
    }
}

fn validate_isbn10(isbn: &str) -> f32 {
    let mut sum = 0;
    for (i, c) in isbn.chars().enumerate() {
        let digit = if c == 'X' || c == 'x' {
            10
        } else {
            c.to_digit(10).unwrap_or(0)
        };
        sum += digit * (10 - i as u32);
    }

    if sum.is_multiple_of(11) {
        1.0
    } else {
        0.0
    }
}

fn validate_isbn13(isbn: &str) -> f32 {
    let digits: Vec<u32> = isbn.chars().filter_map(|c| c.to_digit(10)).collect();

    if digits.len() != 13 {
        return 0.0;
    }

    let sum: u32 = digits
        .iter()
        .enumerate()
        .map(|(i, &d)| if i % 2 == 0 { d } else { d * 3 })
        .sum();

    if sum.is_multiple_of(10) {
        1.0
    } else {
        0.0
    }
}

/// Validate IPv4 address octets are in valid range.
pub fn validate_ip_address(value: &str) -> f32 {
    let octets: Vec<&str> = value.split('.').collect();

    if octets.len() != 4 {
        return 0.0;
    }

    for octet in octets {
        match octet.parse::<u32>() {
            Ok(n) if n <= 255 => continue,
            _ => return 0.0,
        }
    }

    1.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uppercase_password_with_a_placeholder_word_is_still_a_secret() {
        let password = ["PINE", "PASS", "QUARTZ"].join("_");
        let link = format!("postgres://app:{password}@db/app");
        assert_eq!(validate_database_url(&link), 1.0);
    }

    #[test]
    fn ordinary_database_parameter_values_are_not_secret_names() {
        let link = "postgres://app:$DB_PASSWORD@db/app";
        for param in [
            "application_name=compass",
            "application_name=comp%61ss",
            "application_name=compass?password=unchanged",
            "options=application_name%3Dcompass",
        ] {
            assert_eq!(validate_database_url(&format!("{link}?{param}")), 0.0);
        }
    }

    #[test]
    fn a_database_link_without_a_password_is_no_secret() {
        for password in [
            "${DB_PASSWORD}",
            "$DB_PASSWORD",
            "${env.DB_PASSWORD}",
            "{{db-password}}",
            "{password}",
            "<password>",
            "<your-password>",
            "%DB_PASSWORD%",
            "%(password)s",
            "%s",
            "{}",
            "•••",
            "PASSWORD",
            "DB_PASSWORD",
            "YOUR_PASSWORD",
        ] {
            let link = format!("postgres://app:{password}@db.internal:5432/app");
            assert!(validate_database_url(&link) < 0.1, "{link}");
            let link = format!("{link}?sslmode=disable");
            assert!(validate_database_url(&link) < 0.1, "{link}");
        }
    }

    #[test]
    fn a_database_link_that_may_hold_a_password_is_one() {
        for link in [
            "postgres://app:hunter2@localhost/app",
            "postgres://postgres:postgres@localhost/app",
            "postgres://app:password@db/app",
            "postgres://app:changeme@db/app",
            // A mask in a log, or a password of these characters.
            "postgres://app:***@db/app",
            "postgres://app:xxxx@db/app",
            "postgres://app:...@db/app",
            "postgres://app:${DB_PASSWORD:-hunter2}@db/app",
            "postgres://app:${DB_PASSWORD-hunter2}@db/app",
            "postgres://app:${DB_PASSWORD}hunter2@db/app",
            "mongodb://app:${DB_PASSWORD}@db/app?authMechanismProperties=AWS_SESSION_%54OKEN%3Ahunter2",
            "postgres://app:$ecret1@db/app",
            "postgres://app:{a!b}@db/app",
            "postgres://app:xxxy@db/app",
            "postgres://app:COMPASS7@db/app",
            "postgres://app:$DB_PASSWORD@hunter2@db/app",
            "postgres://app:$DB_PASSWORD@db/app?sslpassword=hunter2",
            "redis://${DB_USER}:hunter2@db",
            "postgres://app:COMPASS@db/app",
            "postgres://app:$ECRET1@db/app",
            "postgres://app:$DEMO_PASS1@db/app",
            "postgres://app:$DB_PASSWORD@db/app?%70assword=hunter2",
            "postgres://app:$DB_PASSWORD@db/app?options=password%3Dhunter2",
            "postgres://app:$DB_PASSWORD@db/app;password=hunter2",
            "postgres://app:$DB_PASSWORD@db/app&pwd=hunter2",
        ] {
            assert!(validate_database_url(link) > 0.9, "{link}");
        }
    }

    #[test]
    fn test_luhn_valid_cards() {
        // Valid test card numbers
        assert_eq!(validate_credit_card("4532015112830366"), 1.0);
        assert_eq!(validate_credit_card("5425233430109903"), 1.0);
        assert_eq!(validate_credit_card("374245455400126"), 1.0);
        assert_eq!(validate_credit_card("3782 822463 10005"), 1.0);
        assert_eq!(validate_credit_card("4532-0151-1283-0366"), 1.0);
    }

    #[test]
    fn test_luhn_invalid_cards() {
        assert_eq!(validate_credit_card("4532015112830367"), 0.0);
        assert_eq!(validate_credit_card("1234567890123456"), 0.0);
    }

    #[test]
    fn test_valid_ssn() {
        assert_eq!(validate_us_ssn("123-45-6789"), 1.0);
        assert_eq!(validate_us_ssn("123456789"), 1.0);
    }

    #[test]
    fn test_invalid_ssn() {
        assert_eq!(validate_us_ssn("000-12-3456"), 0.0); // Invalid area
        assert_eq!(validate_us_ssn("666-12-3456"), 0.0); // Invalid area
        assert_eq!(validate_us_ssn("900-12-3456"), 0.0); // Invalid area
        assert_eq!(validate_us_ssn("123-00-3456"), 0.0); // Invalid group
        assert_eq!(validate_us_ssn("123-45-0000"), 0.0); // Invalid serial
    }

    #[test]
    fn test_valid_uk_nino() {
        assert_eq!(validate_uk_nino("AB123456C"), 1.0);
        assert_eq!(validate_uk_nino("JG103759A"), 1.0);
    }

    #[test]
    fn test_invalid_uk_nino() {
        assert_eq!(validate_uk_nino("BG123456A"), 0.0); // Invalid prefix
        assert_eq!(validate_uk_nino("DA123456A"), 0.0); // Invalid first letter
        assert_eq!(validate_uk_nino("AB123456E"), 0.0); // Invalid suffix
    }

    #[test]
    fn test_valid_iban() {
        assert_eq!(validate_iban("GB82WEST12345698765432"), 1.0);
        assert_eq!(validate_iban("DE89370400440532013000"), 1.0);
        assert_eq!(validate_iban("GB82 WEST 1234 5698 7654 32"), 1.0);
        assert_eq!(validate_iban("DE89 3704 0044 0532 0130 00"), 1.0);
    }

    #[test]
    fn test_invalid_iban() {
        assert_eq!(validate_iban("GB82WEST12345698765433"), 0.0); // Bad checksum
        assert_eq!(validate_iban("XX00000000000000"), 0.0);
    }

    #[test]
    fn test_valid_isbn() {
        assert_eq!(validate_isbn("0-306-40615-2"), 1.0); // ISBN-10
        assert_eq!(validate_isbn("978-0-306-40615-7"), 1.0); // ISBN-13
    }

    #[test]
    fn test_valid_ip() {
        assert_eq!(validate_ip_address("192.168.1.1"), 1.0);
        assert_eq!(validate_ip_address("0.0.0.0"), 1.0);
        assert_eq!(validate_ip_address("255.255.255.255"), 1.0);
    }

    #[test]
    fn test_invalid_ip() {
        assert_eq!(validate_ip_address("256.1.1.1"), 0.0);
        assert_eq!(validate_ip_address("1.1.1"), 0.0);
    }

    #[test]
    fn test_http_basic_auth_requires_user_password() {
        let ok = format!("{}{}", "dXNlcm5hbWU6", "cGFzc3dvcmQ=");
        assert_eq!(validate_http_basic_auth(&ok), 1.0);
        assert_eq!(validate_http_basic_auth("not-base64"), 0.0);
        // "::::" is valid base64 alphabet but decodes without a colon pair.
        assert_eq!(validate_http_basic_auth("QQ=="), 0.0);
    }

    #[test]
    fn test_http_basic_auth_rejects_noncanonical_unused_bits() {
        // "u:pas" encodes as dTpwYXM=; dTpwYXN= differs only in unused pad bits.
        assert_eq!(validate_http_basic_auth("dTpwYXM="), 1.0);
        assert_eq!(validate_http_basic_auth("dTpwYXN="), 0.0);
        assert_eq!(
            encode_base64(&decode_base64("dTpwYXM=").unwrap()),
            "dTpwYXM="
        );
    }
}
