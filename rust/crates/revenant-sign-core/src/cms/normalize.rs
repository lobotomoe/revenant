//! Rewriting the CoSign digest-algorithm quirk into the plain hash OID.
//!
//! The EKENG CoSign appliance assembles the CMS itself and writes the
//! signature algorithm (`sha1WithRSAEncryption`, 1.2.840.113549.1.1.5) where
//! RFC 5652 expects a digest algorithm (`sha1`, 1.3.14.3.2.26). Lenient
//! verifiers map it back; strict ones (pyHanko, the `cryptography` package)
//! reject the signature before looking any further.
//!
//! Neither `SignedData.digestAlgorithms` nor `SignerInfo.digestAlgorithm` is
//! covered by the RSA signature (only the signed attributes are), so the OID
//! can be replaced after signing. The rewrite is done on the encoded bytes:
//! only the two algorithm identifiers and the lengths of their ancestors
//! change, and every other element, the certificate and the signed attributes
//! above all, is copied byte for byte. Decoding and re-encoding the whole
//! structure would not guarantee that.

use crate::{Result, RevenantError};

/// DER content bytes of `sha1WithRSAEncryption` and `sha1`, and the other
/// RSA-with-hash OIDs the appliance could emit, paired with the bare hash.
const RSA_WITH_HASH_TO_HASH: [(&[u8], &[u8]); 4] = [
    // 1.2.840.113549.1.1.5 -> 1.3.14.3.2.26
    (
        &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05],
        &[0x2B, 0x0E, 0x03, 0x02, 0x1A],
    ),
    // 1.2.840.113549.1.1.11 -> 2.16.840.1.101.3.4.2.1
    (
        &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B],
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
    ),
    // 1.2.840.113549.1.1.12 -> 2.16.840.1.101.3.4.2.2
    (
        &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C],
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02],
    ),
    // 1.2.840.113549.1.1.13 -> 2.16.840.1.101.3.4.2.3
    (
        &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D],
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03],
    ),
];

const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;
const TAG_OID: u8 = 0x06;
const TAG_EXPLICIT_0: u8 = 0xA0;

/// Index of `digestAlgorithms` among the `SignedData` fields.
const SIGNED_DATA_DIGEST_ALGORITHMS: usize = 1;
/// Index of `digestAlgorithm` among the `SignerInfo` fields.
const SIGNER_INFO_DIGEST_ALGORITHM: usize = 2;

/// One DER element: its tag, and where its header and content lie in the
/// buffer it was read from.
#[derive(Debug, Clone, Copy)]
struct Element {
    tag: u8,
    start: usize,
    content_start: usize,
    end: usize,
}

impl Element {
    fn bytes(self, der: &[u8]) -> &[u8] {
        &der[self.start..self.end]
    }

    fn content(self, der: &[u8]) -> &[u8] {
        &der[self.content_start..self.end]
    }
}

/// Replace an RSA-with-hash OID in the digest-algorithm fields of a CMS
/// `SignedData` with the bare hash OID.
///
/// Returns the input unchanged when no field carries such an OID.
///
/// # Errors
///
/// Returns [`RevenantError::Certificate`] if the blob is not a definite-length
/// DER `ContentInfo` wrapping a `SignedData`.
pub fn normalize_digest_algorithms(cms_der: &[u8]) -> Result<Vec<u8>> {
    let content_info = read_element(cms_der, 0, cms_der.len())?;
    if content_info.tag != TAG_SEQUENCE || content_info.end != cms_der.len() {
        return Err(malformed("ContentInfo is not a single SEQUENCE"));
    }
    let info_fields = children(cms_der, content_info)?;
    let [content_type, explicit] = info_fields.as_slice() else {
        return Err(malformed("ContentInfo does not have two fields"));
    };
    if explicit.tag != TAG_EXPLICIT_0 {
        return Err(malformed("ContentInfo content is not [0] EXPLICIT"));
    }
    let explicit_inner = children(cms_der, *explicit)?;
    let [signed_data] = explicit_inner.as_slice() else {
        return Err(malformed("[0] EXPLICIT does not hold one element"));
    };
    if signed_data.tag != TAG_SEQUENCE {
        return Err(malformed("SignedData is not a SEQUENCE"));
    }

    let mut fields: Vec<Vec<u8>> = children(cms_der, *signed_data)?
        .iter()
        .map(|field| field.bytes(cms_der).to_vec())
        .collect();
    let Some(signer_infos_index) = fields.len().checked_sub(1) else {
        return Err(malformed("SignedData has no fields"));
    };
    if fields.len() <= SIGNED_DATA_DIGEST_ALGORITHMS + 1 {
        return Err(malformed(
            "SignedData is missing digestAlgorithms or signerInfos",
        ));
    }

    let mut changed = false;
    fields[SIGNED_DATA_DIGEST_ALGORITHMS] = rewrite_each(
        &fields[SIGNED_DATA_DIGEST_ALGORITHMS],
        TAG_SET,
        &mut changed,
        rewrite_algorithm_identifier,
    )?;
    fields[signer_infos_index] = rewrite_each(
        &fields[signer_infos_index],
        TAG_SET,
        &mut changed,
        rewrite_signer_info,
    )?;
    if !changed {
        return Ok(cms_der.to_vec());
    }

    let signed_data_bytes = encode(TAG_SEQUENCE, &fields.concat());
    let explicit_bytes = encode(TAG_EXPLICIT_0, &signed_data_bytes);
    let mut info_content = content_type.bytes(cms_der).to_vec();
    info_content.extend_from_slice(&explicit_bytes);
    Ok(encode(TAG_SEQUENCE, &info_content))
}

/// Apply `rewrite` to every element of a SET or SEQUENCE, re-encoding the
/// container only if one of them changed.
fn rewrite_each(
    container: &[u8],
    expected_tag: u8,
    changed: &mut bool,
    rewrite: fn(&[u8], &mut bool) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let element = read_element(container, 0, container.len())?;
    if element.tag != expected_tag || element.end != container.len() {
        return Err(malformed("unexpected container tag"));
    }
    let mut inner_changed = false;
    let mut content = Vec::with_capacity(container.len());
    for child in children(container, element)? {
        content.extend_from_slice(&rewrite(child.bytes(container), &mut inner_changed)?);
    }
    if !inner_changed {
        return Ok(container.to_vec());
    }
    *changed = true;
    Ok(encode(expected_tag, &content))
}

/// Rewrite the `digestAlgorithm` of one `SignerInfo`, keeping every other
/// field (signed attributes and signature included) as it was.
fn rewrite_signer_info(signer_info: &[u8], changed: &mut bool) -> Result<Vec<u8>> {
    let element = read_element(signer_info, 0, signer_info.len())?;
    if element.tag != TAG_SEQUENCE {
        return Err(malformed("SignerInfo is not a SEQUENCE"));
    }
    let mut fields: Vec<Vec<u8>> = children(signer_info, element)?
        .iter()
        .map(|field| field.bytes(signer_info).to_vec())
        .collect();
    let Some(digest_algorithm) = fields.get(SIGNER_INFO_DIGEST_ALGORITHM) else {
        return Err(malformed("SignerInfo has no digestAlgorithm"));
    };
    let mut field_changed = false;
    let rewritten = rewrite_algorithm_identifier(digest_algorithm, &mut field_changed)?;
    if !field_changed {
        return Ok(signer_info.to_vec());
    }
    fields[SIGNER_INFO_DIGEST_ALGORITHM] = rewritten;
    *changed = true;
    Ok(encode(TAG_SEQUENCE, &fields.concat()))
}

/// Swap an RSA-with-hash OID in an `AlgorithmIdentifier` for its hash OID,
/// leaving the parameters (usually NULL) untouched.
fn rewrite_algorithm_identifier(identifier: &[u8], changed: &mut bool) -> Result<Vec<u8>> {
    let element = read_element(identifier, 0, identifier.len())?;
    if element.tag != TAG_SEQUENCE {
        return Err(malformed("AlgorithmIdentifier is not a SEQUENCE"));
    }
    let fields = children(identifier, element)?;
    let Some((oid, parameters)) = fields.split_first() else {
        return Err(malformed("AlgorithmIdentifier is empty"));
    };
    if oid.tag != TAG_OID {
        return Err(malformed("AlgorithmIdentifier does not start with an OID"));
    }
    let Some((_, hash_oid)) = RSA_WITH_HASH_TO_HASH
        .iter()
        .find(|(rsa_with_hash, _)| *rsa_with_hash == oid.content(identifier))
    else {
        return Ok(identifier.to_vec());
    };
    let mut content = encode(TAG_OID, hash_oid);
    for parameter in parameters {
        content.extend_from_slice(parameter.bytes(identifier));
    }
    *changed = true;
    Ok(encode(TAG_SEQUENCE, &content))
}

/// The direct children of a constructed element.
fn children(der: &[u8], parent: Element) -> Result<Vec<Element>> {
    let mut found = Vec::new();
    let mut position = parent.content_start;
    while position < parent.end {
        let child = read_element(der, position, parent.end)?;
        position = child.end;
        found.push(child);
    }
    Ok(found)
}

/// Read the definite-length element starting at `start`, which must end at
/// or before `limit`.
fn read_element(der: &[u8], start: usize, limit: usize) -> Result<Element> {
    let tag = *der.get(start).ok_or_else(|| malformed("truncated tag"))?;
    if tag & 0x1F == 0x1F {
        return Err(malformed("multi-byte tags are not expected in CMS"));
    }
    let first_length = *der
        .get(start + 1)
        .ok_or_else(|| malformed("truncated length"))?;
    let (length, header_len) = if first_length < 0x80 {
        (usize::from(first_length), 2)
    } else {
        let count = usize::from(first_length & 0x7F);
        if count == 0 {
            return Err(malformed("indefinite length is not DER"));
        }
        if count > std::mem::size_of::<usize>() {
            return Err(malformed("length field too wide"));
        }
        let digits = der
            .get(start + 2..start + 2 + count)
            .ok_or_else(|| malformed("truncated length"))?;
        let length = digits
            .iter()
            .fold(0usize, |acc, &digit| (acc << 8) | usize::from(digit));
        (length, 2 + count)
    };
    let content_start = start + header_len;
    let end = content_start
        .checked_add(length)
        .filter(|&end| end <= limit)
        .ok_or_else(|| malformed("element overruns its parent"))?;
    Ok(Element {
        tag,
        start,
        content_start,
        end,
    })
}

/// Encode a tag and content with a minimal DER length.
fn encode(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let length = content.len();
    if length < 0x80 {
        out.push(u8::try_from(length).expect("length below 0x80 fits in a byte"));
    } else {
        let digits: Vec<u8> = length
            .to_be_bytes()
            .into_iter()
            .skip_while(|&byte| byte == 0)
            .collect();
        out.push(0x80 | u8::try_from(digits.len()).expect("a usize has at most 8 bytes"));
        out.extend_from_slice(&digits);
    }
    out.extend_from_slice(content);
    out
}

fn malformed(what: &str) -> RevenantError {
    RevenantError::Certificate(format!("Cannot normalize CMS digest algorithm: {what}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cms::{signed_data_from_der, verify_signer_signature, SignatureStatus};
    use der::Encode;

    const SHA1_RSA: &str = "1.2.840.113549.1.1.5";
    const SHA1: &str = "1.3.14.3.2.26";

    /// A CMS in the appliance's shape, quirk OID included (see
    /// `build_cosign_quirk_cms` in the fixture generator).
    const COSIGN_QUIRK_CMS: &[u8] = include_bytes!("../pki/testdata/cms_cosign_digest_quirk.der");
    const COSIGN_QUIRK_CONTENT: &[u8] = b"revenant cosign digest quirk fixture";

    fn appliance_cms() -> Vec<u8> {
        COSIGN_QUIRK_CMS.to_vec()
    }

    fn digest_oids(cms_der: &[u8]) -> (Vec<String>, String) {
        let signed_data = signed_data_from_der(cms_der).unwrap();
        let set = signed_data
            .digest_algorithms
            .iter()
            .map(|alg| alg.oid.to_string())
            .collect();
        let signer = signed_data.signer_infos.0.iter().next().unwrap();
        (set, signer.digest_alg.oid.to_string())
    }

    #[test]
    fn rewrites_both_fields_and_keeps_the_rest() {
        let original = appliance_cms();
        assert_eq!(
            digest_oids(&original),
            (vec![SHA1_RSA.to_owned()], SHA1_RSA.to_owned())
        );

        let normalized = normalize_digest_algorithms(&original).unwrap();
        assert_eq!(
            digest_oids(&normalized),
            (vec![SHA1.to_owned()], SHA1.to_owned())
        );
        // Two 9-byte OIDs became 5-byte ones.
        assert_eq!(original.len() - normalized.len(), 8);

        let before = signed_data_from_der(&original).unwrap();
        let after = signed_data_from_der(&normalized).unwrap();
        assert_eq!(
            before.certificates.to_der().unwrap(),
            after.certificates.to_der().unwrap()
        );
        let signer_before = before.signer_infos.0.iter().next().unwrap();
        let signer_after = after.signer_infos.0.iter().next().unwrap();
        assert_eq!(signer_before.signed_attrs, signer_after.signed_attrs);
        assert_eq!(signer_before.signature, signer_after.signature);
        assert_eq!(
            signer_before.signature_algorithm,
            signer_after.signature_algorithm
        );
        assert_eq!(signer_before.sid, signer_after.sid);
    }

    #[test]
    fn signature_still_verifies_after_rewrite() {
        let original = appliance_cms();
        assert_eq!(
            verify_signer_signature(&original, Some(COSIGN_QUIRK_CONTENT)),
            SignatureStatus::Valid
        );
        let normalized = normalize_digest_algorithms(&original).unwrap();
        assert_eq!(
            verify_signer_signature(&normalized, Some(COSIGN_QUIRK_CONTENT)),
            SignatureStatus::Valid
        );
    }

    #[test]
    fn leaves_a_plain_digest_oid_alone() {
        let normalized = normalize_digest_algorithms(&appliance_cms()).unwrap();
        assert_eq!(
            normalize_digest_algorithms(&normalized).unwrap(),
            normalized
        );
    }

    #[test]
    fn refuses_indefinite_length() {
        let ber = [0x30, 0x80, 0x00, 0x00];
        assert!(normalize_digest_algorithms(&ber).is_err());
    }

    #[test]
    fn refuses_trailing_bytes() {
        let mut cms = appliance_cms();
        cms.push(0x00);
        assert!(normalize_digest_algorithms(&cms).is_err());
    }

    #[test]
    fn encodes_minimal_lengths() {
        assert_eq!(encode(0x04, &[0; 0x7F])[..2], [0x04, 0x7F]);
        assert_eq!(encode(0x04, &[0; 0x80])[..3], [0x04, 0x81, 0x80]);
        assert_eq!(encode(0x04, &[0; 0x100])[..4], [0x04, 0x82, 0x01, 0x00]);
    }
}
