//! Bitwarden vault item format 1 (SDK bitwarden-vault/cipher/blob and
//! bitwarden-crypto/safe/data_envelope). Never put the open document in Db.

use crate::{base64, cipherstring::CipherString, locked::Keys};
use anyhow::{anyhow, ensure, Context, Result};
use coset::{cbor, iana, CborSerializable, CoseEncrypt0, CoseKey, Label};
use ring::aead::{self, Aad, LessSafeKey, Nonce};
use serde_json::Value;
use zeroize::Zeroizing;

const CONTENT_TYPE: &str = "application/x.bitwarden.cbor-padded";
const OBJECT: i64 = -80002;
const CONTENT: i64 = -80001;
const ALG: iana::Algorithm = iana::Algorithm::A256GCM;

#[derive(serde::Deserialize, serde::Serialize)]
struct Sealed {
    format_version: u8,
    wrapped_cek: String,
    envelope: String,
}

/// Check the outer format even on a locked background sync. Decryption
/// and full authentication are deferred until the vault is unlocked.
pub(crate) fn supported(data: &str) -> bool {
    serde_json::from_str::<Sealed>(data).is_ok_and(|s| {
        s.format_version == 1
            && !s.wrapped_cek.is_empty()
            && !s.envelope.is_empty()
    })
}

fn unwrap(cipher: &str, keys: &Keys) -> Result<Zeroizing<Vec<u8>>> {
    let c = CipherString::new(cipher)?;
    ensure!(
        matches!(c, CipherString::Symmetric { mac: Some(_), .. }),
        "missing authentication tag"
    );
    Ok(Zeroizing::new(c.decrypt_symmetric(keys, None)?))
}

fn unpad(input: &[u8]) -> Result<&[u8]> {
    let &n = input.last().context("missing padding")?;
    let len = input.len().checked_sub(n.into()).context("short input")?;
    ensure!(
        n > 0 && input[len..].iter().all(|b| *b == n),
        "invalid padding"
    );
    Ok(&input[..len])
}

fn pad(bytes: &mut Vec<u8>, minimum: usize) {
    let n = minimum.saturating_sub(bytes.len()).max(1);
    bytes.resize(
        bytes.len() + n,
        u8::try_from(n).expect("fixed minimum below 256"),
    );
}

fn aes(raw: &[u8]) -> Result<LessSafeKey> {
    let key = aead::UnboundKey::new(&aead::AES_256_GCM, raw)
        .map_err(|_| anyhow!("invalid content key"))?;
    Ok(LessSafeKey::new(key))
}

fn open(data: &str, item: &Keys) -> Result<Value> {
    let sealed: Sealed = serde_json::from_str(data)?;
    ensure!(sealed.format_version == 1, "unsupported sealed item format");
    let wrapped = unwrap(&sealed.wrapped_cek, item)?;
    let mut key = CoseKey::from_slice(unpad(&wrapped)?)
        .map_err(|_| anyhow!("invalid COSE key"))?;
    ensure!(
        key.kty == coset::KeyType::Assigned(iana::KeyType::Symmetric)
            && key.alg == Some(coset::Algorithm::Assigned(ALG))
            && key.key_id.len() == 16
            && key.key_ops.contains(&coset::KeyOperation::Assigned(
                iana::KeyOperation::Decrypt
            )),
        "unexpected content key type"
    );
    let raw = key
        .params
        .drain(..)
        .find(|(k, _)| *k == Label::Int(-1))
        .and_then(|(_, v)| v.into_bytes().ok())
        .context("missing key bytes")?;
    let cipher = aes(&Zeroizing::new(raw))?;
    let msg = CoseEncrypt0::from_slice(&base64::decode(sealed.envelope)?)
        .map_err(|_| anyhow!("invalid COSE envelope"))?;
    let header = &msg.protected.header;
    ensure!(
        header.alg == Some(coset::Algorithm::Assigned(ALG))
            && header.key_id == key.key_id
            && header.content_type
                == Some(coset::ContentType::Text(CONTENT_TYPE.into()))
            && header.crit.is_empty(),
        "wrong vault envelope header"
    );
    // As in the SDK, pre-namespace headers are valid; contradictory ones are not.
    for (label, value) in &header.rest {
        if *label == Label::Int(OBJECT) {
            ensure!(*value == 2.into(), "not a data envelope");
        }
        if *label == Label::Int(CONTENT) {
            ensure!(*value == 1.into(), "not a vault item");
        }
    }
    let nonce = Nonce::try_assume_unique_for_key(&msg.unprotected.iv)
        .map_err(|_| anyhow!("invalid nonce"))?;
    let bytes = Zeroizing::new(msg.decrypt_ciphertext(
        &[],
        || anyhow!("missing ciphertext"),
        |ct, aad| {
            let mut buf = ct.to_vec();
            let len = cipher
                .open_in_place(nonce, Aad::from(aad), &mut buf)
                .map_err(|_| anyhow!("vault item authentication failed"))?
                .len();
            buf.truncate(len);
            Ok(buf)
        },
    )?);
    let mut input = unpad(&bytes)?;
    let doc: Value = cbor::from_reader(&mut input)
        .map_err(|_| anyhow!("invalid vault item CBOR"))?;
    ensure!(
        input.is_empty()
            && doc["version"] == "1"
            && doc["content"].is_object(),
        "unknown vault item version"
    );
    Ok(doc)
}

fn seal(doc: &Value, item: &Keys) -> Result<String> {
    // Rotate the CEK on every write. Its serialized key is padded beyond
    // 64 bytes to distinguish it from legacy CBC/HMAC keys.
    let raw = Zeroizing::new(rand::random::<[u8; 32]>());
    let cipher = aes(raw.as_slice())?;
    let kid = rand::random::<[u8; 16]>().to_vec();
    let key = coset::CoseKeyBuilder::new_symmetric_key(raw.to_vec())
        .key_id(kid.clone())
        .algorithm(ALG)
        .add_key_op(iana::KeyOperation::Decrypt)
        .build();
    let mut bytes = Zeroizing::new(
        key.to_vec().map_err(|_| anyhow!("failed to encode key"))?,
    );
    pad(&mut bytes, 65);
    let wrapped_cek =
        CipherString::encrypt_symmetric(item, &bytes)?.to_string();
    let mut plaintext = Zeroizing::new(Vec::new());
    cbor::into_writer(doc, &mut *plaintext)
        .map_err(|_| anyhow!("failed to encode item"))?;
    pad(&mut plaintext, 64);
    let iv = rand::random::<[u8; 12]>();
    let msg = coset::CoseEncrypt0Builder::new()
        .protected(
            coset::HeaderBuilder::new()
                .algorithm(ALG)
                .key_id(kid)
                .content_type(CONTENT_TYPE.into())
                .value(OBJECT, 2.into())
                .value(CONTENT, 1.into())
                .build(),
        )
        .unprotected(coset::HeaderBuilder::new().iv(iv.to_vec()).build())
        .try_create_ciphertext(&plaintext, &[], |pt, aad| {
            let mut buf = pt.to_vec();
            cipher
                .seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(iv),
                    Aad::from(aad),
                    &mut buf,
                )
                .map_err(|_| anyhow!("failed to encrypt item"))?;
            Ok::<_, anyhow::Error>(buf)
        })?
        .build();
    let envelope = base64::encode(
        msg.to_vec()
            .map_err(|_| anyhow!("failed to encode envelope"))?,
    );
    Ok(serde_json::to_string(&Sealed {
        format_version: 1,
        wrapped_cek,
        envelope,
    })?)
}

fn item_key(entry: &crate::db::Entry, parent: &Keys) -> Result<Keys> {
    let raw =
        unwrap(entry.key.as_deref().context("missing item key")?, parent)?;
    ensure!(raw.len() == 64, "unsupported item key format");
    let mut locked = crate::locked::Vec::new();
    locked.extend(raw.iter().copied());
    Ok(Keys::new(locked))
}

/// Expand a sealed item to the existing *encrypted* cache representation.
/// Keep the original envelope, not a plaintext copy or a lossy reconstruction.
pub fn expand(entry: &mut crate::db::Entry, parent: &Keys) -> Result<()> {
    use crate::db::{EntryData, Field, HistoryEntry, Uri};
    fn list(v: &Value) -> Result<&[Value]> {
        if v.is_null() {
            Ok(&[])
        } else {
            v.as_array()
                .map(Vec::as_slice)
                .context("expected list in item")
        }
    }
    let keys = item_key(entry, parent)?;
    let doc =
        open(entry.sealed.as_deref().context("missing envelope")?, &keys)?;
    let c = &doc["content"];
    let t = &c["typeData"];
    let enc = |v: &Value| -> Result<String> {
        Ok(CipherString::encrypt_symmetric(
            &keys,
            v.as_str().context("expected text in item")?.as_bytes(),
        )?
        .to_string())
    };
    let opt = |v: &Value| (!v.is_null()).then(|| enc(v)).transpose();
    let field = |key: &str| opt(&t[key]);
    let data = match t["type"].as_str().context("missing vault item type")? {
        "login" => EntryData::Login {
            username: field("username")?,
            password: field("password")?,
            totp: field("totp")?,
            uris: list(&t["uris"])?
                .iter()
                .filter(|u| !u["uri"].is_null())
                .map(|u| {
                    Ok(Uri {
                        uri: enc(&u["uri"])?,
                        match_type: serde_json::from_value(
                            u["match"].clone(),
                        )?,
                    })
                })
                .collect::<Result<_>>()?,
        },
        "card" => EntryData::Card {
            cardholder_name: field("cardholderName")?,
            number: field("number")?,
            brand: field("brand")?,
            exp_month: field("expMonth")?,
            exp_year: field("expYear")?,
            code: field("code")?,
        },
        "identity" => EntryData::Identity {
            title: field("title")?,
            first_name: field("firstName")?,
            middle_name: field("middleName")?,
            last_name: field("lastName")?,
            address1: field("address1")?,
            address2: field("address2")?,
            address3: field("address3")?,
            city: field("city")?,
            state: field("state")?,
            postal_code: field("postalCode")?,
            country: field("country")?,
            phone: field("phone")?,
            email: field("email")?,
            ssn: field("ssn")?,
            license_number: field("licenseNumber")?,
            passport_number: field("passportNumber")?,
            username: field("username")?,
        },
        "sshKey" => EntryData::SshKey {
            private_key: field("privateKey")?,
            public_key: field("publicKey")?,
            fingerprint: field("fingerprint")?,
        },
        "secureNote" => EntryData::SecureNote,
        _ => anyhow::bail!("unsupported sealed vault item type"),
    };
    entry.name = enc(&c["name"])?;
    entry.notes = opt(&c["notes"])?;
    entry.data = data;
    entry.fields = list(&c["fields"])?
        .iter()
        .map(|f| {
            Ok(Field {
                ty: serde_json::from_value(f["type"].clone())?,
                linked_id: serde_json::from_value(f["linkedId"].clone())?,
                name: opt(&f["name"])?,
                value: opt(&f["value"])?,
            })
        })
        .collect::<Result<_>>()?;
    entry.history = list(&c["passwordHistory"])?
        .iter()
        .map(|h| {
            Ok(HistoryEntry {
                last_used_date: h["lastUsedDate"]
                    .as_str()
                    .context("missing history date")?
                    .parse::<jiff::Timestamp>()?
                    .to_string(),
                password: enc(&h["password"])?,
            })
        })
        .collect::<Result<_>>()?;
    Ok(())
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct NewLogin {
    pub name: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub notes: Option<String>,
    pub uris: Vec<crate::db::Uri>,
}

/// The item key is independent of the content key and survives edits.
pub fn create(login: &NewLogin, parent: &Keys) -> Result<(String, String)> {
    let mut raw = Zeroizing::new([0u8; 64]);
    rand::Rng::fill(&mut rand::rng(), raw.as_mut_slice());
    let key =
        CipherString::encrypt_symmetric(parent, raw.as_slice())?.to_string();
    let mut locked = crate::locked::Vec::new();
    locked.extend(raw.iter().copied());
    let uris: Vec<_> = login
        .uris
        .iter()
        .map(|u| serde_json::json!({"uri":u.uri,"match":u.match_type}))
        .collect();
    let doc = serde_json::json!({"version":"1", "content":{
        "name":login.name, "notes":login.notes,
        "typeData":{"type":"login", "username":login.username,"password":login.password,
                    "uris":uris, "totp":null, "autofillOnPageLoad":null,
                    "httpAuthenticationEnabled":false, "passwordRevisionDate":null}
    }});
    Ok((key, seal(&doc, &Keys::new(locked))?))
}

/// Patch only editable fields. Unknown metadata, passkeys, and custom fields
/// stay inside the authenticated document and never enter a legacy PUT.
pub fn edit(entry: &crate::db::Entry, parent: &Keys) -> Result<String> {
    let keys = item_key(entry, parent)?;
    let mut doc =
        open(entry.sealed.as_deref().context("missing envelope")?, &keys)?;
    let c = &mut doc["content"];
    let decrypt = |value: &Option<String>| -> Result<Value> {
        match value {
            None => Ok(Value::Null),
            Some(s) => Ok(std::str::from_utf8(&unwrap(s, &keys)?)?.into()),
        }
    };
    match &entry.data {
        crate::db::EntryData::Login { password, .. }
            if c["typeData"]["type"] == "login" =>
        {
            let new = decrypt(password)?;
            if c["typeData"]["password"] != new {
                let now = jiff::Timestamp::now().to_string();
                let old = c["typeData"]["password"].take();
                if !old.is_null() {
                    if c["passwordHistory"].is_null() {
                        c["passwordHistory"] = Value::Array(Vec::new());
                    }
                    let history = c["passwordHistory"]
                        .as_array_mut()
                        .context("invalid password history")?;
                    let previous = serde_json::json!({"lastUsedDate":now,"password":old});
                    history.insert(0, previous);
                }
                c["typeData"]["password"] = new;
                c["typeData"]["passwordRevisionDate"] = now.into();
            }
        }
        crate::db::EntryData::SecureNote
            if c["typeData"]["type"] == "secureNote" => {}
        _ => anyhow::bail!("cannot edit this sealed item"),
    }
    c["notes"] = decrypt(&entry.notes)?;
    seal(&doc, &keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalid_wrapping_and_padding() {
        assert!(unpad(&[]).is_err());
        assert!(unpad(&[0]).is_err());
        assert!(unpad(&[1, 2]).is_err());
        assert!(unpad(&[4]).is_err());
        assert!(!supported(
            r#"{"format_version":2,"wrapped_cek":"k","envelope":"e"}"#
        ));
        let mut k = crate::locked::Vec::new();
        k.extend([1; 64].into_iter());
        let keys = Keys::new(k);
        for malformed in ["!.x", "2.AA==|AA==|AA==", "2.AA==|AA=="] {
            assert!(unwrap(malformed, &keys).is_err());
        }
    }

    // Public fixture from bitwarden/sdk-internal at 01be1a51aebc856862e0156e0beab386667c0b0b,
    // crates/bitwarden-vault/src/cipher/blob/sealed.rs.
    #[test]
    fn sdk_vector() {
        let mut bytes = crate::locked::Vec::new();
        bytes.extend(base64::decode("ytx2yTeNHMbFXIV0Et+PdH12TP6Od/SSJPryvQPqh3xacJI6Z1f3fyRjvNa5mhq/jncIN6KRkv+2j3EaS2D9cA==").unwrap().into_iter());
        let keys = Keys::new(bytes);
        let doc = open(include_str!("test-blob.json"), &keys).unwrap();
        assert_eq!(doc["content"]["name"], "Test Cipher");
        let copy = seal(&doc, &keys).unwrap();
        assert_eq!(open(&copy, &keys).unwrap(), doc);
        let mut tampered: Sealed = serde_json::from_str(&copy).unwrap();
        let mut bytes = base64::decode(&tampered.envelope).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        tampered.envelope = base64::encode(bytes);
        assert!(
            open(&serde_json::to_string(&tampered).unwrap(), &keys).is_err()
        );
    }
}
