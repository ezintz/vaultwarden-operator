//! Vaultwarden `/api/sync` model, and decryption.
#![allow(dead_code)]
//!
//! Faithfully ports the relevant parts of api_client.go and client.go:
//! - `decryptCipher` → `decrypt_cipher`
//!
//! Unlike the Go version, names match exactly and every value has one explicit source.

use reqwest::Client as HttpClient;
use serde::de::{SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;
use thiserror::Error;
use tracing::warn;

use super::cose::{decrypt_blob, is_blob, BlobTypeData};
use super::crypto::{decrypt_cipher_key, decrypt_str, CryptoError, VaultKey};
use super::server::{read_json, HttpError, LARGEST_VAULT};
use crate::crd::SecretField;

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("{0}")]
    Http(#[from] HttpError),
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("unauthorized (401); caller should refresh and retry")]
    Unauthorized,
    #[error("the operator's account is not a member of the configured organization")]
    NotAMember,
    #[error("the server lists the configured organization more than once")]
    AmbiguousMembership,
}

// ---------------------------------------------------------------------------
// Bitwarden sync API types
// ---------------------------------------------------------------------------

/// Deserialize a field that the server may send as an explicit `null` (Vaultwarden does
/// this for e.g. `fields`, `uris` and `privateKey`). `#[serde(default)]` alone only covers
/// a *missing* key; an explicit `null` would otherwise fail the whole `/api/sync` decode.
pub(super) fn null_as_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// Largest entry, in bytes. A value that fills a Kubernetes Secret, encrypted and sent twice as
/// Vaultwarden does, still fits.
const LARGEST_ENTRY: usize = 4 << 20;
/// Most collections, and most entries. An entry of 20 bytes takes over 400 in memory.
const MOST_ELEMENTS: usize = 50_000;

/// Deserialize a list one element at a time, so a single one with a shape we don't understand
/// is skipped (with a warning) instead of failing the entire sync and, at startup,
/// crash-looping the operator.
fn lenient_list<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    struct List<T>(std::marker::PhantomData<T>);

    impl<'de, T: serde::de::DeserializeOwned> Visitor<'de> for List<T> {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a list or null")
        }

        fn visit_unit<E>(self) -> Result<Vec<T>, E> {
            Ok(Vec::new())
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
            let mut out = Vec::new();
            let mut skipped = Skipped::default();
            while let Some(raw) = seq.next_element::<Box<RawValue>>()? {
                let raw = raw.get();
                if raw.len() > LARGEST_ENTRY {
                    skipped.add(&id_of(raw), "larger than 4 MiB");
                } else if let Ok(one) = serde_json::from_str(raw) {
                    out.push(one);
                } else {
                    // The parser's message could quote the element.
                    skipped.add(&id_of(raw), "unexpected form");
                }
                if out.len() + skipped.count > MOST_ELEMENTS {
                    return Err(serde::de::Error::custom("too many elements"));
                }
            }
            skipped.warn("parts of the vault are left out");
            Ok(out)
        }
    }

    d.deserialize_any(List(std::marker::PhantomData))
}

fn id_of(raw: &str) -> String {
    #[derive(Deserialize)]
    struct Id {
        id: String,
    }
    serde_json::from_str(raw).map_or_else(|_| String::new(), |Id { id }| id)
}

/// An ID as it may appear in the log: the server could send any text in its place.
pub fn shown_id(id: &str) -> String {
    uuid::Uuid::parse_str(id).map_or_else(|_| "<invalid>".into(), |id| id.to_string())
}

/// What was left out of a list. It becomes one log line, however long the list is.
#[derive(Default)]
pub struct Skipped {
    pub count: usize,
    first: Vec<String>,
}

impl Skipped {
    pub fn add(&mut self, id: &str, why: impl std::fmt::Display) {
        self.count += 1;
        if self.first.len() < 10 {
            self.first.push(format!("{}: {why}", shown_id(id)));
        }
    }

    pub fn warn(&self, message: &str) {
        if self.count > 0 {
            warn!(count = self.count, first = %self.first.join(", "), "{message}");
        }
    }
}

/// Keep `data` only if it is text. In entries without "V2 encryption" it repeats the whole
/// entry, which would double the memory for the vault.
fn only_text<'de, D: Deserializer<'de>>(d: D) -> Result<serde_json::Value, D::Error> {
    let raw = Box::<RawValue>::deserialize(d)?;
    if !raw.get().starts_with('"') {
        return Ok(serde_json::Value::Null);
    }
    serde_json::from_str(raw.get()).map_err(serde::de::Error::custom)
}

/// Full response from `GET /api/sync`.
#[derive(Debug, Deserialize)]
pub struct SyncResponse {
    pub profile: SyncProfile,
    #[serde(default, deserialize_with = "lenient_list")]
    pub collections: Vec<SyncCollection>,
    #[serde(default, deserialize_with = "lenient_list")]
    pub ciphers: Vec<SyncCipher>,
}

impl SyncResponse {
    pub fn is_member_of(&self, organization: &str) -> bool {
        // Without a key the membership is not confirmed, or not anymore: invited again after a
        // removal.
        let mut organizations = self.profile.organizations.iter();
        organizations.any(|o| o.id == organization && !o.key.is_empty())
    }
}

#[derive(Debug, Deserialize)]
pub struct SyncCollection {
    pub id: String,
    #[serde(rename = "organizationId")]
    pub organization_id: String,
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct SyncProfile {
    pub id: String,
    pub email: String,
    pub key: String,
    #[serde(rename = "privateKey", default, deserialize_with = "null_as_default")]
    pub private_key: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub organizations: Vec<SyncOrganization>,
}

#[derive(Debug, Deserialize)]
pub struct SyncOrganization {
    pub id: String,
    /// Absent while the membership is not confirmed yet.
    #[serde(default, deserialize_with = "null_as_default")]
    pub key: String,
}

/// Bitwarden cipher types.
pub const CIPHER_TYPE_LOGIN: u8 = 1;
pub const CIPHER_TYPE_SECURE_NOTE: u8 = 2;

#[derive(Debug, Deserialize)]
pub struct SyncCipher {
    pub id: String,
    #[serde(rename = "type")]
    pub cipher_type: u8,
    #[serde(rename = "organizationId")]
    pub organization_id: Option<String>,
    #[serde(
        rename = "collectionIds",
        default,
        deserialize_with = "null_as_default"
    )]
    pub collection_ids: Vec<String>,
    /// `None` for blob-encrypted items, whose name is in `data`.
    #[serde(default)]
    pub name: Option<String>,
    /// Per-item cipher key (Bitwarden clients >= 2024.2). When present, the item's
    /// fields are encrypted with this key, which is itself encrypted with the
    /// user or organization key.
    #[serde(default)]
    pub key: Option<String>,
    /// For blob-encrypted items ("V2 encryption") a JSON string with the whole item, while
    /// the fields below are null. For others anything the server likes, such as an object.
    #[serde(default, deserialize_with = "only_text")]
    pub data: serde_json::Value,
    pub notes: Option<String>,
    pub login: Option<SyncLogin>,
    /// Set while the item is in the trash; `/api/sync` still returns such items.
    #[serde(rename = "deletedDate", default)]
    pub deleted_date: Option<String>,
    #[serde(rename = "archivedDate", default)]
    pub archived_date: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub fields: Vec<SyncField>,
}

#[derive(Debug, Deserialize)]
pub struct SyncLogin {
    pub username: Option<String>,
    pub password: Option<String>,
    pub uri: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub uris: Vec<SyncUri>,
}

#[derive(Debug, Deserialize)]
pub struct SyncUri {
    pub uri: Option<String>,
}

/// Custom field type that only points at another field and has no value of its own.
pub const FIELD_TYPE_LINKED: u8 = 3;

#[derive(Debug, Deserialize)]
pub struct SyncField {
    pub name: Option<String>,
    pub value: Option<String>,
    #[serde(rename = "type", default)]
    pub field_type: u8,
}

// ---------------------------------------------------------------------------
// Decrypted item
// ---------------------------------------------------------------------------

/// A vault item after decryption.
#[derive(Debug, Clone)]
pub struct DecryptedItem {
    pub id: String,
    pub cipher_type: u8,
    /// Owning organization id; `None` for personal-vault items.
    pub organization_id: Option<String>,
    pub name: String,
    pub username: String,
    pub password: String,
    pub notes: String,
    pub uri: String,
    /// Custom fields in item order. Names are not necessarily unique.
    pub fields: Vec<CustomField>,
}

/// A decrypted custom field.
#[derive(Debug, Clone)]
pub struct CustomField {
    pub name: String,
    pub value: String,
    pub field_type: u8,
}

/// Which value of an item to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretSource {
    /// Nothing selected in the CR: the password, else the fallbacks in `default_value`.
    Default,
    Field(SecretField),
    /// Custom field by exact, case-sensitive name.
    Custom(String),
}

#[derive(Debug, Error)]
pub enum LookupError {
    #[error(
        "no collection is named like the namespace {0:?}, or the operator's account cannot see it"
    )]
    CollectionNotFound(String),
    #[error(
        "more than one collection is named {0:?}; the name must be unique in the organization"
    )]
    CollectionAmbiguous(String),
    #[error("secret {name:?} not found in collection {collection:?}")]
    NotFound { name: String, collection: String },
    #[error("secret {0:?} cannot be decrypted")]
    Unreadable(String),
    #[error(
        "secret {0:?} has no password, notes, or default custom field; set field or customField"
    )]
    NoValue(String),
    #[error("secret {name:?} has no {field} set")]
    FieldEmpty { name: String, field: SecretField },
    #[error("the values are larger than the 1 MiB that a Kubernetes Secret can hold")]
    TooLarge,
    #[error("{count} items in the collection are named {name:?}; rename them")]
    ItemAmbiguous { name: String, count: usize },
    #[error("secret {name:?} has no custom field {field:?} (names are case-sensitive)")]
    CustomFieldNotFound { name: String, field: String },
    #[error("custom field {field:?} of secret {name:?} is empty")]
    CustomFieldEmpty { name: String, field: String },
    #[error("secret {name:?} has several custom fields named {field:?}; use unique names")]
    CustomFieldAmbiguous { name: String, field: String },
    #[error(
        "custom field {field:?} of secret {name:?} is a linked field, which is not \
         supported; read the field it links to instead"
    )]
    CustomFieldLinked { name: String, field: String },
}

impl LookupError {
    /// Whether this error indicates the cache may simply be stale (item recently
    /// created/moved/edited, organization recently added) rather than a permanent
    /// configuration problem. Staleness-class errors are worth retrying after an
    /// on-demand re-sync; naming conflicts and linked fields need a change in
    /// Vaultwarden, so they wait for the regular refresh.
    pub fn is_stale_miss(&self) -> bool {
        !matches!(
            self,
            LookupError::CollectionAmbiguous(_)
                | LookupError::ItemAmbiguous { .. }
                | LookupError::CustomFieldAmbiguous { .. }
                | LookupError::CustomFieldLinked { .. }
        )
    }
}

// ---------------------------------------------------------------------------
// Public functions
// ---------------------------------------------------------------------------

/// Fetch `/api/sync` and return the raw response.
///
/// Returns `Err(SyncError::Unauthorized)` on HTTP 401 so the caller can
/// refresh the token and retry.
pub async fn fetch_sync(
    http: &HttpClient,
    base_url: &str,
    access_token: &str,
) -> Result<SyncResponse, SyncError> {
    let resp = http
        .get(format!("{base_url}/api/sync"))
        .bearer_auth(access_token)
        .send()
        .await
        .map_err(HttpError::from)?;

    if resp.status().as_u16() == 401 {
        return Err(SyncError::Unauthorized);
    }

    Ok(read_json(resp, LARGEST_VAULT).await?)
}

/// Decrypt an item that is one encrypted document instead of separate encrypted fields.
fn decrypt_blob_cipher(
    cipher: &SyncCipher,
    data: &str,
    key: &VaultKey,
) -> Result<DecryptedItem, CryptoError> {
    let blob = decrypt_blob(data, key)?;
    let (username, password, uri) = match blob.type_data {
        BlobTypeData::Login(login) => (
            login.username.unwrap_or_default(),
            login.password.unwrap_or_default(),
            login
                .uris
                .into_iter()
                .next()
                .and_then(|u| u.uri)
                .unwrap_or_default(),
        ),
        BlobTypeData::Other => Default::default(),
    };
    let fields = blob
        .fields
        .into_iter()
        .map(|f| CustomField {
            name: f.name.unwrap_or_default(),
            value: f.value.unwrap_or_default(),
            field_type: f.field_type,
        })
        .filter(|f| !f.name.is_empty())
        .collect();

    Ok(DecryptedItem {
        id: cipher.id.clone(),
        cipher_type: cipher.cipher_type,
        organization_id: cipher.organization_id.clone().filter(|id| !id.is_empty()),
        name: blob.name,
        username,
        password,
        notes: blob.notes.unwrap_or_default(),
        uri,
        fields,
    })
}

/// The key of an item that has its own, unwrapped with the user or organization key.
fn own_key(cipher: &SyncCipher, key: &VaultKey) -> Result<Option<VaultKey>, CryptoError> {
    cipher
        .key
        .as_deref()
        .filter(|k| !k.is_empty())
        .map(|wrapped| decrypt_cipher_key(wrapped, key))
        .transpose()
}

fn plain_name(cipher: &SyncCipher, key: &VaultKey) -> Result<String, CryptoError> {
    let name = cipher
        .name
        .as_deref()
        .ok_or_else(|| CryptoError::Blob("item has neither a name nor encrypted data".into()))?;
    decrypt_str(name, key)
}

/// Decrypt only the name, where the item's format allows it. An item that is one encrypted
/// document has to be decrypted as a whole.
pub fn decrypt_name(cipher: &SyncCipher, key: &VaultKey) -> Result<String, CryptoError> {
    let own = own_key(cipher, key)?;
    let key = own.as_ref().unwrap_or(key);
    match cipher.data.as_str().filter(|d| is_blob(d)) {
        Some(data) => Ok(decrypt_blob(data, key)?.name),
        None => plain_name(cipher, key),
    }
}

/// Decrypt a single cipher into a `DecryptedItem`.
pub fn decrypt_cipher(cipher: &SyncCipher, key: &VaultKey) -> Result<DecryptedItem, CryptoError> {
    let own = own_key(cipher, key)?;
    let key = own.as_ref().unwrap_or(key);

    if let Some(data) = cipher.data.as_str().filter(|d| is_blob(d)) {
        return decrypt_blob_cipher(cipher, data, key);
    }

    let name = plain_name(cipher, key)?;
    let notes = match &cipher.notes {
        Some(n) => decrypt_str(n, key).unwrap_or_default(),
        None => String::new(),
    };

    // An undecryptable password or custom field fails the whole item. Treated as empty, the
    // default source would silently fall back to another value of the item.
    let mut username = String::new();
    let mut password = String::new();
    let mut uri = String::new();

    if let Some(login) = &cipher.login {
        if let Some(u) = &login.username {
            username = decrypt_str(u, key).unwrap_or_default();
        }
        if let Some(p) = &login.password {
            password = decrypt_str(p, key)?;
        }
        if let Some(u) = &login.uri {
            uri = decrypt_str(u, key).unwrap_or_default();
        }
        if uri.is_empty() {
            if let Some(first_uri) = login.uris.first() {
                if let Some(u) = &first_uri.uri {
                    uri = decrypt_str(u, key).unwrap_or_default();
                }
            }
        }
    }

    let mut fields = Vec::with_capacity(cipher.fields.len());
    for field in &cipher.fields {
        let name = match &field.name {
            Some(n) => decrypt_str(n, key)?,
            None => String::new(),
        };
        if name.is_empty() {
            continue;
        }
        let value = match &field.value {
            Some(v) if field.field_type != FIELD_TYPE_LINKED => decrypt_str(v, key)?,
            _ => String::new(),
        };
        fields.push(CustomField {
            name,
            value,
            field_type: field.field_type,
        });
    }

    Ok(DecryptedItem {
        id: cipher.id.clone(),
        cipher_type: cipher.cipher_type,
        organization_id: cipher.organization_id.clone().filter(|id| !id.is_empty()),
        name,
        username,
        password,
        notes,
        uri,
        fields,
    })
}

/// The value of an item when the CR doesn't select one. First non-empty of:
/// 1. `login.password`
/// 2. Custom field named `value`, `secret`, `api_key`, `apikey`, or `token`
/// 3. `notes`
///
/// Other custom fields are only read through `customField`. A name that several fields have
/// is an error, as it is there.
fn default_value(item: &DecryptedItem) -> Result<&str, LookupError> {
    if !item.password.is_empty() {
        return Ok(&item.password);
    }
    for name in ["value", "secret", "api_key", "apikey", "token"] {
        let mut values = item
            .fields
            .iter()
            .filter(|f| f.name == name && !f.value.is_empty());
        if let Some(first) = values.next() {
            if values.next().is_some() {
                return Err(LookupError::CustomFieldAmbiguous {
                    name: item.name.clone(),
                    field: name.to_string(),
                });
            }
            return Ok(&first.value);
        }
    }
    if item.notes.is_empty() {
        return Err(LookupError::NoValue(item.name.clone()));
    }
    Ok(&item.notes)
}

/// Read the requested value from a decrypted item.
///
/// An explicitly selected source never falls back to another one. A missing or empty
/// value is always an error, so an empty string is never written to a Secret.
pub fn extract_value<'a>(
    item: &'a DecryptedItem,
    source: &SecretSource,
) -> Result<&'a str, LookupError> {
    match source {
        SecretSource::Default => default_value(item),
        SecretSource::Field(field) => {
            let value = match field {
                SecretField::Username => &item.username,
                SecretField::Password => &item.password,
                SecretField::Notes => &item.notes,
                SecretField::Uri => &item.uri,
            };
            if value.is_empty() {
                return Err(LookupError::FieldEmpty {
                    name: item.name.clone(),
                    field: *field,
                });
            }
            Ok(value)
        }
        SecretSource::Custom(wanted) => {
            let name = item.name.clone();
            let field = wanted.clone();
            let mut matches = item.fields.iter().filter(|f| f.name == *wanted);
            let Some(found) = matches.next() else {
                return Err(LookupError::CustomFieldNotFound { name, field });
            };
            if matches.next().is_some() {
                return Err(LookupError::CustomFieldAmbiguous { name, field });
            }
            if found.field_type == FIELD_TYPE_LINKED {
                return Err(LookupError::CustomFieldLinked { name, field });
            }
            if found.value.is_empty() {
                return Err(LookupError::CustomFieldEmpty { name, field });
            }
            Ok(&found.value)
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
pub mod tests {
    #[test]
    fn sync_response_tolerates_nulls_and_bad_ciphers() {
        let json = r#"{
            "profile": {"id": "u", "email": "e", "key": "k", "privateKey": null, "organizations": null},
            "ciphers": [
                {"id": "a", "type": 1, "organizationId": null, "name": "n", "notes": null,
                 "login": {"username": null, "password": "p", "uri": null, "uris": null},
                 "card": null, "fields": null},
                {"id": "b", "type": "not-a-number", "name": "broken"}
            ]
        }"#;
        let sync: super::SyncResponse = serde_json::from_str(json).expect("must decode");
        assert_eq!(sync.ciphers.len(), 1);
        assert_eq!(sync.ciphers[0].id, "a");
        assert!(sync.ciphers[0].fields.is_empty());
        assert!(sync.ciphers[0].login.as_ref().unwrap().uris.is_empty());
        assert!(sync.profile.organizations.is_empty());
        assert!(sync.profile.private_key.is_empty());
    }

    use super::*;
    use crate::vault::crypto::SymmetricKey;
    use aes::Aes256;
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
    use cbc::cipher::{BlockModeEncrypt, KeyIvInit};
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;

    type Aes256CbcEnc = cbc::Encryptor<Aes256>;
    type HmacSha256 = Hmac<Sha256>;

    pub fn encrypt_type2(
        enc_key: &[u8; 32],
        mac_key: &[u8; 32],
        iv: &[u8; 16],
        plaintext: &[u8],
    ) -> String {
        let pad_len = 16 - (plaintext.len() % 16);
        let mut padded = plaintext.to_vec();
        padded.extend(std::iter::repeat_n(pad_len as u8, pad_len));

        let mut ct = padded.clone();
        Aes256CbcEnc::new(enc_key.into(), iv.into())
            .encrypt_padded::<cbc::cipher::block_padding::NoPadding>(&mut ct, padded.len())
            .unwrap();

        let mut mac = HmacSha256::new_from_slice(mac_key).unwrap();
        mac.update(iv);
        mac.update(&ct);
        let mac_bytes = mac.finalize().into_bytes();

        format!(
            "2.{}|{}|{}",
            BASE64.encode(iv),
            BASE64.encode(&ct),
            BASE64.encode(mac_bytes)
        )
    }

    fn make_key() -> (VaultKey, [u8; 32], [u8; 32]) {
        let enc_key: [u8; 32] = std::array::from_fn(|i| i as u8);
        let mac_key: [u8; 32] = std::array::from_fn(|i| (i + 32) as u8);
        let sym = SymmetricKey {
            enc_key: enc_key.to_vec(),
            mac_key: mac_key.to_vec(),
        };
        (sym.into(), enc_key, mac_key)
    }

    pub fn make_org_key() -> (VaultKey, [u8; 32], [u8; 32]) {
        let enc_key: [u8; 32] = std::array::from_fn(|i| (i + 100) as u8);
        let mac_key: [u8; 32] = std::array::from_fn(|i| (i + 132) as u8);
        let sym = SymmetricKey {
            enc_key: enc_key.to_vec(),
            mac_key: mac_key.to_vec(),
        };
        (sym.into(), enc_key, mac_key)
    }

    #[test]
    fn test_decrypt_cipher_with_org_key() {
        let (personal_key, _, _) = make_key();
        let (org_key, org_enc, org_mac) = make_org_key();
        let iv = [50u8; 16];
        let org_id = "org-123".to_string();

        let enc_name = encrypt_type2(&org_enc, &org_mac, &iv, b"ORG_SECRET");

        let cipher = SyncCipher {
            id: "cipher-1".to_string(),
            cipher_type: CIPHER_TYPE_LOGIN,
            organization_id: Some(org_id),
            collection_ids: vec![],
            name: Some(enc_name),
            key: None,
            data: serde_json::Value::Null,
            notes: None,
            login: None,
            deleted_date: None,
            archived_date: None,
            fields: vec![],
        };

        // Should fail with personal key.
        assert!(decrypt_cipher(&cipher, &personal_key).is_err());

        // Should succeed with org key.
        let item = decrypt_cipher(&cipher, &org_key).unwrap();
        assert_eq!(item.name, "ORG_SECRET");
        assert_eq!(item.organization_id.as_deref(), Some("org-123"));
    }

    #[test]
    fn test_decrypt_cipher_with_per_item_key() {
        let (user_key, user_enc, user_mac) = make_key();
        let item_enc: [u8; 32] = std::array::from_fn(|i| (i + 200) as u8);
        let item_mac: [u8; 32] = std::array::from_fn(|i| (i + 7) as u8);
        let mut raw_item_key = item_enc.to_vec();
        raw_item_key.extend_from_slice(&item_mac);

        let cipher = SyncCipher {
            id: "cipher-itemkey".to_string(),
            cipher_type: CIPHER_TYPE_LOGIN,
            organization_id: None,
            collection_ids: vec![],
            name: Some(encrypt_type2(
                &item_enc,
                &item_mac,
                &[3u8; 16],
                b"ITEM_KEYED",
            )),
            key: Some(encrypt_type2(
                &user_enc,
                &user_mac,
                &[4u8; 16],
                &raw_item_key,
            )),
            data: serde_json::Value::Null,
            notes: Some(encrypt_type2(&item_enc, &item_mac, &[5u8; 16], b"note")),
            login: None,
            deleted_date: None,
            archived_date: None,
            fields: vec![],
        };

        let item = decrypt_cipher(&cipher, &user_key).unwrap();
        assert_eq!(item.name, "ITEM_KEYED");
        assert_eq!(item.notes, "note");

        // Without honoring the item key, the name fails MAC verification.
        let no_key = SyncCipher {
            key: None,
            ..cipher
        };
        assert!(decrypt_cipher(&no_key, &user_key).is_err());
    }

    #[test]
    fn test_decrypt_cipher_empty_org_id_normalized() {
        let (key, enc_key, mac_key) = make_key();
        let iv = [0u8; 16];

        let cipher = SyncCipher {
            id: "empty-org-1".to_string(),
            cipher_type: CIPHER_TYPE_SECURE_NOTE,
            organization_id: Some(String::new()),
            collection_ids: vec![],
            name: Some(encrypt_type2(&enc_key, &mac_key, &iv, b"X")),
            key: None,
            data: serde_json::Value::Null,
            notes: None,
            login: None,
            deleted_date: None,
            archived_date: None,
            fields: vec![],
        };

        let item = decrypt_cipher(&cipher, &key).unwrap();
        assert_eq!(item.organization_id, None);
    }

    #[test]
    fn a_card_gives_its_notes_and_fields_only() {
        let (key, enc_key, mac_key) = make_key();
        let seal = |text: &[u8]| encrypt_type2(&enc_key, &mac_key, &[0u8; 16], text);
        // The number is no valid ciphertext, so reading it would fail.
        let cipher: SyncCipher = serde_json::from_value(serde_json::json!({
            "id": "card-1", "type": 3, "name": seal(b"card"), "notes": seal(b"a note"),
            "card": {"number": "unreadable", "code": 7},
            "fields": [{"name": seal(b"TOKEN"), "value": seal(b"tok"), "type": 1}],
        }))
        .unwrap();
        let item = decrypt_cipher(&cipher, &key).unwrap();
        let get = |source| extract_value(&item, &source).unwrap().to_string();
        assert_eq!(get(SecretSource::Field(SecretField::Notes)), "a note");
        assert_eq!(get(SecretSource::Custom("TOKEN".into())), "tok");
    }

    #[test]
    fn test_decrypt_cipher_personal_item() {
        let (key, enc_key, mac_key) = make_key();
        let iv = [0u8; 16];

        let enc_name = encrypt_type2(&enc_key, &mac_key, &iv, b"PERSONAL_SECRET");

        let cipher = SyncCipher {
            id: "personal-1".to_string(),
            cipher_type: CIPHER_TYPE_SECURE_NOTE,
            organization_id: None,
            collection_ids: vec![],
            name: Some(enc_name),
            key: None,
            data: serde_json::Value::Null,
            notes: None,
            login: None,
            deleted_date: None,
            archived_date: None,
            fields: vec![],
        };

        let item = decrypt_cipher(&cipher, &key).unwrap();
        assert_eq!(item.name, "PERSONAL_SECRET");
        assert_eq!(item.organization_id, None);
    }

    fn make_item(name: &str, org_id: Option<&str>) -> DecryptedItem {
        DecryptedItem {
            id: format!("id-{name}-{}", org_id.unwrap_or("personal")),
            cipher_type: 1,
            organization_id: org_id.map(str::to_string),
            name: name.into(),
            username: String::new(),
            password: format!("pw-{name}-{}", org_id.unwrap_or("personal")),
            notes: String::new(),
            uri: String::new(),
            fields: vec![],
        }
    }

    #[test]
    fn test_is_stale_miss_classification() {
        assert!(LookupError::NotFound {
            name: "x".into(),
            collection: "c".into()
        }
        .is_stale_miss());
        assert!(LookupError::CollectionNotFound("c".into()).is_stale_miss());
        assert!(LookupError::FieldEmpty {
            name: "x".into(),
            field: SecretField::Username
        }
        .is_stale_miss());
        assert!(!LookupError::CollectionAmbiguous("c".into()).is_stale_miss());
    }

    #[test]
    fn test_sync_cipher_parses_deleted_date() {
        let parse = |extra: &str| -> SyncCipher {
            serde_json::from_str(&format!(
                r#"{{"id":"1","type":1,"organizationId":null,"name":"n","notes":null,"login":null,"card":null{extra}}}"#
            ))
            .unwrap()
        };
        assert!(parse("").deleted_date.is_none());
        assert!(parse(r#","deletedDate":null"#).deleted_date.is_none());
        assert!(parse(r#","deletedDate":"2026-12-01T00:00:00Z""#)
            .deleted_date
            .is_some());
    }

    fn custom(name: &str, value: &str, field_type: u8) -> CustomField {
        CustomField {
            name: name.into(),
            value: value.into(),
            field_type,
        }
    }

    #[test]
    fn test_extract_value_returns_requested_field() {
        let mut item = make_item("s3", None);
        item.username = "access-key".into();
        item.password = "secret-key".into();
        item.notes = "line 1\nline 2".into();
        item.uri = "https://s3.example.com".into();

        for (field, expected) in [
            (SecretField::Username, "access-key"),
            (SecretField::Password, "secret-key"),
            (SecretField::Notes, "line 1\nline 2"),
            (SecretField::Uri, "https://s3.example.com"),
        ] {
            let value = extract_value(&item, &SecretSource::Field(field)).unwrap();
            assert_eq!(value, expected);
        }
    }

    #[test]
    fn test_extract_value_empty_field_errors_without_fallback() {
        let mut item = make_item("s3", None);
        item.password = String::new();
        item.fields = vec![custom("value", "field_value", 0)];

        for field in [
            SecretField::Username,
            SecretField::Password,
            SecretField::Notes,
            SecretField::Uri,
        ] {
            let err = extract_value(&item, &SecretSource::Field(field)).unwrap_err();
            assert_eq!(err.to_string(), format!("secret \"s3\" has no {field} set"));
        }
    }

    #[test]
    fn test_extract_value_default_priority() {
        let mut item = make_item("s3", None);
        item.password = "pw".into();
        item.notes = "notes".into();
        item.fields = vec![
            custom("first", "1", 0),
            custom("second", "2", 0),
            custom("token", "tok", 0),
            custom("value", "val", 0),
        ];
        let get =
            |item: &DecryptedItem| extract_value(item, &SecretSource::Default).map(str::to_string);

        assert_eq!(get(&item).unwrap(), "pw");
        item.password.clear();
        assert_eq!(get(&item).unwrap(), "val");
        item.fields.push(custom("value", "other", 0));
        let err = get(&item).unwrap_err();
        assert!(
            matches!(err, LookupError::CustomFieldAmbiguous { .. }),
            "{err}"
        );
        item.fields.pop();
        item.fields.pop();
        assert_eq!(get(&item).unwrap(), "tok");
        item.fields.pop();
        assert_eq!(get(&item).unwrap(), "notes");
        item.notes.clear();
        // Only "first" and "second" are left, which need an explicit customField.
        assert_eq!(item.fields.len(), 2);
        let err = get(&item).unwrap_err();
        assert!(matches!(err, LookupError::NoValue(_)), "{err}");
        assert!(err.is_stale_miss());
    }

    #[test]
    fn test_extract_value_custom_field() {
        let mut item = make_item("s3", None);
        item.fields = vec![
            custom("bucket", "backups", 0),
            custom("Region", "eu", 1),
            custom("empty", "", 0),
            custom("dup", "a", 0),
            custom("dup", "b", 0),
            custom("linked", "", FIELD_TYPE_LINKED),
        ];
        let get = |name: &str| extract_value(&item, &SecretSource::Custom(name.into()));

        assert_eq!(get("bucket").unwrap(), "backups");
        assert_eq!(get("Region").unwrap(), "eu");

        let missing = get("region").unwrap_err();
        assert!(matches!(missing, LookupError::CustomFieldNotFound { .. }));
        assert!(missing.is_stale_miss());
        let empty = get("empty").unwrap_err();
        assert!(matches!(empty, LookupError::CustomFieldEmpty { .. }));
        assert!(empty.is_stale_miss());
        let dup = get("dup").unwrap_err();
        assert!(matches!(dup, LookupError::CustomFieldAmbiguous { .. }));
        assert!(!dup.is_stale_miss());
        let linked = get("linked").unwrap_err();
        assert!(matches!(linked, LookupError::CustomFieldLinked { .. }));
        assert!(!linked.is_stale_miss());
    }

    #[test]
    fn test_decrypt_blob_cipher() {
        use crate::vault::cose::testing;
        // As the web vault creates them: the user key is XAES-256-GCM, the item key is a
        // 64-byte key encrypted with it, and the item is encrypted with a third key.
        let user_key = testing::key(testing::XAES, 1);
        let item_key: VaultKey = SymmetricKey::from_bytes(&[7; 64]).unwrap().into();
        let data = testing::blob(
            &item_key,
            testing::header(testing::CBC_HMAC, 7, testing::LEGACY_KEY),
            testing::envelope_header(),
            &serde_json::json!({"version": "1", "content": {
                "name": "db", "notes": "n",
                "typeData": {"type": "login", "username": "u", "password": "p",
                             "uris": [{"uri": "https://a"}, {"uri": "https://b"}]},
                "fields": [{"name": "Token", "value": "t", "type": 1},
                           {"name": null, "value": "unnamed", "type": 0}],
            }}),
        );
        let cipher: SyncCipher = serde_json::from_value(serde_json::json!({
            "id": "1", "type": 1, "organizationId": null, "name": null, "notes": null,
            "login": null, "card": null, "fields": null, "data": data,
            "key": testing::cipher_string(&testing::encrypt(
                testing::header(testing::XAES, 1, testing::LEGACY_KEY), &user_key, &[7; 64])),
        }))
        .unwrap();

        let item = decrypt_cipher(&cipher, &user_key).unwrap();
        assert_eq!(item.name, "db");
        assert_eq!(item.username, "u");
        assert_eq!(item.password, "p");
        assert_eq!(item.notes, "n");
        assert_eq!(item.uri, "https://a");
        assert_eq!(item.fields.len(), 1);
        assert_eq!(item.fields[0].name, "Token");
        assert_eq!(item.fields[0].value, "t");
    }

    /// Before 1.38, `data` repeated the item's encrypted fields, as an object.
    #[test]
    fn test_decrypt_cipher_ignores_other_data() {
        let (key, enc_key, mac_key) = make_key();
        for data in [
            serde_json::json!({"name": "2.a|b|c", "username": null}),
            serde_json::json!("{\"username\":null}"),
        ] {
            let cipher: SyncCipher = serde_json::from_value(serde_json::json!({
                "id": "1", "type": 1, "organizationId": null, "notes": null,
                "login": null, "card": null, "data": data,
                "name": encrypt_type2(&enc_key, &mac_key, &[1; 16], b"plain"),
            }))
            .unwrap();
            assert_eq!(decrypt_cipher(&cipher, &key).unwrap().name, "plain");
        }
    }

    #[test]
    fn test_undecryptable_password_is_not_replaced_by_the_notes() {
        let (key, enc_key, mac_key) = make_key();
        let good = |s: &[u8]| encrypt_type2(&enc_key, &mac_key, &[1; 16], s);
        let bad = encrypt_type2(&enc_key, &[9; 32], &[1; 16], b"x");
        let item_with = |password: &str, field: serde_json::Value| -> SyncCipher {
            serde_json::from_value(serde_json::json!({
                "id": "1", "type": 1, "organizationId": null, "card": null,
                "name": good(b"db"), "notes": good(b"just a note"),
                "login": {"password": password},
                "fields": [field],
            }))
            .unwrap()
        };
        let item = |password: &str, value: &str| {
            item_with(
                password,
                serde_json::json!({"name": good(b"token"), "value": value, "type": 0}),
            )
        };
        assert!(decrypt_cipher(&item(&good(b"p"), &good(b"t")), &key).is_ok());
        assert!(decrypt_cipher(&item(&bad, &good(b"t")), &key).is_err());
        assert!(decrypt_cipher(&item("", &bad), &key).is_err());

        let field = |field| decrypt_cipher(&item_with("", field), &key);
        assert!(field(serde_json::json!({"name": bad, "value": good(b"t"), "type": 0})).is_err());
        // These values are never used.
        assert!(field(serde_json::json!({"name": null, "value": bad, "type": 0})).is_ok());
        assert!(field(serde_json::json!({"name": good(b"l"), "value": bad, "type": 3})).is_ok());
    }

    /// An account with V2 encryption as Bitwarden's own clients create it: registered in the
    /// web vault of Vaultwarden 1.38.0, items added with the Bitwarden CLI 2026.11.2. It only
    /// ever existed on a throwaway server.
    #[test]
    fn test_decrypt_items_of_a_real_v2_account() {
        use crate::vault::collections::Snapshot;
        use crate::vault::crypto::{
            decrypt_org_key, decrypt_private_key, decrypt_symmetric_key, make_master_key,
            KDF_PBKDF2,
        };
        use crate::vault::SecretRequest;

        let sync: SyncResponse =
            serde_json::from_str(include_str!("testdata/v2-account.json")).unwrap();
        let master_key = make_master_key(
            "CorrectHorseBatteryStaple1!",
            &sync.profile.email,
            KDF_PBKDF2,
            600_000,
            None,
            None,
        )
        .unwrap();
        let user_key = decrypt_symmetric_key(&sync.profile.key, &master_key).unwrap();
        assert!(matches!(user_key, VaultKey::Aead(_)));

        let read = |cipher: &SyncCipher| decrypt_cipher(cipher, &user_key).unwrap();
        let personal: Vec<DecryptedItem> = sync
            .ciphers
            .iter()
            .filter(|c| c.organization_id.is_none())
            .map(read)
            .collect();
        assert_eq!(personal.len(), 3);
        let named = |name: &str| personal.iter().find(|i| i.name == name).unwrap();

        let login = named("db-login");
        assert_eq!(login.username, "app");
        assert_eq!(login.password, "p@ss-1");
        assert_eq!(login.notes, "some notes ü");
        assert_eq!(login.uri, "https://db.example.com");
        let token = SecretSource::Custom("API_TOKEN".into());
        assert_eq!(extract_value(login, &token).unwrap(), "tok-1");
        assert!(matches!(
            extract_value(login, &SecretSource::Custom("linked".into())),
            Err(LookupError::CustomFieldLinked { .. })
        ));
        assert_eq!(named("a-note").notes, "note body");
        named("a-card");

        // The recording has no collections, so put its organization's item into one.
        let organization = sync.profile.organizations[0].id.clone();
        let private_key = decrypt_private_key(&sync.profile.private_key, &user_key).unwrap();
        let VaultKey::CbcHmac(org_key) =
            decrypt_org_key(&sync.profile.organizations[0].key, &private_key).unwrap()
        else {
            panic!("organizations keep the older encryption");
        };
        let mut sync = sync;
        sync.collections.push(SyncCollection {
            id: "c".into(),
            organization_id: organization.clone(),
            name: encrypt_type2(
                org_key.enc_key.as_slice().try_into().unwrap(),
                org_key.mac_key.as_slice().try_into().unwrap(),
                &[1; 16],
                b"my-app",
            ),
        });
        for cipher in &mut sync.ciphers {
            cipher.collection_ids.push("c".into());
        }
        let all = Snapshot::new(sync, &user_key, &organization).unwrap();
        let request = |name: &str, field| SecretRequest {
            name: name.into(),
            source: SecretSource::Field(field),
        };
        let wanted = [
            request("org-login", SecretField::Username),
            request("org-login", SecretField::Password),
        ];
        assert_eq!(
            all.read("my-app", &wanted).unwrap(),
            ["orguser", "org-pass"]
        );
        assert!(all
            .read("my-app", &[request("db-login", SecretField::Password)])
            .is_err());
    }

    #[test]
    fn an_oversized_entry_is_left_out_and_the_others_stay() {
        let entry = |id: &str, notes: usize| {
            serde_json::json!({"id": id, "type": 1, "notes": "x".repeat(notes)}).to_string()
        };
        let sync = format!(
            r#"{{"profile": {{"id": "p", "email": "e", "key": "k"}}, "ciphers": [{}, {}]}}"#,
            entry("large", LARGEST_ENTRY),
            entry("small", LARGEST_ENTRY - 100),
        );
        let sync: SyncResponse = serde_json::from_str(&sync).unwrap();
        let ids: Vec<_> = sync.ciphers.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, ["small"]);
    }

    #[test]
    fn only_encrypted_data_is_kept_in_memory() {
        let data = |data: &str| {
            let cipher = format!(r#"{{"id": "i", "type": 1, "data": {data}}}"#);
            serde_json::from_str::<SyncCipher>(&cipher).unwrap().data
        };
        assert_eq!(data(r#""blob""#), "blob");
        for other in [r#"{"password": "2.x"}"#, "null", "[1]"] {
            assert!(data(other).is_null(), "{other}");
        }
    }

    #[test]
    fn a_list_with_too_many_elements_is_refused() {
        let list = |n: usize| {
            let ciphers = vec![r#"{"id":"","type":1}"#; n].join(",");
            let profile = r#"{"id": "p", "email": "e", "key": "k"}"#;
            serde_json::from_str::<SyncResponse>(&format!(
                r#"{{"profile": {profile}, "ciphers": [{ciphers}]}}"#
            ))
        };
        assert_eq!(list(MOST_ELEMENTS).unwrap().ciphers.len(), MOST_ELEMENTS);
        assert!(list(MOST_ELEMENTS + 1).is_err());
    }

    #[test]
    fn the_log_shows_only_real_ids_and_not_many() {
        let mut skipped = Skipped::default();
        for _ in 0..1000 {
            skipped.add("hunter2\nFAKE LINE", "why");
        }
        assert_eq!(skipped.count, 1000);
        assert_eq!(skipped.first, vec!["<invalid>: why"; 10]);
        let id = "11111111-1111-4111-8111-111111111111";
        assert_eq!(shown_id(id), id);
    }
}
