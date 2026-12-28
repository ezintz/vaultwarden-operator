//! What a namespace may read: the entries of the collection that has its name.
//!
//! The entries stay encrypted here. Only a read decrypts them, and only those of the
//! collection it is for.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use tracing::{debug, warn};

use super::crypto::{decrypt_org_key, decrypt_private_key, decrypt_str, VaultKey};
use super::sync::{
    decrypt_cipher, decrypt_name, extract_value, shown_id, LookupError, Skipped, SyncCipher,
    SyncError, SyncResponse,
};
use super::SecretRequest;

/// What Kubernetes accepts. Checked while reading, so that many large values don't fill the
/// memory first.
const LARGEST_SECRET: usize = 1 << 20;

/// One organization as of one sync.
pub struct Snapshot {
    key: VaultKey,
    /// Collection name -> ids. More than one id makes the name unusable.
    collections: HashMap<String, Vec<String>>,
    /// Collection id -> its entries. An entry can be in several collections.
    entries: HashMap<String, Vec<Arc<SyncCipher>>>,
    count: usize,
}

impl Snapshot {
    /// Keep what belongs to `organization`; everything else the account can see is dropped.
    pub fn new(
        sync: SyncResponse,
        user_key: &VaultKey,
        organization: &str,
    ) -> Result<Self, SyncError> {
        let mut memberships = sync
            .profile
            .organizations
            .iter()
            .filter(|o| o.id == organization);
        let membership = memberships.next().ok_or(SyncError::NotAMember)?;
        if memberships.next().is_some() {
            return Err(SyncError::AmbiguousMembership);
        }
        let private_key = decrypt_private_key(&sync.profile.private_key, user_key)?;
        let key = decrypt_org_key(&membership.key, &private_key)?;

        let mut collections: HashMap<String, Vec<String>> = HashMap::new();
        let mut entries: HashMap<String, Vec<Arc<SyncCipher>>> = HashMap::new();
        let mut unreadable = Skipped::default();
        for collection in sync.collections {
            if collection.organization_id != organization {
                continue;
            }
            match decrypt_str(&collection.name, &key) {
                Ok(name) => {
                    entries.insert(collection.id.clone(), Vec::new());
                    collections.entry(name).or_default().push(collection.id);
                }
                Err(e) => unreadable.add(&collection.id, &e),
            }
        }
        unreadable.warn("collections whose name cannot be read are left out");

        let mut count = 0;
        for mut cipher in sync.ciphers {
            // Trashed and archived entries must not make a live one's name ambiguous.
            if cipher.organization_id.as_deref() != Some(organization)
                || cipher.deleted_date.is_some()
                || cipher.archived_date.is_some()
            {
                continue;
            }
            count += 1;
            let ids: HashSet<String> = std::mem::take(&mut cipher.collection_ids)
                .into_iter()
                .collect();
            let cipher = Arc::new(cipher);
            // An ID without a readable collection could never be asked for.
            for id in ids {
                if let Some(entries) = entries.get_mut(&id) {
                    entries.push(cipher.clone());
                }
            }
        }

        debug!(
            collections = collections.len(),
            entries = count,
            "vault read"
        );
        Ok(Self {
            key,
            collections,
            entries,
            count,
        })
    }

    /// Number of live entries in the organization.
    pub fn count(&self) -> usize {
        self.count
    }

    /// Decrypt the requested values for `namespace`. The result is aligned with `requests`.
    pub fn read(
        &self,
        namespace: &str,
        requests: &[SecretRequest],
    ) -> Result<Vec<String>, LookupError> {
        let id = match self.collections.get(namespace).map(Vec::as_slice) {
            None | Some([]) => return Err(LookupError::CollectionNotFound(namespace.to_string())),
            Some([id]) => id,
            Some(_) => return Err(LookupError::CollectionAmbiguous(namespace.to_string())),
        };

        let mut by_name: HashMap<String, Vec<&SyncCipher>> = HashMap::new();
        let mut unreadable = Skipped::default();
        for cipher in self.entries.get(id).into_iter().flatten() {
            match decrypt_name(cipher, &self.key) {
                Ok(name) => by_name.entry(name.to_lowercase()).or_default().push(cipher),
                Err(e) => unreadable.add(&cipher.id, &e),
            }
        }
        unreadable.warn("entries whose name cannot be read are left out");

        // Request numbers by entry, so that an entry is decrypted once, however often it is asked
        // for, and only one is readable at a time.
        let mut wanted: Vec<(&SyncCipher, Vec<usize>)> = Vec::new();
        let mut position: HashMap<String, usize> = HashMap::new();
        for (number, request) in requests.iter().enumerate() {
            let name = &request.name;
            let position = match position.entry(name.to_lowercase()) {
                Entry::Occupied(known) => *known.get(),
                Entry::Vacant(new) => {
                    let cipher = match by_name.get(new.key()).map(Vec::as_slice) {
                        None | Some([]) => {
                            return Err(LookupError::NotFound {
                                name: name.clone(),
                                collection: namespace.to_string(),
                            })
                        }
                        Some([cipher]) => cipher,
                        Some(several) => {
                            return Err(LookupError::ItemAmbiguous {
                                name: name.clone(),
                                count: several.len(),
                            })
                        }
                    };
                    wanted.push((cipher, Vec::new()));
                    *new.insert(wanted.len() - 1)
                }
            };
            wanted[position].1.push(number);
        }

        let mut size = 0;
        let mut values = vec![String::new(); requests.len()];
        for (cipher, numbers) in wanted {
            let item = decrypt_cipher(cipher, &self.key).map_err(|e| {
                warn!(cipher_id = shown_id(&cipher.id), err = %e, "cannot decrypt an entry");
                LookupError::Unreadable(requests[numbers[0]].name.clone())
            })?;
            for number in numbers {
                let value = extract_value(&item, &requests[number].source)?;
                size += value.len();
                if size > LARGEST_SECRET {
                    return Err(LookupError::TooLarge);
                }
                values[number] = value.to_string();
            }
        }
        Ok(values)
    }
}

#[cfg(test)]
pub mod tests {
    use super::super::cose::testing;
    use super::super::sync::tests::{encrypt_type2, make_org_key};
    use super::super::sync::SecretSource;
    use super::*;
    use crate::crd::SecretField;
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
    use serde_json::{json, Value};
    use std::sync::LazyLock;

    pub const ORG: &str = "11111111-1111-4111-8111-111111111111";
    const OTHER_ORG: &str = "22222222-2222-4222-8222-222222222222";

    static RSA: LazyLock<rsa::PrivateKey> =
        LazyLock::new(|| rsa::PrivateKey::new(&mut rand::rng(), 2048).unwrap());

    fn user_key() -> VaultKey {
        testing::key(testing::CBC_HMAC, 1)
    }

    fn seal(text: &str) -> String {
        let (_, enc, mac) = make_org_key();
        encrypt_type2(&enc, &mac, &[5; 16], text.as_bytes())
    }

    /// The account's private key, wrapped with `testing::key(alg, 1)`.
    fn private_key(alg: i64) -> String {
        use rsa::pkcs8::EncodePrivateKey;
        let der = RSA.to_pkcs8_der().unwrap();
        let mut header = testing::header(alg, 1, "");
        header.content_type = Some(coset::RegisteredLabel::Assigned(
            coset::iana::CoapContentFormat::Pkcs8,
        ));
        testing::cipher_string(&testing::encrypt(
            header,
            &testing::key(alg, 1),
            der.as_bytes(),
        ))
    }

    fn org_key() -> String {
        let (_, enc, mac) = make_org_key();
        let sealed = RSA
            .to_public_key()
            .encrypt(
                &mut rand::rng(),
                rsa::Oaep::<sha1::Sha1>::new(),
                &[enc, mac].concat(),
            )
            .unwrap();
        format!("4.{}", BASE64.encode(sealed))
    }

    pub fn collection(id: &str, name: &str) -> Value {
        json!({"id": id, "organizationId": ORG, "name": seal(name)})
    }

    pub fn entry(name: &str, password: &str, collections: &[&str]) -> Value {
        json!({"id": format!("id-{password}"), "type": 1, "organizationId": ORG,
               "collectionIds": collections, "name": seal(name), "notes": null, "card": null,
               "login": {"password": seal(password)}})
    }

    fn sync(collections: Vec<Value>, ciphers: Vec<Value>) -> Value {
        sync_as(testing::CBC_HMAC, collections, ciphers)
    }

    /// The server's answer for an account whose key is `testing::key(alg, 1)`.
    pub fn sync_as(alg: i64, collections: Vec<Value>, ciphers: Vec<Value>) -> Value {
        json!({
            "profile": {"id": "u", "email": "u@example.com", "key": "", "privateKey": private_key(alg),
                        "organizations": [{"id": ORG, "name": "Cluster", "key": org_key()}]},
            "collections": collections,
            "ciphers": ciphers,
        })
    }

    fn open(sync: Value) -> Result<Snapshot, SyncError> {
        Snapshot::new(serde_json::from_value(sync).unwrap(), &user_key(), ORG)
    }

    fn password(snapshot: &Snapshot, namespace: &str, name: &str) -> Result<String, LookupError> {
        let request = SecretRequest {
            name: name.into(),
            source: SecretSource::Field(SecretField::Password),
        };
        snapshot
            .read(namespace, &[request])
            .map(|mut values| values.remove(0))
    }

    fn two_apps() -> Vec<Value> {
        vec![collection("a", "app-a"), collection("b", "app-b")]
    }

    #[test]
    fn more_than_a_secret_can_hold_is_refused() {
        let all = open(sync(
            two_apps(),
            vec![entry("big", &"x".repeat(LARGEST_SECRET / 2), &["a"])],
        ))
        .unwrap();
        let request = SecretRequest {
            name: "big".into(),
            source: SecretSource::Field(SecretField::Password),
        };
        assert!(all.read("app-a", &vec![request.clone(); 2]).is_ok());
        let result = all.read("app-a", &vec![request; 3]);
        assert!(matches!(result, Err(LookupError::TooLarge)));
    }

    #[test]
    fn values_come_in_the_order_of_the_requests() {
        let entries = vec![entry("a", "of a", &["c1"]), entry("b", "of b", &["c1"])];
        let snapshot = open(sync(vec![collection("c1", "my-app")], entries)).unwrap();
        let requests = ["a", "b", "A", "b"].map(|name| SecretRequest {
            name: name.into(),
            source: SecretSource::Default,
        });
        let values = snapshot.read("my-app", &requests).unwrap();
        assert_eq!(values, ["of a", "of b", "of a", "of b"]);
    }

    #[test]
    fn a_namespace_reads_only_its_own_collection() {
        let all = open(sync(
            two_apps(),
            vec![
                entry("db", "of-a", &["a"]),
                entry("db", "of-b", &["b"]),
                entry("only-b", "b2", &["b"]),
                entry("nowhere", "none", &[]),
            ],
        ))
        .unwrap();
        assert_eq!(password(&all, "app-a", "db").unwrap(), "of-a");
        assert_eq!(password(&all, "app-b", "db").unwrap(), "of-b");
        for name in ["only-b", "nowhere"] {
            let err = password(&all, "app-a", name).unwrap_err();
            assert!(matches!(err, LookupError::NotFound { .. }), "{err}");
        }
    }

    #[test]
    fn an_account_with_the_newer_encryption_is_read() {
        let all = sync_as(testing::XAES, two_apps(), vec![entry("db", "of-a", &["a"])]);
        let all = Snapshot::new(
            serde_json::from_value(all).unwrap(),
            &testing::key(testing::XAES, 1),
            ORG,
        )
        .unwrap();
        assert_eq!(password(&all, "app-a", "db").unwrap(), "of-a");
    }

    #[test]
    fn a_collection_must_have_exactly_the_name_of_the_namespace() {
        let mut collections = two_apps();
        collections.push(collection("c", "Team"));
        collections.push(collection("d", "team/web"));
        let all = open(sync(
            collections,
            vec![entry("db", "x", &["c", "d"]), entry("db", "of-a", &["a"])],
        ))
        .unwrap();
        for namespace in ["team", "web", "app", "app-a2", ""] {
            let err = password(&all, namespace, "db").unwrap_err();
            assert!(matches!(err, LookupError::CollectionNotFound(_)), "{err}");
        }
    }

    #[test]
    fn two_collections_with_the_name_of_the_namespace_are_refused() {
        let mut collections = two_apps();
        collections.push(collection("a2", "app-a"));
        let all = open(sync(
            collections,
            vec![entry("db", "of-a", &["a"]), entry("db", "of-b", &["b"])],
        ))
        .unwrap();
        let err = password(&all, "app-a", "db").unwrap_err();
        assert!(matches!(err, LookupError::CollectionAmbiguous(_)), "{err}");
        assert!(!err.is_stale_miss());
        assert_eq!(password(&all, "app-b", "db").unwrap(), "of-b");
    }

    #[test]
    fn other_organizations_and_the_personal_vault_are_out_of_reach() {
        let mut foreign_entry = entry("foreign", "f", &["a"]);
        foreign_entry["organizationId"] = json!(OTHER_ORG);
        let mut personal = entry("personal", "p", &["a"]);
        personal["organizationId"] = Value::Null;
        let mut foreign_collection = collection("x", "app-x");
        foreign_collection["organizationId"] = json!(OTHER_ORG);
        let mut same_name = collection("y", "app-a");
        same_name["organizationId"] = json!(OTHER_ORG);

        let mut collections = two_apps();
        collections.extend([foreign_collection, same_name]);
        let all = open(sync(
            collections,
            vec![
                foreign_entry,
                personal,
                entry("db", "of-a", &["a"]),
                entry("db", "in-x", &["x"]),
            ],
        ))
        .unwrap();
        assert_eq!(all.count(), 2);
        assert_eq!(password(&all, "app-a", "db").unwrap(), "of-a");
        for name in ["foreign", "personal"] {
            assert!(password(&all, "app-a", name).is_err());
        }
        let err = password(&all, "app-x", "db").unwrap_err();
        assert!(matches!(err, LookupError::CollectionNotFound(_)), "{err}");
    }

    #[test]
    fn an_entry_can_be_shared_through_two_collections() {
        let all = open(sync(
            two_apps(),
            vec![entry("shared", "s", &["a", "b", "a"])],
        ))
        .unwrap();
        assert_eq!(password(&all, "app-a", "shared").unwrap(), "s");
        assert_eq!(password(&all, "app-b", "shared").unwrap(), "s");
    }

    #[test]
    fn two_entries_with_one_name_are_refused() {
        let all = open(sync(
            two_apps(),
            vec![entry("db", "1", &["a"]), entry("DB", "2", &["a"])],
        ))
        .unwrap();
        let err = password(&all, "app-a", "db").unwrap_err();
        assert!(
            matches!(err, LookupError::ItemAmbiguous { count: 2, .. }),
            "{err}"
        );
    }

    #[test]
    fn trashed_and_archived_entries_do_not_count() {
        let mut trashed = entry("db", "trashed", &["a"]);
        trashed["deletedDate"] = json!("2026-01-01T00:00:00Z");
        let mut archived = entry("db", "archived", &["a"]);
        archived["archivedDate"] = json!("2026-01-01T00:00:00Z");
        let all = open(sync(
            two_apps(),
            vec![trashed, archived, entry("db", "live", &["a"])],
        ))
        .unwrap();
        assert_eq!(password(&all, "app-a", "db").unwrap(), "live");
    }

    #[test]
    fn an_unreadable_entry_does_not_hide_the_others() {
        let foreign_key = |text: &str| encrypt_type2(&[9; 32], &[9; 32], &[1; 16], text.as_bytes());
        let mut bad_name = entry("x", "x", &["a"]);
        bad_name["name"] = json!(foreign_key("x"));
        let mut bad_password = entry("broken", "y", &["a"]);
        bad_password["login"]["password"] = json!(foreign_key("y"));
        let all = open(sync(
            two_apps(),
            vec![bad_name, bad_password, entry("db", "of-a", &["a"])],
        ))
        .unwrap();
        assert_eq!(password(&all, "app-a", "db").unwrap(), "of-a");
        let err = password(&all, "app-a", "broken").unwrap_err();
        assert!(matches!(err, LookupError::Unreadable(_)), "{err}");
    }

    #[test]
    fn an_account_outside_the_organization_gets_nothing() {
        let mut none = sync(two_apps(), vec![]);
        none["profile"]["organizations"][0]["id"] = json!(OTHER_ORG);
        assert!(matches!(open(none), Err(SyncError::NotAMember)));

        let mut twice = sync(two_apps(), vec![]);
        let membership = twice["profile"]["organizations"][0].clone();
        twice["profile"]["organizations"]
            .as_array_mut()
            .unwrap()
            .push(membership);
        assert!(matches!(open(twice), Err(SyncError::AmbiguousMembership)));
    }

    #[test]
    fn another_membership_without_a_key_does_not_matter() {
        let mut all = sync(two_apps(), vec![entry("db", "of-a", &["a"])]);
        all["profile"]["organizations"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": OTHER_ORG, "name": null, "key": null}));
        assert_eq!(
            password(&open(all).unwrap(), "app-a", "db").unwrap(),
            "of-a"
        );
    }

    #[test]
    fn an_entry_that_is_one_encrypted_document_is_read() {
        let item_key: VaultKey = testing::key(testing::CBC_HMAC, 7);
        let (_, enc, mac) = make_org_key();
        let mut whole = entry("", "", &["a"]);
        whole["name"] = Value::Null;
        whole["login"] = Value::Null;
        whole["key"] = json!(encrypt_type2(&enc, &mac, &[2; 16], &[7; 64]));
        whole["data"] = json!(testing::blob(
            &item_key,
            testing::header(testing::CBC_HMAC, 7, testing::LEGACY_KEY),
            testing::envelope_header(),
            &json!({"version": "1", "content": {
                "name": "db", "notes": null, "fields": [],
                "typeData": {"type": "login", "username": "u", "password": "whole", "uris": []},
            }}),
        ));
        let all = open(sync(two_apps(), vec![whole])).unwrap();
        assert_eq!(password(&all, "app-a", "db").unwrap(), "whole");
        assert!(password(&all, "app-b", "db").is_err());
    }
}
