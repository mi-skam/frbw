use frbw::db::{Db, Entry, EntryData};

use crate::actions;

pub(super) struct Vault {
    pub items: Vec<Item>,
    // Indexed in the same order as `items`. Secret fields stay encrypted.
    pub db: Db,
}

pub(super) struct Item {
    pub name: String,
    pub username: Option<String>,
    pub folder: Option<String>,
    pub search: String,
}

pub(super) const KINDS: [&str; 5] =
    ["Login", "Card", "Identity", "Secure note", "SSH key"];

pub(super) fn kind(entry: &Entry) -> usize {
    match entry.data {
        EntryData::Login { .. } => 0,
        EntryData::Card { .. } => 1,
        EntryData::Identity { .. } => 2,
        EntryData::SecureNote => 3,
        EntryData::SshKey { .. } => 4,
    }
}

impl Vault {
    pub fn load() -> anyhow::Result<Self> {
        let db = crate::commands::load_db()?;
        let items = db.entries.iter().map(Item::from_entry).collect();
        Ok(Self { items, db })
    }
}

pub(super) fn decrypt(
    entry: &Entry,
    cipher: &str,
    no_prompt: bool,
) -> anyhow::Result<String> {
    actions::decrypt_with_prompt(
        cipher,
        entry.key.as_deref(),
        entry.org_id.as_deref(),
        no_prompt,
    )
}

impl Item {
    fn from_entry(entry: &Entry) -> Self {
        let name = decrypt(entry, &entry.name, true)
            .unwrap_or_else(|_| "<name unavailable>".to_string());
        let folder = entry.folder.as_deref().and_then(|cipher| {
            // Folders belong to the personal vault even for organization items.
            actions::decrypt_with_prompt(cipher, None, None, true).ok()
        });
        let (username, uris) = match &entry.data {
            EntryData::Login { username, uris, .. } => {
                (username.as_deref(), uris.as_slice())
            }
            EntryData::Identity { username, .. } => {
                (username.as_deref(), &[][..])
            }
            _ => (None, &[][..]),
        };
        let username =
            username.and_then(|cipher| decrypt(entry, cipher, true).ok());
        let mut search = name.clone();
        for part in username.iter().chain(folder.iter()) {
            search.push(' ');
            search.push_str(part);
        }
        for uri in uris {
            if let Some(host) = decrypt(entry, &uri.uri, true)
                .ok()
                .and_then(|uri| url::Url::parse(&uri).ok())
                .and_then(|uri| uri.host_str().map(str::to_owned))
            {
                search.push(' ');
                search.push_str(&host);
            }
        }
        Self {
            name,
            username,
            folder,
            search,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Shortcut {
    Primary,
    Username,
    Totp,
    Other,
}

pub(super) struct Field<'a> {
    pub label: &'static str,
    pub encrypted_label: Option<&'a str>,
    pub cipher: &'a str,
    pub shortcut: Shortcut,
}

// Like upstream's detail pane, but do not decrypt other fields just to show
// or copy one. In particular a protected item's TOTP seed never appears.
pub(super) fn fields<'a>(entry: &'a Entry) -> Vec<Field<'a>> {
    use Shortcut::{Other, Primary, Totp, Username};
    let mut fields = Vec::new();
    let mut add = |label, value: &'a Option<String>, shortcut| {
        if let Some(cipher) = value.as_deref() {
            fields.push(Field {
                label,
                encrypted_label: None,
                cipher,
                shortcut,
            });
        }
    };
    match &entry.data {
        EntryData::Login {
            username,
            password,
            totp,
            uris,
        } => {
            add("Username", username, Username);
            add("Password", password, Primary);
            add("TOTP code", totp, Totp);
            for uri in uris {
                fields.push(Field {
                    label: "URI",
                    encrypted_label: None,
                    cipher: &uri.uri,
                    shortcut: Other,
                });
            }
        }
        EntryData::Card {
            cardholder_name,
            number,
            brand,
            exp_month,
            exp_year,
            code,
        } => {
            add("Cardholder", cardholder_name, Other);
            add("Card number", number, Primary);
            add("Brand", brand, Other);
            add("Expiration month", exp_month, Other);
            add("Expiration year", exp_year, Other);
            add("CVV", code, Other);
        }
        EntryData::Identity {
            title,
            first_name,
            middle_name,
            last_name,
            address1,
            address2,
            address3,
            city,
            state,
            postal_code,
            country,
            phone,
            email,
            ssn,
            license_number,
            passport_number,
            username,
        } => {
            add("Username", username, Username);
            for (label, value) in [
                ("Title", title),
                ("First name", first_name),
                ("Middle name", middle_name),
                ("Last name", last_name),
                ("Email", email),
                ("Phone", phone),
                ("Address 1", address1),
                ("Address 2", address2),
                ("Address 3", address3),
                ("City", city),
                ("State", state),
                ("Postal code", postal_code),
                ("Country", country),
                ("SSN", ssn),
                ("License", license_number),
                ("Passport", passport_number),
            ] {
                add(label, value, Other);
            }
        }
        EntryData::SshKey {
            private_key,
            public_key,
            fingerprint,
        } => {
            add("Public key", public_key, Primary);
            add("Fingerprint", fingerprint, Other);
            add("Private key", private_key, Other);
        }
        EntryData::SecureNote => {}
    }
    if let Some(cipher) = &entry.notes {
        let shortcut = if matches!(entry.data, EntryData::SecureNote) {
            Primary
        } else {
            Other
        };
        fields.push(Field {
            label: "Notes",
            encrypted_label: None,
            cipher,
            shortcut,
        });
    }
    for field in &entry.fields {
        if let Some(cipher) = &field.value {
            fields.push(Field {
                label: "Custom field",
                encrypted_label: field.name.as_deref(),
                cipher,
                shortcut: Other,
            });
        }
    }
    fields
}
