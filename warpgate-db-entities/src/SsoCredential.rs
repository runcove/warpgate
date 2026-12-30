use sea_orm::entity::prelude::*;
use sea_orm::sea_query::ForeignKeyAction;
use sea_orm::{Condition, Set};
use serde::Serialize;
use uuid::Uuid;
use warpgate_common::auth::SsoIdentity;
use warpgate_common::{UserAuthCredential, UserId, UserSsoCredential};

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize)]
#[sea_orm(table_name = "credentials_sso")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub user_id: UserId,
    pub provider: Option<String>,
    pub email: Option<String>,
    pub subject: Option<String>,
}

#[derive(Copy, Clone, Debug, EnumIter)]
pub enum Relation {
    User,
}

impl RelationTrait for Relation {
    fn def(&self) -> RelationDef {
        match self {
            Self::User => Entity::belongs_to(super::User::Entity)
                .from(Column::UserId)
                .to(super::User::Column::Id)
                .on_delete(ForeignKeyAction::Cascade)
                .into(),
        }
    }
}

impl Related<super::User::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::User.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}

impl From<Model> for UserSsoCredential {
    fn from(credential: Model) -> Self {
        Self {
            provider: credential.provider,
            email: credential.email,
            subject: credential.subject,
        }
    }
}

impl From<Model> for UserAuthCredential {
    fn from(model: Model) -> Self {
        Self::Sso(model.into())
    }
}

impl From<UserSsoCredential> for ActiveModel {
    fn from(credential: UserSsoCredential) -> Self {
        Self {
            provider: Set(credential.provider),
            email: Set(credential.email),
            subject: Set(credential.subject),
            ..Default::default()
        }
    }
}

impl Entity {
    /// The rows a verified login may match, for [`Model::holds_identity`] to
    /// choose from: how a database compares text depends on its collation, so
    /// this may find more than the login matches, never less.
    /// `Model::as_fingerprintable_bytes` must cover the same columns
    pub fn candidates(provider: &str, identity: &SsoIdentity) -> Condition {
        match identity {
            // A credential without a provider matches the e-mail at any provider.
            // Every e-mail is a candidate: only some databases would find one
            // written in another letter case
            SsoIdentity::Email { .. } => {
                Condition::all().add(Column::Email.is_not_null()).add(
                    Condition::any()
                        .add(Column::Provider.eq(provider))
                        .add(Column::Provider.is_null()),
                )
            }
            // A `sub` is unique per issuer only, so a credential without a provider
            // never matches
            SsoIdentity::Subject { subject, .. } => Condition::all()
                .add(Column::Subject.eq(subject))
                .add(Column::Provider.eq(provider)),
        }
    }
}

impl Model {
    /// Whether a row [`Entity::candidates`] found matches the login. A `sub`
    /// is compared exactly: a provider's subjects may differ only in case. An
    /// e-mail is compared without regard to the case of ASCII letters, and
    /// nothing else: an accented letter is another letter
    pub fn holds_identity(&self, provider: &str, identity: &SsoIdentity) -> bool {
        match identity {
            SsoIdentity::Email { email, .. } => {
                self.provider.as_deref().is_none_or(|own| own == provider)
                    && self
                        .email
                        .as_deref()
                        .is_some_and(|own| own.eq_ignore_ascii_case(email))
            }
            SsoIdentity::Subject { subject, .. } => {
                self.provider.as_deref() == Some(provider)
                    && self.subject.as_deref() == Some(subject.as_str())
            }
        }
    }

    /// How logs and the UI name the credential
    pub fn label(&self) -> &str {
        self.email
            .as_deref()
            .or(self.subject.as_deref())
            .unwrap_or_default()
    }

    /// E-mail-mode bytes ignore the subject, so recording one keeps remembered
    /// approvals valid
    pub fn as_fingerprintable_bytes(&self, identity: &SsoIdentity) -> Vec<u8> {
        let mut buf = self.provider.clone().unwrap_or_default().into_bytes();
        buf.push(0);
        buf.extend_from_slice(self.email.as_deref().unwrap_or_default().as_bytes());
        if let SsoIdentity::Subject { .. } = identity {
            buf.push(0);
            buf.extend_from_slice(self.subject.as_deref().unwrap_or_default().as_bytes());
        }
        buf
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;
    use warpgate_common::UserId;
    use warpgate_common::auth::SsoIdentity;

    use super::Model;

    /// SQLite compares with regard to case, so the row another database would
    /// have found is made here.
    #[test]
    fn a_subject_differing_only_in_case_is_another_identity() {
        let row = Model {
            id: Uuid::nil(),
            user_id: UserId(Uuid::nil()),
            provider: Some("idp".into()),
            email: Some("alice@example.test".into()),
            subject: Some("Sub-Alice".into()),
        };
        let by_subject = |subject: &str| SsoIdentity::Subject {
            subject: subject.into(),
            email: Some("alice@example.test".into()),
        };
        assert!(row.holds_identity("idp", &by_subject("Sub-Alice")));
        assert!(!row.holds_identity("idp", &by_subject("sub-alice")));
        assert!(!row.holds_identity("IdP", &by_subject("Sub-Alice")));
        assert!(row.holds_identity(
            "idp",
            &SsoIdentity::Email {
                email: "Alice@example.test".into(),
                subject: "sub-alice".into(),
            }
        ));
    }

    #[test]
    fn an_e_mail_is_compared_without_ascii_case_only() {
        let row = |provider: Option<&str>, email: &str| Model {
            id: Uuid::nil(),
            user_id: UserId(Uuid::nil()),
            provider: provider.map(str::to_owned),
            email: Some(email.into()),
            subject: None,
        };
        let login = |email: &str| SsoIdentity::Email {
            email: email.into(),
            subject: "1".into(),
        };
        for (stored, sent, same) in [
            ("alice@example.test", "alice@example.test", true),
            ("Alice@Example.test", "aLICE@example.TEST", true),
            ("alice@example.test", "alicé@example.test", false),
            ("Émile@example.test", "émile@example.test", false),
            ("strasse@example.test", "straße@example.test", false),
            // Kelvin sign: its lower case is an ASCII `k`
            ("kim@example.test", "\u{212a}im@example.test", false),
            ("alice@example.test", "alice@example.test ", false),
        ] {
            for provider in [Some("idp"), None] {
                assert_eq!(
                    row(provider, stored).holds_identity("idp", &login(sent)),
                    same,
                    "{stored:?} and {sent:?}"
                );
            }
        }
        assert!(
            !row(Some("other"), "alice@example.test")
                .holds_identity("idp", &login("alice@example.test"))
        );
    }

    #[test]
    fn fingerprint_covers_what_match_by_checks() {
        let by_email = SsoIdentity::Email {
            email: "a@b".into(),
            subject: "1".into(),
        };
        let by_subject = SsoIdentity::Subject {
            subject: "1".into(),
            email: None,
        };
        let with = |subject: Option<&str>, identity: &SsoIdentity| {
            Model {
                id: Uuid::nil(),
                user_id: UserId(Uuid::nil()),
                provider: Some("idp".into()),
                email: Some("a@b".into()),
                subject: subject.map(str::to_owned),
            }
            .as_fingerprintable_bytes(identity)
        };
        assert_eq!(with(None, &by_email), b"idp\0a@b");
        assert_eq!(with(Some("1"), &by_email), b"idp\0a@b");
        assert_ne!(with(Some("1"), &by_subject), with(Some("2"), &by_subject));
    }
}
