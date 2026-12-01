//! One attribute-grant evaluation for extension reads, patches and search results.
use super::*;
use schema::Kind;
/// Receiver and target groups are stable UUIDs; renaming or recreation never rebinds.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Profile {
    pub description: String,
    pub receiver: Uuid,
    pub target: Target,
    #[serde(default)]
    pub read: BTreeSet<String>,
    #[serde(default)]
    pub write: BTreeSet<String>,
    #[serde(default)]
    pub assign_classes: bool,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Target {
    pub kind: Kind,
    #[serde(default)]
    pub entries: BTreeSet<Uuid>,
    pub memberof: Option<Uuid>,
}
impl Profile {
    pub async fn validate<C: ConnectionTrait>(
        &self,
        db: &C,
        catalog: &schema::Catalog,
    ) -> Result<(), ApiError> {
        schema::description(&self.description)?;
        if self.target.entries.len() > 128
            || self.read.len() > 64
            || self.write.len() > 64
            || (!self.assign_classes && self.read.is_empty() && self.write.is_empty())
            || self
                .read
                .union(&self.write)
                .any(|a| !catalog.attributes.contains_key(a))
        {
            return Err(ApiError::Invalid(
                "profile requires bounded registered attribute privileges",
            ));
        }
        for id in [Some(self.receiver), self.target.memberof]
            .into_iter()
            .flatten()
        {
            if sql::one(
                db,
                "SELECT id FROM directory_group WHERE id=$1 AND deleted_at IS NULL",
                vec![id.into()],
            )
            .await?
            .is_none()
            {
                return Err(ApiError::Invalid("profile groups must be live groups"));
            }
        }
        for id in &self.target.entries {
            let row = sql::one(
                db,
                "SELECT kind FROM directory_entry WHERE id=$1 AND deleted_at IS NULL",
                vec![(*id).into()],
            )
            .await?
            .ok_or(ApiError::Invalid("profile targets must be live entries"))?;
            if Kind::from_name(&row.try_get::<String>("", "kind")?)? != self.target.kind {
                return Err(ApiError::Invalid("profile target kind mismatch"));
            }
        }
        Ok(())
    }
}
#[derive(Default)]
pub(super) struct Grants {
    pub read: BTreeSet<String>,
    pub write: BTreeSet<String>,
    pub assign_classes: bool,
}
impl Grants {
    /// A mutation response and a GET use precisely the same projected value set.
    pub fn view(
        &self,
        id: Uuid,
        revision: i64,
        classes: &BTreeSet<String>,
        attributes: &BTreeMap<String, Value>,
    ) -> Value {
        let attributes: BTreeMap<_, _> = attributes
            .iter()
            .filter(|(k, _)| self.read.contains(*k))
            .collect();
        // Class membership is administrative metadata, available only with a grant.
        json!({"uuid":id,"revision":revision,"classes":classes,"attributes":attributes})
    }
    pub fn any(&self) -> bool {
        self.assign_classes || !self.read.is_empty() || !self.write.is_empty()
    }
}
/// Evaluate with the same live operator and transaction as the subsequent use.
pub(super) async fn grants<C: ConnectionTrait>(
    db: &C,
    access: &Access,
    id: Uuid,
    kind: Kind,
    catalog: &schema::Catalog,
) -> Result<Grants, ApiError> {
    let target_groups = groups::memberships(db, id).await?;
    let name: String = sql::one(
        db,
        "SELECT name FROM directory_entry WHERE id=$1 AND deleted_at IS NULL",
        vec![id.into()],
    )
    .await?
    .ok_or(ApiError::NotFound)?
    .try_get("", "name")?;
    let high = target_groups.iter().any(|g| g.name == "idm_high_privilege")
        || (kind == Kind::Group && name == "idm_high_privilege");
    let role = if kind == Kind::Group && high {
        "idm_access_control_admins"
    } else {
        kind.role()
    };
    let full = || Grants {
        read: catalog.attributes.keys().cloned().collect(),
        write: catalog.attributes.keys().cloned().collect(),
        assign_classes: true,
    };
    if access.has(role) {
        return Ok(full());
    }
    // Existing group/service managers retain their metadata delegation. Group
    // protection is stricter: sensitive groups require access-control authority.
    let table = match kind {
        Kind::Group => Some("directory_group"),
        Kind::Service => Some("service_account"),
        Kind::Person => None,
    };
    if let Some(table) = table {
        let owner: Option<Uuid> = sql::one(
            db,
            &format!("SELECT entry_managed_by FROM {table} WHERE id=$1 AND deleted_at IS NULL"),
            vec![id.into()],
        )
        .await?
        .ok_or(ApiError::NotFound)?
        .try_get("", "entry_managed_by")?;
        if let Some(owner) = owner
            && !(kind == Kind::Group && high)
            && crate::services::owns(db, access, owner).await?
        {
            return Ok(full());
        }
    }
    // Custom profiles cannot bypass the protected administrator boundary.
    if high {
        return Ok(Grants::default());
    }
    let Some(subject) = access.person else {
        return Err(ApiError::Forbidden);
    };
    let receivers = groups::memberships(db, subject).await?;
    let mut result = Grants::default();
    for row in sql::all(db,"SELECT config FROM custom_definition WHERE kind='profile' AND deleted_at IS NULL ORDER BY name",vec![]).await?{
        let profile:Profile=decode(row.try_get("","config")?)?;
        if !receivers.iter().any(|g|g.uuid==profile.receiver && access.roles.contains(&g.name)) || profile.target.kind!=kind || (!profile.target.entries.is_empty() && !profile.target.entries.contains(&id)) || profile.target.memberof.is_some_and(|group|!target_groups.iter().any(|g|g.uuid==group)){continue;}
        result.read.extend(profile.read);result.write.extend(profile.write);result.assign_classes|=profile.assign_classes;
    }
    Ok(result)
}
