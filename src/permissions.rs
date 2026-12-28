//! Versioned structure editor for sunrise-perms groups, users and inheritance.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::config_form::{diff_values, redact};
use crate::rbac::{Permission, Role};
use crate::store::sha256_hex;
use crate::wire::DiffOp;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionGroup {
    pub weight: i64,
    #[serde(default)]
    pub parents: Vec<String>,
    #[serde(default)]
    pub permissions: BTreeSet<String>,
    #[serde(default)]
    pub contexts: BTreeMap<String, String>,
    #[serde(default)]
    pub role: Option<Role>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionUser {
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub permissions: BTreeSet<String>,
    #[serde(default)]
    pub weight: i64,
    #[serde(default)]
    pub contexts: BTreeMap<String, String>,
    #[serde(default)]
    pub role: Option<Role>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionTree {
    #[serde(default)]
    pub groups: BTreeMap<String, PermissionGroup>,
    #[serde(default)]
    pub users: BTreeMap<String, PermissionUser>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionTreePatch {
    pub ops: Vec<PermissionTreeOp>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum PermissionTreeOp {
    AddGroup {
        group: String,
        #[serde(default)]
        weight: i64,
        #[serde(default)]
        parents: Vec<String>,
        #[serde(default)]
        permissions: Vec<String>,
        #[serde(default)]
        contexts: BTreeMap<String, String>,
        #[serde(default)]
        role: Option<Role>,
    },
    RemoveGroup {
        group: String,
    },
    SetGroupParents {
        group: String,
        parents: Vec<String>,
    },
    SetGroupWeight {
        group: String,
        weight: i64,
    },
    SetGroupPermissions {
        group: String,
        permissions: Vec<String>,
    },
    GrantGroupPermission {
        group: String,
        permission: String,
    },
    RevokeGroupPermission {
        group: String,
        permission: String,
    },
    SetGroupContexts {
        group: String,
        contexts: BTreeMap<String, String>,
    },
    SetGroupRole {
        group: String,
        role: Role,
    },
    PutUser {
        user: String,
        #[serde(default)]
        groups: Vec<String>,
        #[serde(default)]
        permissions: Vec<String>,
        #[serde(default)]
        weight: i64,
        #[serde(default)]
        contexts: BTreeMap<String, String>,
        #[serde(default)]
        role: Option<Role>,
    },
    GrantUserPermission {
        user: String,
        permission: String,
    },
    RevokeUserPermission {
        user: String,
        permission: String,
    },
    RemoveUser {
        user: String,
    },
    SetUserRole {
        user: String,
        role: Role,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionError {
    Invalid(String),
    Forbidden(String),
    Conflict(String),
}

impl PermissionError {
    pub fn status(&self) -> u16 {
        match self {
            Self::Invalid(_) => 400,
            Self::Forbidden(_) => 403,
            Self::Conflict(_) => 409,
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::Invalid(m) | Self::Forbidden(m) | Self::Conflict(m) => m.clone(),
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "invalid_input",
            Self::Forbidden(_) => "forbidden",
            Self::Conflict(_) => "conflict",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionSnapshotSummary {
    pub snapshot_id: String,
    pub revision: u64,
    pub sha256: String,
    pub created_at_ms: u64,
    pub evidence_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionSnapshotRecord {
    pub id: String,
    pub server_id: String,
    pub revision: u64,
    pub tree: PermissionTree,
    pub tree_sha256: String,
    pub created_at_ms: u64,
    pub evidence_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionTreeState {
    pub server_id: String,
    pub revision: u64,
    pub tree: PermissionTree,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionTreeView {
    pub server_id: String,
    pub revision: u64,
    pub base_sha256: String,
    pub tree: PermissionTree,
    pub snapshots: Vec<PermissionSnapshotSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionPreview {
    pub server_id: String,
    pub revision: u64,
    pub next_revision: u64,
    pub base_sha256: String,
    pub new_sha256: String,
    pub diff: Vec<DiffOp>,
    pub tree: PermissionTree,
}

pub fn tree_sha(tree: &PermissionTree) -> String {
    sha256_hex(serde_json::to_string(tree).unwrap_or_default().as_bytes())
}

pub fn default_tree() -> PermissionTree {
    let mut groups = BTreeMap::new();
    let mut add =
        |name: &str, weight: i64, parents: &[&str], perms: &[&str], role: Option<Role>| {
            groups.insert(
                name.to_string(),
                PermissionGroup {
                    weight,
                    parents: parents.iter().map(|p| p.to_string()).collect(),
                    permissions: perms.iter().map(|p| p.to_string()).collect(),
                    contexts: BTreeMap::new(),
                    role,
                },
            );
        };
    add("default", 0, &[], &["panel.read"], None);
    add("helper", 10, &["default"], &["panel.audit.read"], None);
    add(
        "moderator",
        20,
        &["helper"],
        &["panel.moderation.ban", "panel.moderation.kick"],
        None,
    );
    add(
        "admin",
        30,
        &["moderator"],
        &[
            "panel.config.read",
            "panel.config.edit",
            "panel.perms.read",
            "panel.perms.edit",
            "panel.rollback.preview",
            "panel.rollback.execute",
        ],
        Some(Role::Admin),
    );
    add(
        "owner",
        40,
        &["admin"],
        &[
            "panel.policy.manage",
            "panel.nodes.manage",
            "panel.audit.export",
        ],
        Some(Role::Owner),
    );
    let mut users = BTreeMap::new();
    users.insert(
        "alex".into(),
        PermissionUser {
            groups: vec!["admin".into()],
            permissions: BTreeSet::new(),
            weight: 0,
            contexts: BTreeMap::new(),
            role: Some(Role::Admin),
        },
    );
    PermissionTree { groups, users }
}

pub fn default_state(server_id: &str) -> PermissionTreeState {
    PermissionTreeState {
        server_id: server_id.to_string(),
        revision: 1,
        tree: default_tree(),
    }
}

fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let first = bytes[0] as char;
    if !(first.is_ascii_alphanumeric()) {
        return false;
    }
    name.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

pub fn valid_permission_node(node: &str) -> bool {
    if node == "*" {
        return true;
    }
    if node.is_empty() || node.len() > 128 {
        return false;
    }
    let mut segments = 0;
    for seg in node.split('.') {
        if seg.is_empty() {
            return false;
        }
        if !seg
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'))
        {
            return false;
        }
        segments += 1;
    }
    segments >= 1 && !node.chars().any(|c| c.is_control())
}

fn in_set_or_reject<'a>(
    items: impl IntoIterator<Item = &'a String>,
    kind: &str,
    validate: impl Fn(&str) -> bool,
) -> Result<(), PermissionError> {
    let mut seen = HashSet::new();
    for item in items {
        let item = item.as_str();
        if !validate(item) {
            return Err(PermissionError::Invalid(format!(
                "unknown or invalid {kind}: {item}"
            )));
        }
        if !seen.insert(item) {
            return Err(PermissionError::Invalid(format!(
                "duplicate {kind}: {item}"
            )));
        }
    }
    Ok(())
}

fn validate_contexts(contexts: &BTreeMap<String, String>) -> Result<(), PermissionError> {
    if contexts.len() > 16 {
        return Err(PermissionError::Invalid("too many contexts".into()));
    }
    for (k, v) in contexts {
        if k.is_empty()
            || k.len() > 64
            || v.len() > 128
            || k.chars().any(|c| c.is_control())
            || v.chars().any(|c| c.is_control())
        {
            return Err(PermissionError::Invalid("invalid context entry".into()));
        }
    }
    Ok(())
}

fn validate_weight(weight: i64) -> Result<(), PermissionError> {
    if !(-1000..=1000).contains(&weight) {
        return Err(PermissionError::Invalid(
            "weight out of range -1000..=1000".into(),
        ));
    }
    Ok(())
}

fn check_cycles(tree: &PermissionTree) -> Result<(), PermissionError> {
    fn visit(
        tree: &PermissionTree,
        name: &str,
        visiting: &mut HashSet<String>,
        done: &mut HashSet<String>,
    ) -> Result<(), PermissionError> {
        if done.contains(name) {
            return Ok(());
        }
        if !visiting.insert(name.to_string()) {
            return Err(PermissionError::Invalid(format!(
                "inheritance cycle detected at group {name}"
            )));
        }
        if let Some(group) = tree.groups.get(name) {
            for parent in &group.parents {
                if !tree.groups.contains_key(parent) {
                    return Err(PermissionError::Invalid(format!(
                        "unknown parent group: {parent}"
                    )));
                }
                visit(tree, parent, visiting, done)?;
            }
        }
        visiting.remove(name);
        done.insert(name.to_string());
        Ok(())
    }
    let mut done = HashSet::new();
    let names: Vec<String> = tree.groups.keys().cloned().collect();
    for name in names {
        visit(tree, &name, &mut HashSet::new(), &mut done)?;
    }
    Ok(())
}

pub fn validate_tree(tree: &PermissionTree) -> Result<(), PermissionError> {
    if tree.groups.len() > 128 {
        return Err(PermissionError::Invalid("too many groups".into()));
    }
    if tree.users.len() > 2000 {
        return Err(PermissionError::Invalid("too many users".into()));
    }
    for (name, group) in &tree.groups {
        if !valid_name(name) {
            return Err(PermissionError::Invalid(format!(
                "invalid group name: {name}"
            )));
        }
        validate_weight(group.weight)?;
        in_set_or_reject(&group.parents, "parent group", valid_name)?;
        in_set_or_reject(&group.permissions, "permission node", valid_permission_node)?;
        validate_contexts(&group.contexts)?;
        for parent in &group.parents {
            if !tree.groups.contains_key(parent) {
                return Err(PermissionError::Invalid(format!(
                    "unknown parent group: {parent}"
                )));
            }
        }
    }
    check_cycles(tree)?;
    for (name, user) in &tree.users {
        if !valid_name(name) {
            return Err(PermissionError::Invalid(format!(
                "invalid user name: {name}"
            )));
        }
        validate_weight(user.weight)?;
        in_set_or_reject(&user.groups, "group reference", valid_name)?;
        in_set_or_reject(&user.permissions, "permission node", valid_permission_node)?;
        validate_contexts(&user.contexts)?;
        for group in &user.groups {
            if !tree.groups.contains_key(group) {
                return Err(PermissionError::Invalid(format!(
                    "unknown group reference: {group}"
                )));
            }
        }
    }
    Ok(())
}

fn actor_holds(actor: Role, node: &str) -> bool {
    if actor == Role::Owner {
        return true;
    }
    if node == "*" {
        return false;
    }
    Permission::parse(node)
        .map(|p| actor.has(p))
        .unwrap_or(false)
}

fn owner_assignments(tree: &PermissionTree) -> HashSet<String> {
    let mut out = HashSet::new();
    for (name, group) in &tree.groups {
        if group.role == Some(Role::Owner) || name == "owner" {
            out.insert(format!("group:{name}"));
        }
    }
    for (name, user) in &tree.users {
        if user.role == Some(Role::Owner)
            || user.groups.iter().any(|g| {
                g == "owner"
                    || tree
                        .groups
                        .get(g)
                        .map(|grp| grp.role == Some(Role::Owner))
                        .unwrap_or(false)
            })
        {
            out.insert(format!("user:{name}"));
        }
    }
    out
}

fn check_escalation(
    actor: Role,
    old: &PermissionTree,
    new: &PermissionTree,
) -> Result<(), PermissionError> {
    if actor == Role::Owner {
        return Ok(());
    }
    let old_owner = owner_assignments(old);
    let new_owner = owner_assignments(new);
    if new_owner.difference(&old_owner).next().is_some() {
        return Err(PermissionError::Forbidden(
            "only Owner may grant the Owner role or group".into(),
        ));
    }
    for (name, group) in &new.groups {
        let old_group = old.groups.get(name);
        if group.role != old_group.and_then(|g| g.role) {
            let Some(role) = group.role else {
                if old_group.and_then(|g| g.role) == Some(Role::Owner) {
                    return Err(PermissionError::Forbidden(
                        "only Owner may change the Owner role".into(),
                    ));
                }
                continue;
            };
            if role == Role::Owner || !actor.can_grant(role) {
                return Err(PermissionError::Forbidden(format!(
                    "role {} cannot grant role {}",
                    actor.as_str(),
                    role.as_str()
                )));
            }
        }
        let old_perms = old_group.map(|g| g.permissions.clone()).unwrap_or_default();
        for perm in group.permissions.difference(&old_perms) {
            if !actor_holds(actor, perm) {
                return Err(PermissionError::Forbidden(format!(
                    "self-escalation denied: actor does not hold permission {perm}"
                )));
            }
        }
    }
    for (name, user) in &new.users {
        let old_user = old.users.get(name);
        if user.role != old_user.and_then(|u| u.role) {
            let Some(role) = user.role else {
                if old_user.and_then(|u| u.role) == Some(Role::Owner) {
                    return Err(PermissionError::Forbidden(
                        "only Owner may change the Owner role".into(),
                    ));
                }
                continue;
            };
            if role == Role::Owner || !actor.can_grant(role) {
                return Err(PermissionError::Forbidden(format!(
                    "role {} cannot grant role {}",
                    actor.as_str(),
                    role.as_str()
                )));
            }
        }
        let old_perms = old_user.map(|u| u.permissions.clone()).unwrap_or_default();
        for perm in user.permissions.difference(&old_perms) {
            if !actor_holds(actor, perm) {
                return Err(PermissionError::Forbidden(format!(
                    "self-escalation denied: actor does not hold permission {perm}"
                )));
            }
        }
    }
    Ok(())
}

fn get_group_mut<'a>(
    tree: &'a mut PermissionTree,
    group: &str,
) -> Result<&'a mut PermissionGroup, PermissionError> {
    tree.groups
        .get_mut(group)
        .ok_or_else(|| PermissionError::Invalid(format!("unknown group: {group}")))
}

fn get_user_mut<'a>(
    tree: &'a mut PermissionTree,
    user: &str,
) -> Result<&'a mut PermissionUser, PermissionError> {
    tree.users
        .get_mut(user)
        .ok_or_else(|| PermissionError::Invalid(format!("unknown user: {user}")))
}

pub fn apply_patch(
    actor: Role,
    old: &PermissionTree,
    patch: &PermissionTreePatch,
) -> Result<PermissionTree, PermissionError> {
    if patch.ops.is_empty() {
        return Err(PermissionError::Invalid(
            "patch must contain at least one operation".into(),
        ));
    }
    if patch.ops.len() > 64 {
        return Err(PermissionError::Invalid(
            "patch exceeds 64 operations".into(),
        ));
    }
    let mut next = old.clone();
    for op in &patch.ops {
        match op {
            PermissionTreeOp::AddGroup {
                group,
                weight,
                parents,
                permissions,
                contexts,
                role,
            } => {
                if !valid_name(group) {
                    return Err(PermissionError::Invalid(format!(
                        "invalid group name: {group}"
                    )));
                }
                if next.groups.contains_key(group) {
                    return Err(PermissionError::Invalid(format!(
                        "duplicate group: {group}"
                    )));
                }
                in_set_or_reject(parents, "parent group", valid_name)?;
                in_set_or_reject(permissions, "permission node", valid_permission_node)?;
                validate_contexts(contexts)?;
                next.groups.insert(
                    group.clone(),
                    PermissionGroup {
                        weight: *weight,
                        parents: parents.clone(),
                        permissions: permissions.iter().cloned().collect(),
                        contexts: contexts.clone(),
                        role: *role,
                    },
                );
            }
            PermissionTreeOp::RemoveGroup { group } => {
                if next.groups.remove(group).is_none() {
                    return Err(PermissionError::Invalid(format!("unknown group: {group}")));
                }
            }
            PermissionTreeOp::SetGroupParents { group, parents } => {
                in_set_or_reject(parents, "parent group", valid_name)?;
                let g = get_group_mut(&mut next, group)?;
                g.parents = parents.clone();
            }
            PermissionTreeOp::SetGroupWeight { group, weight } => {
                validate_weight(*weight)?;
                let g = get_group_mut(&mut next, group)?;
                g.weight = *weight;
            }
            PermissionTreeOp::SetGroupPermissions { group, permissions } => {
                in_set_or_reject(permissions, "permission node", valid_permission_node)?;
                let g = get_group_mut(&mut next, group)?;
                g.permissions = permissions.iter().cloned().collect();
            }
            PermissionTreeOp::GrantGroupPermission { group, permission } => {
                if !valid_permission_node(permission) {
                    return Err(PermissionError::Invalid(format!(
                        "unknown permission node: {permission}"
                    )));
                }
                let g = get_group_mut(&mut next, group)?;
                g.permissions.insert(permission.clone());
            }
            PermissionTreeOp::RevokeGroupPermission { group, permission } => {
                let g = get_group_mut(&mut next, group)?;
                if !g.permissions.remove(permission) {
                    return Err(PermissionError::Invalid(format!(
                        "permission not present on group: {permission}"
                    )));
                }
            }
            PermissionTreeOp::SetGroupContexts { group, contexts } => {
                validate_contexts(contexts)?;
                let g = get_group_mut(&mut next, group)?;
                g.contexts = contexts.clone();
            }
            PermissionTreeOp::SetGroupRole { group, role } => {
                let g = get_group_mut(&mut next, group)?;
                g.role = Some(*role);
            }
            PermissionTreeOp::PutUser {
                user,
                groups,
                permissions,
                weight,
                contexts,
                role,
            } => {
                if !valid_name(user) {
                    return Err(PermissionError::Invalid(format!(
                        "invalid user name: {user}"
                    )));
                }
                in_set_or_reject(groups, "group reference", valid_name)?;
                in_set_or_reject(permissions, "permission node", valid_permission_node)?;
                validate_contexts(contexts)?;
                next.users.insert(
                    user.clone(),
                    PermissionUser {
                        groups: groups.clone(),
                        permissions: permissions.iter().cloned().collect(),
                        weight: *weight,
                        contexts: contexts.clone(),
                        role: *role,
                    },
                );
            }
            PermissionTreeOp::GrantUserPermission { user, permission } => {
                if !valid_permission_node(permission) {
                    return Err(PermissionError::Invalid(format!(
                        "unknown permission node: {permission}"
                    )));
                }
                let u = get_user_mut(&mut next, user)?;
                u.permissions.insert(permission.clone());
            }
            PermissionTreeOp::RevokeUserPermission { user, permission } => {
                let u = get_user_mut(&mut next, user)?;
                if !u.permissions.remove(permission) {
                    return Err(PermissionError::Invalid(format!(
                        "permission not present on user: {permission}"
                    )));
                }
            }
            PermissionTreeOp::RemoveUser { user } => {
                if next.users.remove(user).is_none() {
                    return Err(PermissionError::Invalid(format!("unknown user: {user}")));
                }
            }
            PermissionTreeOp::SetUserRole { user, role } => {
                let u = get_user_mut(&mut next, user)?;
                u.role = Some(*role);
            }
        }
    }
    validate_tree(&next)?;
    check_escalation(actor, old, &next)?;
    Ok(next)
}

fn redact_tree(tree: &PermissionTree) -> serde_json::Value {
    let schema = json!({
        "type": "object",
        "properties": {
            "groups": {"type": "object"},
            "users": {"type": "object"}
        }
    });
    let value = serde_json::to_value(tree).unwrap_or(Value::Null);
    redact(&schema, &value)
}

use serde_json::Value;

pub fn diff_trees(old: &PermissionTree, new: &PermissionTree) -> Vec<DiffOp> {
    let before = redact_tree(old);
    let after = redact_tree(new);
    let schema = json!({
        "type": "object",
        "properties": {
            "groups": {
                "type": "object",
                "additionalProperties": {
                    "type": "object",
                    "properties": {
                        "contexts": {"type": "object"},
                        "permissions": {"type": "array"},
                        "parents": {"type": "array"}
                    }
                }
            },
            "users": {
                "type": "object",
                "properties": {
                    "contexts": {"type": "object"},
                    "permissions": {"type": "array"},
                    "groups": {"type": "array"}
                }
            }
        }
    });
    diff_values(&before, &after, &schema)
}

pub fn redacted_tree_json(tree: &PermissionTree) -> String {
    serde_json::to_string(&redact_tree(tree)).unwrap_or_default()
}

pub fn preview(
    server_id: &str,
    revision: u64,
    current: &PermissionTree,
    actor: Role,
    patch: &PermissionTreePatch,
) -> Result<PermissionPreview, PermissionError> {
    let next = apply_patch(actor, current, patch)?;
    let diff = diff_trees(current, &next);
    Ok(PermissionPreview {
        server_id: server_id.to_string(),
        revision,
        next_revision: revision + 1,
        base_sha256: tree_sha(current),
        new_sha256: tree_sha(&next),
        diff,
        tree: next,
    })
}
