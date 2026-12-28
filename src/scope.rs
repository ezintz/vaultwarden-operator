//! Where the operator works: in the namespaces an administrator has listed, or in all.
//!
//! What it can reach is decided by its RBAC rights, which have to match.

use std::collections::BTreeSet;

use kube::{api::Api, core::NamespaceResourceScope, Client, Resource};

#[derive(Debug, PartialEq)]
pub enum Scope {
    Cluster,
    Namespaces(BTreeSet<String>),
}

impl Scope {
    /// `*` for the whole cluster, or names separated by commas. An empty list is valid, and
    /// is what an installation starts with.
    pub fn parse(value: &str) -> anyhow::Result<Self> {
        if value.trim() == "*" {
            return Ok(Self::Cluster);
        }
        let names = value.split(',').map(str::trim).filter(|n| !n.is_empty());
        names
            .map(|name| {
                if is_namespace_name(name) {
                    Ok(name.to_string())
                } else {
                    Err(anyhow::anyhow!("{name:?} is no name of a namespace"))
                }
            })
            .collect::<anyhow::Result<_>>()
            .map(Self::Namespaces)
    }

    /// One entry for each controller to run; `None` watches all namespaces.
    pub fn parts(&self) -> Vec<Option<String>> {
        match self {
            Self::Cluster => vec![None],
            Self::Namespaces(names) => names.iter().cloned().map(Some).collect(),
        }
    }
}

fn is_namespace_name(name: &str) -> bool {
    let inside = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    name.len() <= 63
        && name.bytes().all(|b| inside(b) || b == b'-')
        && name.bytes().next().is_some_and(inside)
        && name.bytes().last().is_some_and(inside)
}

pub fn api<K>(client: Client, namespace: Option<&str>) -> Api<K>
where
    K: Resource<Scope = NamespaceResourceScope>,
    K::DynamicType: Default,
{
    match namespace {
        Some(namespace) => Api::namespaced(client, namespace),
        None => Api::all(client),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_are_read() {
        let names = |v: &str| Scope::parse(v).unwrap().parts();
        assert_eq!(names("*"), [None]);
        assert_eq!(names(""), []);
        assert_eq!(names(" , "), []);
        let two = [Some("a".to_string()), Some("team-b".to_string())];
        assert_eq!(names("team-b, a,a"), two);
    }

    #[test]
    fn nothing_but_a_lone_star_means_the_whole_cluster() {
        for value in ["*,a", "a,*", "**", "a*", "A", "-a", "a-", "a/b", "a b", "ä"] {
            assert!(Scope::parse(value).is_err(), "{value}");
        }
        assert!(Scope::parse(&"a".repeat(64)).is_err());
    }
}
