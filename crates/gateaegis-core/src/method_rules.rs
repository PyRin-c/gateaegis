//! Consistency checks for method policies on the same route.
use std::collections::BTreeMap;

use crate::Error;

#[derive(Default)]
pub(crate) struct Roles<'a> {
    pub(crate) header: Option<&'a str>,
    pub(crate) preview: Option<&'a str>,
    pub(crate) allowed: Option<&'a [String]>,
}

#[derive(Default)]
pub(crate) struct Rules<'a>(BTreeMap<&'a str, BTreeMap<&'a str, Roles<'a>>>);

impl<'a> Rules<'a> {
    pub(crate) fn register(
        &mut self,
        id: &'a str,
        policies: impl Iterator<Item = (&'a str, Roles<'a>)>,
    ) -> Result<(), Error> {
        let current: BTreeMap<_, _> = policies.collect();
        let Some(previous) = self.0.insert(id, current) else {
            return Ok(());
        };
        let current = &self.0[id];
        if !previous.keys().eq(current.keys()) {
            return Err(Error::ConfigValidation(format!(
                "route '{id}' requires identical method sets across policies"
            )));
        }
        for (method, first) in previous {
            let second = &current[method];
            if let (Some(a), Some(b)) = (first.header, second.header)
                && !a.eq_ignore_ascii_case(b)
            {
                return Err(Error::ConfigValidation(format!(
                    "route '{id}' method {method} requires the same role header across policies"
                )));
            }
            if let (Some(role), Some(allowed)) = (
                first.preview.or(second.preview),
                first.allowed.or(second.allowed),
            ) && !allowed.iter().any(|value| value == role)
            {
                return Err(Error::ConfigValidation(format!(
                    "route '{id}' method {method} must allow its preview role"
                )));
            }
        }
        Ok(())
    }
}
