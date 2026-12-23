use crate::model::{Component, ComponentKind, InstallSource};

/// Filter criteria for querying collected components.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ComponentFilter {
    pub kind: Option<ComponentKind>,
    pub source: Option<InstallSource>,
    pub query: Option<String>,
}

/// Returns references to components matching `filter`, preserving input order.
pub fn filter_components<'a>(
    components: &'a [Component],
    filter: &ComponentFilter,
) -> Vec<&'a Component> {
    let needle = filter
        .query
        .as_deref()
        .map(str::trim)
        .filter(|q| !q.is_empty())
        .map(str::to_lowercase);

    components
        .iter()
        .filter(|comp| {
            if let Some(kind) = filter.kind
                && comp.kind != kind
            {
                return false;
            }
            if let Some(source) = filter.source
                && comp.source != source
            {
                return false;
            }
            if let Some(ref q) = needle {
                let matches_name = comp.name.to_lowercase().contains(q);
                let matches_bundle = comp
                    .bundle_id
                    .as_deref()
                    .is_some_and(|b| b.to_lowercase().contains(q));
                let matches_path = comp
                    .source_path
                    .as_deref()
                    .is_some_and(|p| p.to_lowercase().contains(q));
                if !(matches_name || matches_bundle || matches_path) {
                    return false;
                }
            }
            true
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn sample_components() -> Vec<Component> {
        vec![
            Component {
                name: "Amazon Kindle".into(),
                kind: ComponentKind::OsApp,
                source: InstallSource::MacAppStore,
                version: Some("7.72".into()),
                bundle_id: Some("com.amazon.Lassen".into()),
                source_path: Some("/Applications/Amazon Kindle.app".into()),
                has_auto_updater: Some(true),
                metadata: BTreeMap::new(),
            },
            Component {
                name: "lghub".into(),
                kind: ComponentKind::OsApp,
                source: InstallSource::Manual,
                version: Some("2026.8.1050085".into()),
                bundle_id: Some("com.logi.ghub".into()),
                source_path: Some("/Applications/lghub.app".into()),
                has_auto_updater: Some(false),
                metadata: BTreeMap::new(),
            },
            Component {
                name: "logioptionsplus".into(),
                kind: ComponentKind::OsApp,
                source: InstallSource::Manual,
                version: Some("3.10.1050079".into()),
                bundle_id: Some("com.logi.optionsplus".into()),
                source_path: Some("/Applications/logioptionsplus.app".into()),
                has_auto_updater: Some(false),
                metadata: BTreeMap::new(),
            },
            Component {
                name: "ripgrep".into(),
                kind: ComponentKind::BrewFormula,
                source: InstallSource::BrewFormula,
                version: Some("14.1.0".into()),
                bundle_id: None,
                source_path: None,
                has_auto_updater: Some(true),
                metadata: BTreeMap::new(),
            },
            Component {
                name: "custom-bin".into(),
                kind: ComponentKind::StrayBinary,
                source: InstallSource::UnmanagedBinary,
                version: None,
                bundle_id: None,
                source_path: Some("~/.local/bin/custom-bin".into()),
                has_auto_updater: None,
                metadata: BTreeMap::new(),
            },
        ]
    }

    #[test]
    fn filters_by_kind_and_source_independently_and_combined() {
        let comps = sample_components();

        let apps = filter_components(
            &comps,
            &ComponentFilter {
                kind: Some(ComponentKind::OsApp),
                ..Default::default()
            },
        );
        let app_names: Vec<_> = apps.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(app_names, vec!["Amazon Kindle", "lghub", "logioptionsplus"]);

        let manual = filter_components(
            &comps,
            &ComponentFilter {
                source: Some(InstallSource::Manual),
                ..Default::default()
            },
        );
        let manual_names: Vec<_> = manual.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(manual_names, vec!["lghub", "logioptionsplus"]);

        let combined = filter_components(
            &comps,
            &ComponentFilter {
                kind: Some(ComponentKind::OsApp),
                source: Some(InstallSource::MacAppStore),
                query: None,
            },
        );
        assert_eq!(combined.len(), 1);
        assert_eq!(combined[0].name, "Amazon Kindle");
    }

    #[test]
    fn filters_case_insensitively_across_name_bundle_id_and_path() {
        let comps = sample_components();

        let by_name = filter_components(
            &comps,
            &ComponentFilter {
                query: Some("LOGI".into()),
                ..Default::default()
            },
        );
        let names: Vec<_> = by_name.iter().map(|c| c.name.as_str()).collect();
        // Matches lghub via bundle_id ("com.logi.ghub") and logioptionsplus via name/bundle/path
        assert_eq!(names, vec!["lghub", "logioptionsplus"]);

        let by_bundle = filter_components(
            &comps,
            &ComponentFilter {
                query: Some("com.amazon.lassen".into()),
                ..Default::default()
            },
        );
        assert_eq!(by_bundle.len(), 1);
        assert_eq!(by_bundle[0].name, "Amazon Kindle");

        let by_path = filter_components(
            &comps,
            &ComponentFilter {
                query: Some("LGHUB.APP".into()),
                ..Default::default()
            },
        );
        assert_eq!(by_path.len(), 1);
        assert_eq!(by_path[0].name, "lghub");
    }

    #[test]
    fn treats_whitespace_only_query_as_no_filter() {
        let comps = sample_components();
        let res = filter_components(
            &comps,
            &ComponentFilter {
                query: Some("   \t\n ".into()),
                ..Default::default()
            },
        );
        assert_eq!(res.len(), comps.len());
    }

    #[test]
    fn handles_missing_optional_fields_and_empty_matches() {
        let comps = sample_components();

        let stray = filter_components(
            &comps,
            &ComponentFilter {
                query: Some("custom-bin".into()),
                ..Default::default()
            },
        );
        assert_eq!(stray.len(), 1);
        assert_eq!(stray[0].version, None);

        let none = filter_components(
            &comps,
            &ComponentFilter {
                query: Some("does-not-exist".into()),
                ..Default::default()
            },
        );
        assert!(none.is_empty());
    }
}
