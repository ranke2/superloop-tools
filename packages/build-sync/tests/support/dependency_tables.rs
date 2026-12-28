const DEPENDENCY_TABLES: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];

/// Every dependency table of a manifest: the three top tables and the same three
/// under each `target` entry.
pub fn dependency_tables(manifest: &toml::Table) -> Vec<&toml::Table> {
    let targets = manifest
        .get("target")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flat_map(toml::Table::values)
        .filter_map(toml::Value::as_table);

    std::iter::once(manifest)
        .chain(targets)
        .flat_map(|scope| DEPENDENCY_TABLES.map(|name| scope.get(name)))
        .flatten()
        .filter_map(toml::Value::as_table)
        .collect()
}
