// crates/cli/src/search.rs
// `creg search <query>` — full-text search across registered packages.

use anyhow::{Context, Result};
use colored::Colorize;

pub async fn run(
    query: &str,
    ecosystem: Option<&str>,
    node_url: Option<&str>,
    json: bool,
) -> Result<()> {
    let base = crate::config_file::effective_node_url(node_url);
    let ecosystem = match ecosystem {
        Some(raw) => Some(common::normalize_ecosystem(raw).ok_or_else(|| {
            anyhow::anyhow!(
                "unknown ecosystem {raw:?} (expected one of: {}; aliases pip, gem accepted)",
                common::CANONICAL_ECOSYSTEMS.join(", ")
            )
        })?),
        None => None,
    };

    // Build query string
    let mut qp = format!("q={}", urlencoding::encode(query));
    if let Some(eco) = ecosystem {
        qp.push_str(&format!("&ecosystem={}", urlencoding::encode(eco)));
    }
    let url = build_search_url(&base, &qp);

    let client = reqwest::Client::new();
    let resp = client
        .get(&url)
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
        .context("Failed to reach registry node")?;

    if resp.status() == 404 {
        // Node doesn't implement /v1/search — fall back to listing all
        // packages and filtering client-side.
        return search_via_package_list(query, ecosystem, &base, json).await;
    }

    if !resp.status().is_success() {
        anyhow::bail!("Search failed: HTTP {}", resp.status());
    }

    let body: serde_json::Value = resp
        .json()
        .await
        .context("Failed to parse search response")?;
    let records = extract_records(&body);

    if json {
        println!("{}", serde_json::to_string_pretty(&records)?);
        return Ok(());
    }

    if records.is_empty() {
        println!("{} No packages found matching '{}'", "ℹ".blue(), query);
        return Ok(());
    }

    println!(
        "{} {} result(s) for '{}'",
        "→".cyan(),
        records.len(),
        query.bold()
    );
    println!("{}", "─".repeat(60).dimmed());
    print_records(&records);
    Ok(())
}

fn build_search_url(base: &str, query_params: &str) -> String {
    format!("{}/v1/search?{}", base.trim_end_matches('/'), query_params)
}

async fn search_via_package_list(
    query: &str,
    ecosystem: Option<&str>,
    base: &str,
    json: bool,
) -> Result<()> {
    // Fallback for nodes without /v1/search: list committed packages
    // through the public endpoint and filter client-side. (The old
    // fallback used the operator-gated pending pool, which public
    // users can never read — F-12.)
    let client = reqwest::Client::new();
    let url = format!("{}/v1/public/packages", base.trim_end_matches('/'));
    let resp = client
        .get(&url)
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
        .context("Failed to reach package list endpoint")?;
    if !resp.status().is_success() {
        anyhow::bail!("Package list fallback failed: HTTP {}", resp.status());
    }
    let data: serde_json::Value = resp
        .json()
        .await
        .context("Failed to parse package list response")?;

    let mut results: Vec<serde_json::Value> = Vec::new();
    if let Some(packages) = data.get("packages").and_then(|p| p.as_array()) {
        for record in packages {
            let canonical_str = record
                .get("canonical")
                .and_then(|c| c.as_str())
                .unwrap_or("");
            if matches_query(canonical_str, query, ecosystem) {
                results.push(record.clone());
            }
        }
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&results)?);
        return Ok(());
    }

    if results.is_empty() {
        println!(
            "{} No packages found matching '{}' (searched committed packages)",
            "ℹ".blue(),
            query
        );
        println!("  Tip: The node may not support full-text search. Results are from the public package list only.");
        return Ok(());
    }

    println!(
        "{} {} result(s) for '{}' (committed packages)",
        "→".cyan(),
        results.len(),
        query.bold()
    );
    println!("{}", "─".repeat(60).dimmed());
    print_records(&results);
    Ok(())
}

fn matches_query(canonical: &str, query: &str, ecosystem: Option<&str>) -> bool {
    let q = query.to_lowercase();
    if !canonical.to_lowercase().contains(&q) {
        return false;
    }
    if let Some(eco) = ecosystem {
        // Canonical ids are colon-form (`npm:name@ver`), never slashes.
        return canonical.starts_with(&format!("{eco}:"));
    }
    true
}

/// Display fields for one search hit, normalized across the node's
/// `SearchMatch` shape (`kind`/`title`/`subtitle`, from
/// `/v1/{public/}search`) and full package records (`canonical`/
/// `status`/…, from `/v1/public/packages`) (F-12).
fn record_display(r: &serde_json::Value) -> (String, String, String) {
    let title = r
        .get("canonical")
        .or_else(|| r.get("title"))
        .and_then(|v| v.as_str())
        .unwrap_or("?")
        .to_string();
    let status = match r.get("status").and_then(|v| v.as_str()) {
        Some(status) => status.to_string(),
        None => match r.get("subtitle").and_then(|v| v.as_str()) {
            Some(sub) => sub
                .strip_prefix("status: ")
                .map(str::to_string)
                .unwrap_or_else(|| match r.get("kind").and_then(|v| v.as_str()) {
                    Some("package") => "committed".to_string(),
                    Some(kind) => kind.to_string(),
                    None => "unknown".to_string(),
                }),
            None => "unknown".to_string(),
        },
    };
    let detail = match r.get("published_at").and_then(|v| v.as_str()) {
        Some(published) => published.get(..10).unwrap_or(published).to_string(),
        // For SearchMatch hits the subtitle already drove `status`;
        // don't print it twice.
        None => String::new(),
    };
    (title, status, detail)
}

fn extract_records(body: &serde_json::Value) -> Vec<serde_json::Value> {
    body.get("matches")
        .and_then(|matches| matches.as_array())
        .cloned()
        .or_else(|| body.as_array().cloned())
        .unwrap_or_default()
}

fn print_records(records: &[serde_json::Value]) {
    for r in records {
        let (title, status, detail) = record_display(r);
        let publisher = r.get("publisher").and_then(|v| v.as_str()).unwrap_or("");

        let status_colored = match status.as_str() {
            "verified" => status.green(),
            "revoked" => status.red(),
            "pending" => status.yellow(),
            _ => status.dimmed(),
        };

        if publisher.is_empty() {
            println!(
                "  {} [{}] {}",
                title.white().bold(),
                status_colored,
                detail.dimmed()
            );
        } else {
            println!(
                "  {} [{}] {} by {}",
                title.white().bold(),
                status_colored,
                detail.dimmed(),
                format!("{}...", &publisher[..publisher.len().min(12)]).dimmed()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{build_search_url, extract_records, matches_query, record_display};

    #[test]
    fn build_search_url_uses_grouped_route() {
        assert_eq!(
            build_search_url("http://localhost:8080/", "q=express"),
            "http://localhost:8080/v1/search?q=express"
        );
    }

    #[test]
    fn extract_records_reads_grouped_search_payload() {
        // The node's real SearchMatch shape (kind/href/title/subtitle).
        let body = serde_json::json!({
            "matches": [
                {
                    "kind": "package",
                    "href": "/package/npm%3Aexpress%404.18.0",
                    "title": "npm:express@4.18.0",
                    "subtitle": "status: verified"
                }
            ]
        });

        let records = extract_records(&body);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["title"], "npm:express@4.18.0");
    }

    #[test]
    fn extract_records_supports_legacy_array_payloads() {
        let body = serde_json::json!([
            { "canonical": "cargo:serde@1.0.0", "status": "verified" }
        ]);

        let records = extract_records(&body);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["canonical"], "cargo:serde@1.0.0");
    }

    #[test]
    fn record_display_reads_search_match_shape() {
        let hit = serde_json::json!({
            "kind": "package",
            "href": "/package/npm%3Aexpress%404.18.0",
            "title": "npm:express@4.18.0",
            "subtitle": "status: verified"
        });
        let (title, status, _detail) = record_display(&hit);
        assert_eq!(title, "npm:express@4.18.0");
        assert_eq!(status, "verified");

        let committed = serde_json::json!({
            "kind": "package",
            "title": "npm:express@4.18.0",
            "subtitle": "committed package"
        });
        assert_eq!(record_display(&committed).1, "committed");

        let record = serde_json::json!({
            "canonical": "npm:express@4.18.0",
            "status": "revoked",
            "published_at": "2026-09-28T08:11:38Z"
        });
        let (title, status, detail) = record_display(&record);
        assert_eq!(
            (title.as_str(), status.as_str(), detail.as_str()),
            ("npm:express@4.18.0", "revoked", "2026-09-28")
        );
    }

    #[test]
    fn matches_query_uses_colon_ecosystem_prefix() {
        assert!(matches_query("npm:express@4.18.0", "express", Some("npm")));
        assert!(!matches_query("cargo:serde@1.0.0", "serde", Some("npm")));
        assert!(!matches_query("npm/express@4.18.0", "express", Some("npm")));
    }
}
