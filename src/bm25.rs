use std::collections::{HashMap, HashSet};

use serde_json::Value;

use crate::types::UpstreamTool;

const BM25_K1: f64 = 1.5;
const BM25_B: f64 = 0.75;

#[derive(Debug, Clone)]
pub struct SearchHit {
    pub tool: UpstreamTool,
    pub score: f64,
}

#[derive(Debug, Clone)]
struct IndexedDoc {
    tool: UpstreamTool,
    server_lower: String,
    name_lower: String,
    desc_lower: String,
    term_freqs: HashMap<String, usize>,
    doc_len: usize,
}

#[derive(Debug, Clone)]
pub struct Bm25Index {
    docs: Vec<IndexedDoc>,
    doc_freqs: HashMap<String, usize>,
    avg_doc_len: f64,
}

impl Bm25Index {
    pub fn build(tools: &[UpstreamTool]) -> Self {
        let mut docs = Vec::with_capacity(tools.len());
        let mut doc_freqs: HashMap<String, usize> = HashMap::new();
        let mut total_len: usize = 0;

        for tool in tools {
            let mut term_freqs: HashMap<String, usize> = HashMap::new();
            let mut doc_len = 0usize;

            // Weight tool-name tokens 2x so direct matches outrank description mentions.
            let name_tokens = tokenize(&tool.name);
            for tok in &name_tokens {
                *term_freqs.entry(tok.clone()).or_insert(0) += 2;
                doc_len += 2;
            }

            for tok in tokenize(&tool.server) {
                *term_freqs.entry(tok).or_insert(0) += 1;
                doc_len += 1;
            }

            for tok in tokenize(&tool.description) {
                *term_freqs.entry(tok).or_insert(0) += 1;
                doc_len += 1;
            }

            let mut prop_keys = Vec::new();
            collect_property_keys(&tool.input_schema, &mut prop_keys);
            for key in prop_keys {
                for tok in tokenize(&key) {
                    *term_freqs.entry(tok).or_insert(0) += 1;
                    doc_len += 1;
                }
            }

            for term in term_freqs.keys() {
                *doc_freqs.entry(term.clone()).or_insert(0) += 1;
            }

            total_len += doc_len;
            docs.push(IndexedDoc {
                server_lower: tool.server.to_lowercase(),
                name_lower: tool.name.to_lowercase(),
                desc_lower: tool.description.to_lowercase(),
                tool: tool.clone(),
                term_freqs,
                doc_len,
            });
        }

        let avg_doc_len = if docs.is_empty() {
            0.0
        } else {
            total_len as f64 / docs.len() as f64
        };

        Self {
            docs,
            doc_freqs,
            avg_doc_len,
        }
    }

    pub fn search(&self, query: &str, limit: usize) -> Vec<SearchHit> {
        if limit == 0 || self.docs.is_empty() {
            return Vec::new();
        }

        let q_trim = query.trim();
        if q_trim.is_empty() || q_trim == "*" {
            return self
                .docs
                .iter()
                .take(limit)
                .map(|doc| SearchHit {
                    tool: doc.tool.clone(),
                    score: 1.0,
                })
                .collect();
        }

        let q_lower = q_trim.to_lowercase();
        let query_tokens: Vec<String> = {
            let mut seen = HashSet::new();
            tokenize(q_trim)
                .into_iter()
                .filter(|t| seen.insert(t.clone()))
                .collect()
        };

        let n = self.docs.len() as f64;
        let avgdl = if self.avg_doc_len > 0.0 {
            self.avg_doc_len
        } else {
            1.0
        };

        let mut hits = Vec::new();

        for doc in &self.docs {
            let mut score = 0.0_f64;

            for term in &query_tokens {
                if let Some(&tf_raw) = doc.term_freqs.get(term) {
                    let tf = tf_raw as f64;
                    let df = self.doc_freqs.get(term).copied().unwrap_or(0) as f64;
                    let idf = ((n - df + 0.5) / (df + 0.5) + 1.0).ln();
                    let denom =
                        tf + BM25_K1 * (1.0 - BM25_B + BM25_B * (doc.doc_len as f64 / avgdl));
                    if denom > 0.0 {
                        score += idf * (tf * (BM25_K1 + 1.0)) / denom;
                    }
                }
            }

            // Boost exact and prefix tool-name matches above pure BM25 scores.
            let colon_full = format!("{}:{}", doc.server_lower, doc.name_lower);
            let slash_full = format!("{}/{}", doc.server_lower, doc.name_lower);
            let dot_full = format!("{}.{}", doc.server_lower, doc.name_lower);

            if doc.name_lower == q_lower
                || colon_full == q_lower
                || slash_full == q_lower
                || dot_full == q_lower
            {
                score += 100.0;
            } else if doc.name_lower.starts_with(&q_lower) {
                score += 25.0;
            } else if doc.name_lower.contains(&q_lower) {
                score += 12.0;
            } else if doc.server_lower == q_lower {
                score += 8.0;
            } else if q_lower.len() >= 3 && doc.desc_lower.contains(&q_lower) {
                score += 2.0;
            }

            if score > 0.0 {
                hits.push(SearchHit {
                    tool: doc.tool.clone(),
                    score,
                });
            }
        }

        hits.sort_by(|a, b| {
            b.score
                .total_cmp(&a.score)
                .then_with(|| a.tool.server.cmp(&b.tool.server))
                .then_with(|| a.tool.name.cmp(&b.tool.name))
        });
        hits.truncate(limit);
        hits
    }
}

fn collect_property_keys(schema: &Value, out: &mut Vec<String>) {
    let Some(obj) = schema.as_object() else {
        return;
    };

    if let Some(props) = obj.get("properties").and_then(Value::as_object) {
        for (key, sub_schema) in props {
            out.push(key.clone());
            collect_property_keys(sub_schema, out);
        }
    }

    if let Some(items) = obj.get("items") {
        collect_property_keys(items, out);
    }

    for combiner in ["anyOf", "oneOf", "allOf"] {
        if let Some(arr) = obj.get(combiner).and_then(Value::as_array) {
            for variant in arr {
                collect_property_keys(variant, out);
            }
        }
    }
}

fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut segment: Vec<char> = Vec::new();

    for ch in text.chars() {
        if ch.is_alphanumeric() {
            segment.push(ch);
        } else if !segment.is_empty() {
            split_camel_segment(&segment, &mut tokens);
            segment.clear();
        }
    }
    if !segment.is_empty() {
        split_camel_segment(&segment, &mut tokens);
    }
    tokens
}

fn split_camel_segment(chars: &[char], out: &mut Vec<String>) {
    let mut current = String::new();
    for i in 0..chars.len() {
        let curr = chars[i];
        if i > 0 {
            let prev = chars[i - 1];
            let next = chars.get(i + 1).copied();
            let boundary = (prev.is_lowercase() && curr.is_uppercase())
                || (prev.is_ascii_digit() && curr.is_uppercase())
                || (prev.is_uppercase()
                    && curr.is_uppercase()
                    && next.is_some_and(char::is_lowercase));
            if boundary && !current.is_empty() {
                out.push(current.to_lowercase());
                current.clear();
            }
        }
        current.push(curr);
    }
    if !current.is_empty() {
        out.push(current.to_lowercase());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn make_tool(server: &str, name: &str, desc: &str, schema: Value) -> UpstreamTool {
        UpstreamTool {
            server: server.to_string(),
            name: name.to_string(),
            description: desc.to_string(),
            input_schema: schema,
            schema_hash: "hash".to_string(),
            raw_schema_bytes: 128,
            poisoning_flags: Vec::new(),
            rug_pull_detected: false,
        }
    }

    #[test]
    fn tokenizer_splits_camel_snake_and_kebab() {
        assert_eq!(tokenize("getUserProfile"), vec!["get", "user", "profile"]);
        assert_eq!(
            tokenize("HTTPServerConfig"),
            vec!["http", "server", "config"]
        );
        assert_eq!(
            tokenize("read_file_contents"),
            vec!["read", "file", "contents"]
        );
        assert_eq!(
            tokenize("create-pull-request"),
            vec!["create", "pull", "request"]
        );
    }

    #[test]
    fn exact_name_ranks_first_and_schema_properties_match() {
        let tools = vec![
            make_tool(
                "github",
                "list_pull_requests",
                "Lists open pull requests in a repository",
                json!({
                    "type": "object",
                    "properties": {
                        "owner": { "type": "string" },
                        "repo": { "type": "string" },
                        "headBranch": { "type": "string" }
                    }
                }),
            ),
            make_tool(
                "github",
                "get_pull_request",
                "Fetch a single pull request",
                json!({
                    "type": "object",
                    "properties": { "pull_number": { "type": "integer" } }
                }),
            ),
            make_tool(
                "fs",
                "read_file",
                "Read file bytes from local disk",
                json!({
                    "type": "object",
                    "properties": { "filePath": { "type": "string" } }
                }),
            ),
        ];

        let idx = Bm25Index::build(&tools);

        let exact = idx.search("get_pull_request", 5);
        assert!(!exact.is_empty());
        assert_eq!(exact[0].tool.name, "get_pull_request");

        let prop_hit = idx.search("head branch", 5);
        assert!(!prop_hit.is_empty());
        assert_eq!(prop_hit[0].tool.name, "list_pull_requests");

        let disk_hit = idx.search("local disk file", 2);
        assert!(!disk_hit.is_empty());
        assert_eq!(disk_hit[0].tool.name, "read_file");
    }

    #[test]
    fn empty_and_star_queries_return_top_limit() {
        let tools = vec![
            make_tool("a", "t1", "one", json!({})),
            make_tool("a", "t2", "two", json!({})),
            make_tool("a", "t3", "three", json!({})),
        ];
        let idx = Bm25Index::build(&tools);

        assert_eq!(idx.search("", 2).len(), 2);
        assert_eq!(idx.search("*", 2).len(), 2);
        assert_eq!(idx.search("   ", 10).len(), 3);
        assert_eq!(idx.search("anything", 0).len(), 0);
    }
}
