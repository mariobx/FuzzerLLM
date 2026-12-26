#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

const MAX_NODES: usize = 4096;
const MAX_RENDER_BYTES: usize = 65536;

fn default_max_depth() -> usize {
    16
}

fn default_seed() -> u64 {
    0x1337_beef_cafe_0001
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrammarNode {
    pub nonterm: String,
    #[serde(default)]
    pub literal: Option<String>,
    #[serde(default)]
    pub children: Vec<GrammarNode>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpliceConfig {
    #[serde(default = "default_max_depth")]
    pub max_depth: usize,
    #[serde(default = "default_seed")]
    pub seed: u64,
}

impl Default for SpliceConfig {
    fn default() -> Self {
        Self {
            max_depth: default_max_depth(),
            seed: default_seed(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpliceResult {
    pub tree: GrammarNode,
    pub rendered: String,
    pub replaced_nonterm: Option<String>,
    pub nodes_count: usize,
}

pub fn validate_tree(node: &GrammarNode, max_depth: usize) -> Result<usize, String> {
    if max_depth == 0 {
        return Err("max depth must be greater than zero".to_string());
    }
    if node.nonterm.trim().is_empty() {
        return Err("empty nonterminal".to_string());
    }

    let mut stack: Vec<(&GrammarNode, usize)> = vec![(node, 0)];
    let mut total_nodes: usize = 0;

    while let Some((current, depth)) = stack.pop() {
        if depth > max_depth {
            return Err("max depth exceeded".to_string());
        }
        total_nodes = total_nodes.saturating_add(1);
        if total_nodes > MAX_NODES {
            return Err("max nodes exceeded".to_string());
        }
        if current.nonterm.trim().is_empty() {
            return Err("empty nonterminal".to_string());
        }
        for child in current.children.iter().rev() {
            stack.push((child, depth.saturating_add(1)));
        }
    }

    Ok(total_nodes)
}

pub fn render_tree(node: &GrammarNode) -> String {
    let mut output = String::new();
    let mut stack: Vec<&GrammarNode> = vec![node];
    let mut visited: usize = 0;

    while let Some(current) = stack.pop() {
        if visited >= MAX_NODES {
            break;
        }
        visited += 1;
        if let Some(literal) = current.literal.as_deref() {
            if output.len().saturating_add(literal.len()) <= MAX_RENDER_BYTES {
                output.push_str(literal);
            } else {
                let remaining = MAX_RENDER_BYTES.saturating_sub(output.len());
                if remaining > 0 {
                    let mut cut = remaining;
                    while cut > 0 && !literal.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    output.push_str(&literal[..cut]);
                }
                break;
            }
        }
        for child in current.children.iter().rev() {
            stack.push(child);
        }
    }

    output
}

fn collect_base_entries<'a>(
    base: &'a GrammarNode,
    max_depth: usize,
) -> Vec<(Vec<usize>, String, usize)> {
    let mut entries: Vec<(Vec<usize>, String, usize)> = Vec::new();
    let mut stack: Vec<(&'a GrammarNode, Vec<usize>, usize)> = vec![(base, Vec::new(), 0)];

    while let Some((current, path, depth)) = stack.pop() {
        if depth > max_depth || entries.len() >= MAX_NODES {
            continue;
        }
        entries.push((path.clone(), current.nonterm.clone(), depth));
        for (index, child) in current.children.iter().enumerate().rev() {
            let mut child_path = path.clone();
            child_path.push(index);
            stack.push((child, child_path, depth.saturating_add(1)));
        }
    }

    entries
}

fn subtree_height(node: &GrammarNode) -> usize {
    let mut stack: Vec<(&GrammarNode, usize)> = vec![(node, 0)];
    let mut max_height: usize = 0;
    let mut seen: usize = 0;

    while let Some((current, depth)) = stack.pop() {
        if depth > max_height {
            max_height = depth;
        }
        seen = seen.saturating_add(1);
        if seen >= MAX_NODES {
            break;
        }
        for child in current.children.iter() {
            stack.push((child, depth.saturating_add(1)));
        }
    }

    max_height
}

fn collect_donor_entries<'a>(
    donor: &'a GrammarNode,
    max_depth: usize,
) -> Vec<(&'a GrammarNode, String, usize)> {
    let mut entries: Vec<(&'a GrammarNode, String, usize)> = Vec::new();
    let mut stack: Vec<(&'a GrammarNode, usize, usize)> = vec![(donor, 0, 0)];

    while let Some((current, depth, _)) = stack.pop() {
        if depth > max_depth || entries.len() >= MAX_NODES {
            continue;
        }
        let height = subtree_height(current);
        entries.push((current, current.nonterm.clone(), height));
        for child in current.children.iter().rev() {
            stack.push((child, depth.saturating_add(1), 0));
        }
    }

    entries
}

fn xorshift64_star(state: &mut u64) -> u64 {
    let mut value = *state;
    value ^= value >> 12;
    value ^= value << 25;
    value ^= value >> 27;
    *state = value;
    value.wrapping_mul(0x2545_f491_4f6c_dd1d)
}

fn replace_at_path(root: &mut GrammarNode, path: &[usize], replacement: GrammarNode) {
    if path.is_empty() {
        *root = replacement;
        return;
    }

    let mut depth: usize = 0;
    let last_index = path.len() - 1;
    let mut current: &mut GrammarNode = root;
    while depth < last_index {
        let index = path[depth];
        match current.children.get_mut(index) {
            Some(next) => current = next,
            None => return,
        }
        depth += 1;
    }

    let final_index = path[last_index];
    if final_index < current.children.len() {
        current.children[final_index] = replacement;
    }
}

fn count_nodes(node: &GrammarNode) -> usize {
    let mut stack: Vec<&GrammarNode> = vec![node];
    let mut total: usize = 0;

    while let Some(current) = stack.pop() {
        if total >= MAX_NODES {
            break;
        }
        total += 1;
        for child in current.children.iter() {
            stack.push(child);
        }
    }

    total
}

pub fn splice_subtrees(
    base: &GrammarNode,
    donor: &GrammarNode,
    cfg: &SpliceConfig,
) -> SpliceResult {
    let depth_limit = cfg.max_depth.clamp(1, 64);
    let base_entries = collect_base_entries(base, depth_limit);
    let donor_entries = collect_donor_entries(donor, depth_limit);

    let mut non_root_matches: Vec<(usize, usize)> = Vec::new();
    let mut root_matches: Vec<(usize, usize)> = Vec::new();

    for (base_index, (path, base_nonterm, base_depth)) in base_entries.iter().enumerate() {
        for (donor_index, (_, donor_nonterm, donor_height)) in donor_entries.iter().enumerate() {
            if base_nonterm != donor_nonterm {
                continue;
            }
            let required_depth = base_depth.saturating_add(*donor_height);
            if required_depth > depth_limit {
                continue;
            }
            if path.is_empty() {
                root_matches.push((base_index, donor_index));
            } else {
                non_root_matches.push((base_index, donor_index));
            }
        }
    }

    let candidates = if non_root_matches.is_empty() {
        root_matches
    } else {
        non_root_matches
    };

    if candidates.is_empty() {
        let rendered = render_tree(base);
        let nodes_count = count_nodes(base);
        return SpliceResult {
            tree: base.clone(),
            rendered,
            replaced_nonterm: None,
            nodes_count,
        };
    }

    let mut rng_state = cfg.seed | 1;
    let random_value = xorshift64_star(&mut rng_state);
    let choice = (random_value as usize) % candidates.len();
    let (base_index, donor_index) = candidates[choice];

    let (base_path, replaced_nonterm, _) = &base_entries[base_index];
    let (donor_subtree, _, _) = &donor_entries[donor_index];

    let mut tree = base.clone();
    replace_at_path(&mut tree, base_path, (*donor_subtree).clone());

    let rendered = render_tree(&tree);
    let nodes_count = count_nodes(&tree);

    SpliceResult {
        tree,
        rendered,
        replaced_nonterm: Some(replaced_nonterm.clone()),
        nodes_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(nonterm: &str, literal: &str) -> GrammarNode {
        GrammarNode {
            nonterm: nonterm.to_string(),
            literal: Some(literal.to_string()),
            children: Vec::new(),
        }
    }

    fn build_base() -> GrammarNode {
        GrammarNode {
            nonterm: "S".to_string(),
            literal: None,
            children: vec![
                leaf("N", "hello"),
                GrammarNode {
                    nonterm: "V".to_string(),
                    literal: None,
                    children: vec![leaf("W", "world")],
                },
            ],
        }
    }

    fn build_donor() -> GrammarNode {
        GrammarNode {
            nonterm: "V".to_string(),
            literal: None,
            children: vec![leaf("W", "planet")],
        }
    }

    #[test]
    fn compatible_subtree_splice_changes_rendered_output() {
        let base = build_base();
        let donor = build_donor();
        let cfg = SpliceConfig {
            max_depth: 16,
            seed: 7,
        };

        let result = splice_subtrees(&base, &donor, &cfg);

        assert_eq!(result.replaced_nonterm, Some("V".to_string()));
        assert_eq!(result.rendered, "helloplanet");
        assert_ne!(result.rendered, render_tree(&base));
        assert_eq!(result.tree.children.len(), 2);
        assert_eq!(result.tree.children[0].nonterm, "N");
        assert_eq!(result.tree.children[1].nonterm, "V");
        assert_eq!(result.nodes_count, 4);
        assert!(validate_tree(&result.tree, 16).is_ok());
    }

    #[test]
    fn incompatible_nonterminals_return_unchanged() {
        let base = build_base();
        let donor = GrammarNode {
            nonterm: "Z".to_string(),
            literal: Some("unused".to_string()),
            children: Vec::new(),
        };
        let cfg = SpliceConfig::default();

        let result = splice_subtrees(&base, &donor, &cfg);

        assert_eq!(result.replaced_nonterm, None);
        assert_eq!(result.tree, base);
        assert_eq!(result.rendered, render_tree(&base));
        assert_eq!(result.nodes_count, count_nodes(&base));
    }

    #[test]
    fn deterministic_repeatability_under_fixed_seed() {
        let base = build_base();
        let donor = build_donor();
        let cfg = SpliceConfig {
            max_depth: 16,
            seed: 42,
        };

        let first = splice_subtrees(&base, &donor, &cfg);
        let second = splice_subtrees(&base, &donor, &cfg);

        assert_eq!(first, second);
    }

    #[test]
    fn deep_tree_exceeding_max_depth_is_rejected() {
        let mut node = leaf("L", "x");
        for _ in 0..6000 {
            node = GrammarNode {
                nonterm: "N".to_string(),
                literal: None,
                children: vec![node],
            };
        }

        let result = validate_tree(&node, 4);
        assert_eq!(result, Err("max depth exceeded".to_string()));
    }

    #[test]
    fn iterative_render_tree_is_correct() {
        let tree = GrammarNode {
            nonterm: "S".to_string(),
            literal: Some("a".to_string()),
            children: vec![
                GrammarNode {
                    nonterm: "B".to_string(),
                    literal: None,
                    children: vec![leaf("C", "b"), leaf("D", "c")],
                },
                leaf("E", "d"),
            ],
        };

        assert_eq!(render_tree(&tree), "abcd");
        assert_eq!(validate_tree(&tree, 16), Ok(5));
    }
}