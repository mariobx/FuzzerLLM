#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

const MAX_NODES: usize = 10_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SeedNode {
    pub id: String,
    pub parent_id: Option<String>,
    pub mutator: String,
    pub new_edges: u64,
    pub depth: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MutatorAttribution {
    pub mutator: String,
    pub seeds_created: usize,
    pub total_new_edges: u64,
    pub mean_edges_per_seed: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GenealogyStats {
    pub total_nodes: usize,
    pub root_count: usize,
    pub max_depth: u32,
    pub total_new_edges: u64,
    pub top_mutators: Vec<MutatorAttribution>,
}

#[derive(Debug, Default, Clone)]
pub struct SeedGenealogyDag {
    nodes: HashMap<String, SeedNode>,
    children: HashMap<String, Vec<String>>,
}

impl SeedGenealogyDag {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_seed(
        &mut self,
        id: impl Into<String>,
        parent_id: Option<String>,
        mutator: impl Into<String>,
        new_edges: u64,
        depth: u32,
    ) {
        let id = id.into();

        // Cap capacity before inserting.
        if !self.nodes.contains_key(&id) && self.nodes.len() >= MAX_NODES {
            return;
        }

        // Avoid self-parent cycles.
        let parent_id = parent_id.filter(|p| p != &id);

        let node = SeedNode {
            id: id.clone(),
            parent_id: parent_id.clone(),
            mutator: mutator.into(),
            new_edges,
            depth,
        };

        // Remove stale adjacency if this id is being re-recorded.
        if let Some(old) = self.nodes.get(&id) {
            if let Some(old_parent) = old.parent_id.clone() {
                if let Some(siblings) = self.children.get_mut(&old_parent) {
                    siblings.retain(|c| c != &id);
                }
            }
        }

        if let Some(parent) = &parent_id {
            let entry = self.children.entry(parent.clone()).or_default();
            if !entry.iter().any(|c| c == &id) {
                entry.push(id.clone());
            }
        }

        self.nodes.insert(id, node);
    }

    pub fn novelty_score(&self, id: &str) -> f64 {
        let Some(node) = self.nodes.get(id) else {
            return 0.0;
        };

        let depth_penalty = 1.0 + 0.15 * (node.depth as f64);
        let own = (node.new_edges as f64) / depth_penalty;

        // Bounded BFS over descendants with visited set to prevent cycles.
        let mut visited: HashSet<&str> = HashSet::new();
        visited.insert(node.id.as_str());
        let mut queue: Vec<&str> = Vec::new();
        if let Some(kids) = self.children.get(&node.id) {
            for k in kids {
                queue.push(k.as_str());
            }
        }

        let mut descendant_edges: u64 = 0;
        let mut head = 0usize;
        while head < queue.len() {
            let cur = queue[head];
            head += 1;
            if !visited.insert(cur) {
                continue;
            }
            if let Some(child) = self.nodes.get(cur) {
                descendant_edges += child.new_edges;
                if let Some(kids) = self.children.get(cur) {
                    for k in kids {
                        queue.push(k.as_str());
                    }
                }
            }
        }

        own + 0.5 * (descendant_edges as f64).ln_1p()
    }

    pub fn top_mutators(&self, limit: usize) -> Vec<MutatorAttribution> {
        let mut agg: HashMap<&str, (usize, u64)> = HashMap::new();
        for node in self.nodes.values() {
            let entry = agg.entry(node.mutator.as_str()).or_insert((0, 0));
            entry.0 += 1;
            entry.1 += node.new_edges;
        }

        let mut list: Vec<MutatorAttribution> = agg
            .into_iter()
            .map(|(mutator, (seeds_created, total_new_edges))| {
                let mean_edges_per_seed = if seeds_created > 0 {
                    total_new_edges as f64 / seeds_created as f64
                } else {
                    0.0
                };
                MutatorAttribution {
                    mutator: mutator.to_string(),
                    seeds_created,
                    total_new_edges,
                    mean_edges_per_seed,
                }
            })
            .collect();

        list.sort_by(|a, b| {
            b.total_new_edges
                .cmp(&a.total_new_edges)
                .then_with(|| b.seeds_created.cmp(&a.seeds_created))
                .then_with(|| a.mutator.cmp(&b.mutator))
        });

        list.truncate(limit);
        list
    }

    pub fn prune_unproductive(&mut self, min_novelty: f64) -> usize {
        let threshold = if min_novelty.is_finite() {
            min_novelty
        } else {
            0.0
        };

        let leaves: Vec<String> = self
            .nodes
            .iter()
            .filter(|(id, _)| {
                self.children
                    .get(*id)
                    .map(|c| c.is_empty())
                    .unwrap_or(true)
            })
            .filter(|(id, _)| self.novelty_score(id) < threshold)
            .map(|(id, _)| id.clone())
            .collect();

        let mut removed = 0usize;
        for id in leaves {
            if let Some(node) = self.nodes.remove(&id) {
                if let Some(parent) = node.parent_id {
                    if let Some(siblings) = self.children.get_mut(&parent) {
                        siblings.retain(|c| c != &id);
                    }
                }
                self.children.remove(&id);
                removed += 1;
            }
        }
        removed
    }

    pub fn stats(&self, top_k: usize) -> GenealogyStats {
        let total_nodes = self.nodes.len();
        let root_count = self
            .nodes
            .values()
            .filter(|n| n.parent_id.is_none())
            .count();
        let max_depth = self.nodes.values().map(|n| n.depth).max().unwrap_or(0);
        let total_new_edges: u64 = self.nodes.values().map(|n| n.new_edges).sum();
        let top_mutators = self.top_mutators(top_k);

        GenealogyStats {
            total_nodes,
            root_count,
            max_depth,
            total_new_edges,
            top_mutators,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_and_child_novelty_propagation() {
        let mut dag = SeedGenealogyDag::new();
        dag.record_seed("root", None, "m1", 10, 0);
        dag.record_seed("child", Some("root".into()), "m2", 4, 1);

        // root: 10 / 1.0 + 0.5 * ln(1 + 4) = 10 + ~0.8047
        let root_score = dag.novelty_score("root");
        assert!((root_score - (10.0 + 0.5 * 4f64.ln_1p())).abs() < 1e-9);

        // child: 4 / 1.15
        let child_score = dag.novelty_score("child");
        assert!((child_score - (4.0 / 1.15)).abs() < 1e-9);

        // Root's score is strictly higher thanks to descendant edge boost.
        assert!(root_score > child_score);

        // Unknown returns 0.
        assert_eq!(dag.novelty_score("missing"), 0.0);
    }

    #[test]
    fn top_mutators_ranking() {
        let mut dag = SeedGenealogyDag::new();
        dag.record_seed("a1", None, "alpha", 5, 0);
        dag.record_seed("a2", Some("a1".into()), "alpha", 3, 1);
        dag.record_seed("b1", None, "beta", 9, 0);
        dag.record_seed("c1", None, "gamma", 4, 0);

        let top = dag.top_mutators(2);
        assert_eq!(top.len(), 2);
        assert_eq!(top[0].mutator, "beta");
        assert_eq!(top[0].total_new_edges, 9);
        assert_eq!(top[1].mutator, "alpha");
        assert_eq!(top[1].total_new_edges, 8);
        assert_eq!(top[1].seeds_created, 2);
        assert!((top[1].mean_edges_per_seed - 4.0).abs() < 1e-9);
    }

    #[test]
    fn prune_unproductive_removes_leaves_keeps_productive_parent() {
        let mut dag = SeedGenealogyDag::new();
        dag.record_seed("root", None, "m", 8, 0);
        dag.record_seed("good", Some("root".into()), "m", 5, 1);
        dag.record_seed("bad", Some("root".into()), "m", 0, 1);

        let pruned = dag.prune_unproductive(1.0);
        assert_eq!(pruned, 1);
        assert!(dag.nodes.contains_key("root"));
        assert!(dag.nodes.contains_key("good"));
        assert!(!dag.nodes.contains_key("bad"));

        // Root and good remain productive; re-pruning yields zero removals.
        let pruned_again = dag.prune_unproductive(1.0);
        assert_eq!(pruned_again, 0);
    }

    #[test]
    fn self_parent_cycle_guard() {
        let mut dag = SeedGenealogyDag::new();
        dag.record_seed("solo", Some("solo".into()), "m", 3, 0);

        let node = dag.nodes.get("solo").unwrap();
        assert!(node.parent_id.is_none());
        // No children registered for self.
        assert!(dag.children.get("solo").map(|v| v.is_empty()).unwrap_or(true));
        assert!(dag.novelty_score("solo") > 0.0);
    }

    #[test]
    fn empty_dag_stats_safe() {
        let dag = SeedGenealogyDag::new();
        let stats = dag.stats(5);
        assert_eq!(stats.total_nodes, 0);
        assert_eq!(stats.root_count, 0);
        assert_eq!(stats.max_depth, 0);
        assert_eq!(stats.total_new_edges, 0);
        assert!(stats.top_mutators.is_empty());

        // Novelty on empty is 0 unconditionally.
        assert_eq!(dag.novelty_score("anything"), 0.0);
    }
}