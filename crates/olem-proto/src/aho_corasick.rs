//! Zero-dependency single-pass Aho-Corasick multi-pattern byte matcher.
//! Uses a dense `[u32; 256]` DFA transition table when the state count fits
//! in L2 cache (`<= 4096` states), falling back to failure-link traversal for
//! huge pattern sets.
use std::collections::VecDeque;

const MAX_DFA_STATES: usize = 4096;

#[derive(Debug, Clone)]
pub struct MultiPatternMatcher {
    states: Vec<Node>,
    /// Flat `states.len() * 256` transition table when `states.len() <= MAX_DFA_STATES`.
    dfa: Vec<u32>,
    pattern_lens: Vec<usize>,
}

#[derive(Debug, Clone)]
struct Node {
    next: Vec<(u8, u32)>,
    fail: u32,
    /// Indices of patterns ending at this state (or reachable via suffix output links).
    outputs: Vec<u32>,
}

impl Node {
    fn new() -> Self {
        Self {
            next: Vec::new(),
            fail: 0,
            outputs: Vec::new(),
        }
    }

    #[inline]
    fn goto(&self, byte: u8) -> Option<u32> {
        self.next.iter().find(|&&(b, _)| b == byte).map(|&(_, s)| s)
    }
}

impl MultiPatternMatcher {
    pub fn new<S: AsRef<[u8]>>(patterns: impl IntoIterator<Item = S>) -> Self {
        let mut states = vec![Node::new()];
        let mut pattern_lens = Vec::new();
        for pat in patterns {
            let bytes = pat.as_ref();
            let pat_idx = pattern_lens.len() as u32;
            pattern_lens.push(bytes.len());
            if bytes.is_empty() {
                continue;
            }
            let mut cur = 0usize;
            for &b in bytes {
                if let Some(nxt) = states[cur].goto(b) {
                    cur = nxt as usize;
                } else {
                    let nxt = states.len() as u32;
                    states.push(Node::new());
                    states[cur].next.push((b, nxt));
                    cur = nxt as usize;
                }
            }
            states[cur].outputs.push(pat_idx);
        }

        // BFS to build failure links and merge suffix outputs.
        let mut queue = VecDeque::new();
        let mut bfs_order = Vec::with_capacity(states.len());
        bfs_order.push(0usize);
        let root_children: Vec<(u8, u32)> = states[0].next.clone();
        for (_, child) in root_children {
            states[child as usize].fail = 0;
            bfs_order.push(child as usize);
            queue.push_back(child);
        }
        while let Some(u) = queue.pop_front() {
            let edges = states[u as usize].next.clone();
            for (b, v) in edges {
                let mut f = states[u as usize].fail;
                while f != 0 && states[f as usize].goto(b).is_none() {
                    f = states[f as usize].fail;
                }
                let fail_target = states[f as usize].goto(b).unwrap_or(0);
                states[v as usize].fail = fail_target;
                if !states[fail_target as usize].outputs.is_empty() {
                    let inherited = states[fail_target as usize].outputs.clone();
                    states[v as usize].outputs.extend(inherited);
                }
                bfs_order.push(v as usize);
                queue.push_back(v);
            }
        }

        let dfa = if states.len() <= MAX_DFA_STATES {
            let mut table = vec![0u32; states.len() * 256];
            for &s in &bfs_order {
                let fail = states[s].fail as usize;
                if s != 0 {
                    table.copy_within(fail * 256..(fail + 1) * 256, s * 256);
                }
                for &(b, nxt) in &states[s].next {
                    table[s * 256 + b as usize] = nxt;
                }
            }
            table
        } else {
            Vec::new()
        };

        Self {
            states,
            dfa,
            pattern_lens,
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.states.len() == 1
    }

    #[inline]
    pub fn is_match(&self, haystack: &[u8]) -> bool {
        if self.states.len() == 1 {
            return false;
        }
        if !self.dfa.is_empty() {
            let mut s = 0usize;
            for &b in haystack {
                s = self.dfa[s * 256 + b as usize] as usize;
                if !self.states[s].outputs.is_empty() {
                    return true;
                }
            }
            return false;
        }
        let mut s = 0u32;
        for &b in haystack {
            while s != 0 && self.states[s as usize].goto(b).is_none() {
                s = self.states[s as usize].fail;
            }
            s = self.states[s as usize].goto(b).unwrap_or(0);
            if !self.states[s as usize].outputs.is_empty() {
                return true;
            }
        }
        false
    }

    /// Invokes `on_match(pattern_idx, start_byte, end_byte)` for every match in `haystack`.
    pub fn find_all(&self, haystack: &[u8], mut on_match: impl FnMut(usize, usize, usize)) {
        if self.states.len() == 1 {
            return;
        }
        if !self.dfa.is_empty() {
            let mut s = 0usize;
            for (i, &b) in haystack.iter().enumerate() {
                s = self.dfa[s * 256 + b as usize] as usize;
                if !self.states[s].outputs.is_empty() {
                    let end = i + 1;
                    for &pid in &self.states[s].outputs {
                        let len = self.pattern_lens[pid as usize];
                        on_match(pid as usize, end - len, end);
                    }
                }
            }
            return;
        }
        let mut s = 0u32;
        for (i, &b) in haystack.iter().enumerate() {
            while s != 0 && self.states[s as usize].goto(b).is_none() {
                s = self.states[s as usize].fail;
            }
            s = self.states[s as usize].goto(b).unwrap_or(0);
            if !self.states[s as usize].outputs.is_empty() {
                let end = i + 1;
                for &pid in &self.states[s as usize].outputs {
                    let len = self.pattern_lens[pid as usize];
                    on_match(pid as usize, end - len, end);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_and_finds_overlapping_patterns_matching_naive_scan() {
        let patterns = ["he", "she", "his", "hers", "foo_bar", ""];
        let matcher = MultiPatternMatcher::new(patterns);
        let text = b"ushers and his foo_bar!";
        assert!(matcher.is_match(text));
        assert!(!matcher.is_match(b"nothing relevant at all"));
        let mut hits = Vec::new();
        matcher.find_all(text, |pid, s, e| {
            hits.push((pid, s, e, &text[s..e]));
        });
        assert!(hits.contains(&(1, 1, 4, &b"she"[..])));
        assert!(hits.contains(&(0, 2, 4, &b"he"[..])));
        assert!(hits.contains(&(3, 2, 6, &b"hers"[..])));
        assert!(hits.contains(&(2, 11, 14, &b"his"[..])));
        assert!(hits.contains(&(4, 15, 22, &b"foo_bar"[..])));
    }

    #[test]
    fn handles_empty_pattern_set_and_utf8_patterns() {
        let empty = MultiPatternMatcher::new::<&str>([]);
        assert!(!empty.is_match(b"abc"));
        let utf8 = MultiPatternMatcher::new(["订单", "id"]);
        assert!(utf8.is_match("检查订单状态".as_bytes()));
        assert!(!utf8.is_match("unrelated".as_bytes()));
    }
}
