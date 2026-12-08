//! Shared fan-out state: per-topic sequence numbers and delivery to subscribers.
//!
//! Nothing is persisted. A publish atomically increments the topic counter and
//! hands the encoded message to every client currently subscribed to that topic.
//! A client only ever receives messages with `n > L` where `L` was the topic's
//! highest number reported at the moment it subscribed, so no history is needed.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};

use tokio::io::OwnedWriteHalf;

/// A queued outgoing frame shared across all subscribers of one message.
pub struct Outgoing {
    pub n: u64,
    pub bytes: Arc<[u8]>,
}

pub struct Client {
    pub subs: HashSet<String>,
    pub queue: VecDeque<Outgoing>,
    pub queued_bytes: u64,
    pub queued_msgs: u64,
    pub writer: Arc<Mutex<OwnedWriteHalf>>,
    pub closed: bool,
}

pub struct State {
    topics: HashMap<String, u64>,
    topic_clients: HashMap<String, HashSet<u64>>,
    clients: HashMap<u64, Client>,
    next_id: u64,
    dropped: u64,
}

impl Default for State {
    fn default() -> Self {
        Self::new()
    }
}

impl State {
    pub fn new() -> Self {
        State {
            topics: HashMap::new(),
            topic_clients: HashMap::new(),
            clients: HashMap::new(),
            next_id: 1,
            dropped: 0,
        }
    }

    /// Borrow of all accepted clients (used by shutdown / introspection).
    pub fn clients(&self) -> &HashMap<u64, Client> {
        &self.clients
    }

    /// Register a newly accepted client, giving it an id and a writer handle.
    pub fn register(&mut self, writer: Arc<Mutex<OwnedWriteHalf>>) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.clients.insert(
            id,
            Client {
                subs: HashSet::new(),
                queue: VecDeque::new(),
                queued_bytes: 0,
                queued_msgs: 0,
                writer,
                closed: false,
            },
        );
        id
    }

    /// Subscribe `id` to `topic`. Returns the topic's current highest number.
    pub fn add_sub(&mut self, id: u64, topic: &str) -> u64 {
        let last = *self.topics.entry(topic.to_string()).or_insert(0);
        self.topic_clients
            .entry(topic.to_string())
            .or_default()
            .insert(id);
        if let Some(c) = self.clients.get_mut(&id) {
            c.subs.insert(topic.to_string());
        }
        last
    }

    /// Unsubscribe `id` from `topic`.
    pub fn remove_sub(&mut self, id: u64, topic: &str) {
        if let Some(ids) = self.topic_clients.get_mut(topic) {
            ids.remove(&id);
            if ids.is_empty() {
                self.topic_clients.remove(topic);
            }
        }
        if let Some(c) = self.clients.get_mut(&id) {
            c.subs.remove(topic);
        }
    }

    /// Publish a message, numbering it for `topic` and delivering to subscribers.
    pub fn publish(&mut self, topic: &str, data: &str) -> u64 {
        let n = {
            let e = self.topics.entry(topic.to_string()).or_insert(0);
            *e += 1;
            *e
        };
        let frame = encode_message(topic, n, data);
        let ids: Vec<u64> = self
            .topic_clients
            .get(topic)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default();
        for id in ids {
            if let Some(c) = self.clients.get_mut(&id) {
                c.queued_bytes += data.len() as u64;
                c.queued_msgs += 1;
                c.queue.push_back(Outgoing {
                    n,
                    bytes: frame.clone(),
                });
            }
        }
        n
    }

    pub fn stats(&self) -> (usize, u64) {
        (self.clients.len(), self.dropped)
    }

    pub fn mark_dropped(&mut self) {
        self.dropped += 1;
    }

    pub fn remove_client(&mut self, id: u64) {
        self.clients.remove(&id);
    }
}
