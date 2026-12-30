//! The publisher-subscription match of the rmw graph.
//!
//! `check-zenoh-profile0.py --slice rmw-graph-match` hands the operations over in `ZENOH_RMW_GRAPH_MATCH_OPS`, one to a
//! line: `<scenario> <op> <label> <token>`, or `compat check <label> <first QoS> <second QoS>`. The test performs each and
//! prints one `[zenoh-exam] graphmatch ...` line for it. The checker builds the same lines from its own reference.

use super::{Compatibility, Entity, Graph, parse_qos, qos_compatibility};

const CAPACITY: usize = 16;
const DOMAIN: u64 = 0;

fn line(text: &str) {
    std::println!("[zenoh-exam] graphmatch {text}");
}

fn compatibility_name(value: Compatibility) -> &'static str {
    match value {
        Compatibility::Ok => "ok",
        Compatibility::Warning => "warning",
        Compatibility::Error => "error",
    }
}

fn entity(key: &str) -> Entity {
    Entity::parse(key, DOMAIN)
        .expect("a token the exam hands over is read")
        .expect("a token the exam hands over is inside the admin space")
}

#[test]
fn the_graph_match_exam() {
    // Another slice that runs every `zenoh_rmw_graph::` test hands nothing over, and this test has nothing to do.
    let Ok(operations) = std::env::var("ZENOH_RMW_GRAPH_MATCH_OPS") else {
        return;
    };
    let mut graph = Graph::<CAPACITY>::new(DOMAIN);
    let mut scenario = std::string::String::new();
    for row in operations.lines() {
        let fields: std::vec::Vec<&str> = row.split(' ').collect();
        let [name, operation, label, first, rest @ ..] = fields.as_slice() else {
            panic!("a short operation: {row}");
        };
        if *name != scenario {
            if !scenario.is_empty() && scenario != "compat" {
                line(&std::format!("ok {scenario}"));
            }
            graph.clear();
            scenario = (*name).into();
        }
        match *operation {
            "declare" => {
                graph.declare(first).expect("the graph takes the token");
                line(&std::format!("declare {name} {label} held={}", graph.len()));
            }
            "withdraw" => {
                graph
                    .withdraw(first)
                    .expect("the graph takes the withdrawal");
                line(&std::format!(
                    "withdraw {name} {label} held={}",
                    graph.len()
                ));
            }
            "ask-subs" => {
                let asked = graph.matched_subscriptions(&entity(first));
                line(&std::format!("subs {name} {label} {asked}"));
            }
            "ask-pubs" => {
                let asked = graph.matched_publishers(&entity(first));
                line(&std::format!("pubs {name} {label} {asked}"));
            }
            "check" => {
                let [second] = rest else {
                    panic!("a check names two QoS: {row}");
                };
                let first = parse_qos(first).expect("the first QoS is read");
                let second = parse_qos(second).expect("the second QoS is read");
                line(&std::format!(
                    "compat {label} {}",
                    compatibility_name(qos_compatibility(&first, &second))
                ));
            }
            other => panic!("an operation the exam does not hand over: {other}"),
        }
    }
    if !scenario.is_empty() && scenario != "compat" {
        line(&std::format!("ok {scenario}"));
    }
}
