//! Host tests for the link-state codec.
//!
//! `the_linkstate_exam` is fed the whole input of `scripts/lib/zenoh_linkstate_exam.py` through `ZENOH_LINKSTATE_CAPTURES`, one row
//! to a line, and prints one `[zenoh-exam] linkstate ...` line for each thing it did. It echoes every row it was fed, and each
//! verdict line repeats the bytes or fields it judged, so the judge compares what the codec saw. A line is printed after the
//! assertions of its scenario passed. Without the variable the exam does nothing.

use super::{Links, Locators, Record, decode, encode};
use crate::zenoh_profile0::Refusal;
use std::collections::BTreeMap;
use std::string::{String, ToString};
use std::vec::Vec;

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "an odd number of hex digits");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex digits"))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for byte in bytes {
        write!(out, "{byte:02x}").expect("a string takes the digits");
    }
    if out.is_empty() {
        String::from("-")
    } else {
        out
    }
}

fn line(text: &str) {
    std::println!("[zenoh-exam] linkstate {text}");
}

/// A record as the exam spells it: `psid|sn|zid|role|locators|links`, with the node it names appended by the caller.
fn record_text(record: &Record<'_>) -> String {
    let locators = match record.locators {
        None => String::from("-"),
        Some(locators) if locators.as_slice().is_empty() => String::from("~"),
        Some(locators) => locators.as_slice().join(","),
    };
    let links = if record.links.as_slice().is_empty() {
        String::from("-")
    } else {
        record
            .links
            .as_slice()
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    std::format!(
        "{}|{}|{}|{}|{}|{}",
        record.psid,
        record.sn,
        hex(record.zid.unwrap_or(&[])),
        record
            .role
            .map_or(String::from("-"), |role| role.to_string()),
        locators,
        links
    )
}

fn records_text(records: &[Record<'_>]) -> String {
    records
        .iter()
        .map(record_text)
        .collect::<Vec<_>>()
        .join(";")
}

/// One record of a row, owning the bytes and text a `Record` borrows.
struct Owned {
    psid: u64,
    sn: u64,
    zid: Option<Vec<u8>>,
    role: Option<u8>,
    locators: Option<Vec<String>>,
    links: Vec<u64>,
}

fn parse_records(text: &str) -> Vec<Owned> {
    if text == "-" {
        return Vec::new();
    }
    text.split(';')
        .map(|record| {
            let fields: Vec<&str> = record.split('|').collect();
            assert_eq!(fields.len(), 6, "a record has six fields");
            Owned {
                psid: fields[0].parse().expect("a number"),
                sn: fields[1].parse().expect("a number"),
                zid: (fields[2] != "-").then(|| unhex(fields[2])),
                role: (fields[3] != "-").then(|| fields[3].parse().expect("a role")),
                locators: match fields[4] {
                    "-" => None,
                    "~" => Some(Vec::new()),
                    list => Some(list.split(',').map(String::from).collect()),
                },
                links: if fields[5] == "-" {
                    Vec::new()
                } else {
                    fields[5]
                        .split(',')
                        .map(|link| link.parse().expect("a number"))
                        .collect()
                },
            }
        })
        .collect()
}

/// Builds the records the codec is asked to write. A locator list or a link list the codec cannot hold is refused here.
fn build(owned: &[Owned]) -> Result<Vec<Record<'_>>, Refusal> {
    owned
        .iter()
        .map(|record| {
            let locators = match &record.locators {
                None => None,
                Some(items) => {
                    let items: Vec<&str> = items.iter().map(String::as_str).collect();
                    Some(Locators::new(&items)?)
                }
            };
            Ok(Record {
                psid: record.psid,
                sn: record.sn,
                zid: record.zid.as_deref(),
                role: record.role,
                locators,
                links: Links::new(&record.links)?,
            })
        })
        .collect()
}

fn write(records: &[Record<'_>]) -> Result<Vec<u8>, Refusal> {
    let mut out = [0u8; 1024];
    let length = encode(&mut out, records)?;
    Ok(out[..length].to_vec())
}

#[derive(Default)]
struct Rows<'a> {
    nodes: BTreeMap<&'a str, Vec<(String, u8)>>,
    bodies: Vec<Vec<&'a str>>,
    hostile: Vec<Vec<&'a str>>,
    encodes: Vec<Vec<&'a str>>,
    widest: Vec<Vec<&'a str>>,
}

fn sort_rows(record: &str) -> Rows<'_> {
    let mut rows = Rows::default();
    for row in record.lines() {
        let fields: Vec<&str> = row.split(' ').collect();
        let (bucket, expected) = match fields[0] {
            "node" => {
                assert_eq!(fields.len(), 5, "a malformed node row");
                let nodes = rows.nodes.entry(fields[1]).or_default();
                assert_eq!(nodes.len(), fields[2].parse::<usize>().expect("an index"));
                assert_eq!(fields[3].len(), 32, "a printed ZID is 32 hex digits");
                nodes.push((
                    String::from(fields[3]),
                    fields[4].parse().expect("a role byte"),
                ));
                continue;
            }
            "body" => (&mut rows.bodies, 5),
            "hostile" => (&mut rows.hostile, 3),
            "encode" => (&mut rows.encodes, 3),
            "widest" => (&mut rows.widest, 3),
            other => panic!("a row kind the exam does not name: {other}"),
        };
        assert_eq!(fields.len(), expected, "a malformed {} row", fields[0]);
        bucket.push(fields);
    }
    rows
}

/// The index of the node a ZID names. The ZID goes on the wire as little-endian bytes, so the printed ZID is the bytes reversed.
fn node_of(nodes: &[(String, u8)], zid: Option<&[u8]>) -> Option<usize> {
    let zid = zid?;
    let printed: String = zid
        .iter()
        .rev()
        .map(|byte| std::format!("{byte:02x}"))
        .collect();
    let printed = std::format!("{printed:0>32}");
    let found: Vec<usize> = nodes
        .iter()
        .enumerate()
        .filter(|(_, (node, _))| *node == printed)
        .map(|(index, _)| index)
        .collect();
    assert_eq!(
        found.len(),
        1,
        "a ZID that is no node, or one that names two"
    );
    Some(found[0])
}

fn captured_bodies(rows: &Rows<'_>) {
    for row in &rows.bodies {
        let (scenario, index, link, data) = (row[1], row[2], row[3], unhex(row[4]));
        let nodes = &rows.nodes[scenario];
        let Ok(body) = decode(&data) else {
            panic!("{scenario} body {index}: the stock body is refused");
        };
        let mut named = Vec::new();
        for record in body.records() {
            let node = node_of(nodes, record.zid);
            if let (Some(node), Some(role)) = (node, record.role) {
                assert_eq!(
                    nodes[node].1, role,
                    "{scenario} body {index}: the role differs from the node"
                );
            }
            named.push(std::format!(
                "{}@{}",
                record_text(record),
                node.map_or(String::from("-"), |node| node.to_string())
            ));
        }
        let written = write(body.records()).expect("the stock records are written");
        assert_eq!(
            written, data,
            "{scenario} body {index}: written bytes differ from the stock body"
        );
        line(&std::format!(
            "body {scenario} {index} {link} {} {}",
            row[4],
            named.join(";")
        ));
        line(&std::format!(
            "body-encoded {scenario} {index} {}",
            hex(&written)
        ));
    }
}

fn the_widest_bodies(rows: &Rows<'_>) {
    for row in &rows.widest {
        let (label, text) = (row[1], row[2]);
        let owned = parse_records(text);
        let records = build(&owned).expect("the widest body is built");
        let data = write(&records).expect("the widest body is written");
        let body = decode(&data).expect("the widest body is read back");
        assert_eq!(
            body.records(),
            &records[..],
            "{label}: not read back as written"
        );
        line(&std::format!(
            "widest {label} {text} {} {}",
            hex(&data),
            records_text(body.records())
        ));
    }
}

fn hostile_bodies(rows: &Rows<'_>) {
    for row in &rows.hostile {
        let (label, data) = (row[1], unhex(row[2]));
        let Err(refusal) = decode(&data) else {
            panic!("{label}: the codec accepted a hostile body");
        };
        line(&std::format!(
            "refused body {label} {} {}",
            row[2],
            refusal.name()
        ));
    }
}

fn inputs_the_encoder_refuses(rows: &Rows<'_>) {
    for row in &rows.encodes {
        let (label, text) = (row[1], row[2]);
        let owned = parse_records(text);
        let refusal = match build(&owned) {
            Err(refusal) => refusal,
            Ok(records) => match write(&records) {
                Err(refusal) => refusal,
                Ok(_) => panic!("{label}: the encoder wrote a body it must refuse"),
            },
        };
        line(&std::format!(
            "refused encode {label} {text} {}",
            refusal.name()
        ));
    }
}

#[test]
fn the_linkstate_exam() {
    let Ok(record) = std::env::var("ZENOH_LINKSTATE_CAPTURES") else {
        return;
    };
    assert!(!record.is_empty(), "the checker handed over no row");
    for row in record.lines() {
        line(&std::format!("fed {row}"));
    }
    let rows = sort_rows(&record);
    captured_bodies(&rows);
    the_widest_bodies(&rows);
    hostile_bodies(&rows);
    inputs_the_encoder_refuses(&rows);
}

#[test]
fn a_record_with_no_zid_names_no_node() {
    let data = unhex("010600030201137463702f3132372e302e302e313a31373735310101");
    let body = decode(&data).expect("a record with locators and no ZID");
    let [record] = body.records() else {
        panic!("one record");
    };
    assert!(record.zid.is_none() && record.role == Some(2));
}

#[test]
fn an_empty_locator_list_differs_from_no_list() {
    let data = unhex("0100000000");
    let none = Record {
        locators: None,
        ..decode(&data).expect("a bare record").records()[0]
    };
    let empty = Record {
        locators: Some(Locators::EMPTY),
        ..none
    };
    assert_ne!(
        write(&[none]).expect("written"),
        write(&[empty]).expect("written")
    );
}
