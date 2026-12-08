//! Host tests for the scouting codec.
//!
//! `the_scouting_exam` is fed the whole input of `scripts/lib/zenoh_scouting_exam.py` through `ZENOH_SCOUTING_CAPTURES`, one row to
//! a line, and prints one `[zenoh-exam] scouting ...` line for each thing it did. It echoes every row it was fed, and each verdict
//! line repeats the bytes or fields it judged, so the judge compares what the codec saw. A line is printed after the assertions
//! of its scenario passed. Without the variable the exam does nothing.

use super::{
    MAX_LOCATOR_BYTES, MAX_LOCATORS, Message, VERSION, answers, decode, encode_hello, encode_scout,
};
use crate::zenoh_profile0::Refusal;
use std::string::String;
use std::vec::Vec;

const ROUTER: u8 = 0;
const PEER: u8 = 1;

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
    std::println!("[zenoh-exam] scouting {text}");
}

fn text_locators(field: &str) -> Vec<&str> {
    if field == "-" {
        Vec::new()
    } else {
        field.split(',').collect()
    }
}

fn joined(locators: &[&str]) -> String {
    if locators.is_empty() {
        String::from("-")
    } else {
        locators.join(",")
    }
}

/// A decoded message as the exam spells it. The version is not a field of the message: the decoder refuses any other.
fn describe(message: &Message<'_>) -> String {
    match message {
        Message::Scout { what, zid } => std::format!(
            "scout version={VERSION} what={what} zid={}",
            hex(zid.unwrap_or(&[]))
        ),
        Message::Hello {
            whatami,
            zid,
            locators,
        } => std::format!(
            "hello version={VERSION} whatami={whatami} zid={} locators={}",
            hex(zid),
            joined(locators.as_slice())
        ),
    }
}

/// Writes a message from the fields of a row.
fn encode_fields(
    kind: &str,
    number: u8,
    zid: &[u8],
    locators: &[&str],
) -> Result<Vec<u8>, Refusal> {
    let mut out = [0u8; 1024];
    let length = match kind {
        "scout" => encode_scout(&mut out, number, Some(zid))?,
        "hello" => encode_hello(&mut out, number, zid, locators)?,
        other => panic!("a message kind the exam does not name: {other}"),
    };
    Ok(out[..length].to_vec())
}

fn number(field: &str) -> u8 {
    field.parse::<u8>().expect("a number")
}

#[derive(Default)]
struct Rows<'a> {
    scouts: Vec<Vec<&'a str>>,
    hellos: Vec<Vec<&'a str>>,
    inputs: Vec<Vec<&'a str>>,
    matches: Vec<Vec<&'a str>>,
    widest: Vec<Vec<&'a str>>,
    encodes: Vec<Vec<&'a str>>,
    hostile: Vec<Vec<&'a str>>,
}

fn sort_rows(record: &str) -> Rows<'_> {
    let mut rows = Rows::default();
    for row in record.lines() {
        let fields: Vec<&str> = row.split(' ').collect();
        let (bucket, expected) = match fields[0] {
            "scout" => (&mut rows.scouts, 4),
            "hello" => (&mut rows.hellos, 5),
            "input" => (&mut rows.inputs, 4),
            "match" => (&mut rows.matches, 3),
            "widest" => (&mut rows.widest, 5),
            "encode" => (&mut rows.encodes, 6),
            "hostile" => (&mut rows.hostile, 3),
            other => panic!("a row kind the exam does not name: {other}"),
        };
        assert_eq!(fields.len(), expected, "a malformed {} row", fields[0]);
        bucket.push(fields);
    }
    rows
}

fn stock_scouts(rows: &Rows<'_>) {
    for row in &rows.scouts {
        let (name, data, what) = (row[1], unhex(row[2]), number(row[3]));
        let Ok(message) = decode(&data) else {
            panic!("{name}: the stock SCOUT is refused");
        };
        assert_eq!(message, Message::Scout { what, zid: None }, "{name}");
        let mut out = [0u8; 16];
        let length = encode_scout(&mut out, what, None).expect("the SCOUT is written");
        assert_eq!(
            &out[..length],
            &data[..],
            "{name}: written bytes differ from the stock SCOUT"
        );
        line(&std::format!(
            "scout {name} {} {}",
            row[2],
            describe(&message)
        ));
        line(&std::format!(
            "scout-encoded {name} {}",
            hex(&out[..length])
        ));
    }
}

fn stock_hellos(rows: &Rows<'_>) {
    for row in &rows.hellos {
        let (name, printed, data) = (row[1], unhex(row[2]), unhex(row[3]));
        let locators = text_locators(row[4]);
        let Ok(message) = decode(&data) else {
            panic!("{name}: the stock HELLO is refused");
        };
        let Message::Hello {
            whatami,
            zid,
            locators: read,
        } = message
        else {
            panic!("{name}: not a HELLO");
        };
        let reversed: Vec<u8> = printed.iter().rev().copied().collect();
        assert_eq!(
            zid,
            &reversed[..],
            "{name}: the ZID is not the printed ZID reversed"
        );
        assert_eq!(whatami, PEER, "{name}: not a peer");
        assert_eq!(read.as_slice(), &locators[..], "{name}: locators differ");
        let mut out = [0u8; 256];
        let length =
            encode_hello(&mut out, whatami, zid, read.as_slice()).expect("the HELLO is written");
        assert_eq!(
            &out[..length],
            &data[..],
            "{name}: written bytes differ from the stock HELLO"
        );
        line(&std::format!(
            "hello {name} {} {}",
            row[3],
            describe(&message)
        ));
        line(&std::format!(
            "hello-encoded {name} {}",
            hex(&out[..length])
        ));
    }
}

fn inputs_sent_to_a_stock_peer(rows: &Rows<'_>) {
    for row in &rows.inputs {
        let (name, data, stock) = (row[1], unhex(row[2]), row[3]);
        assert!(
            stock == "answered" || stock == "silent",
            "{name}: a reply the exam does not name"
        );
        match decode(&data) {
            Err(refusal) => line(&std::format!(
                "refused input {name} {} {} stock={stock}",
                hex(&data),
                refusal.name()
            )),
            Ok(message) => {
                match message {
                    Message::Scout { what, .. } => assert_eq!(
                        answers(what, PEER),
                        stock == "answered",
                        "{name}: the role bit and the stock peer disagree"
                    ),
                    Message::Hello { .. } => {
                        assert_eq!(stock, "silent", "{name}: the stock peer answered a HELLO");
                    }
                }
                line(&std::format!(
                    "input {name} {} {} stock={stock}",
                    row[2],
                    describe(&message)
                ));
            }
        }
    }
}

fn the_values_of_what(rows: &Rows<'_>) {
    for row in &rows.matches {
        let (what, stock) = (number(row[1]), row[2]);
        let mut out = [0u8; 16];
        let length = encode_scout(&mut out, what, None).expect("a SCOUT for each value of what");
        let Ok(Message::Scout { what: read, .. }) = decode(&out[..length]) else {
            panic!("what {what}: the SCOUT is not read back");
        };
        assert_eq!(read, what);
        let peer_answers = answers(read, PEER);
        assert_eq!(
            peer_answers,
            stock == "answered",
            "what {what}: the role bit and the stock peer disagree"
        );
        line(&std::format!(
            "answers what={what} peer={} stock={stock}",
            if peer_answers { "answers" } else { "silent" }
        ));
    }
}

fn the_widest_messages(rows: &Rows<'_>) {
    for row in &rows.widest {
        let (kind, value, zid_field, locator_field) = (row[1], number(row[2]), row[3], row[4]);
        let (zid, locators) = (unhex(zid_field), text_locators(locator_field));
        let data =
            encode_fields(kind, value, &zid, &locators).expect("the widest message is written");
        let message = decode(&data).expect("the widest message is read back");
        match message {
            Message::Scout { what, zid: read } => {
                assert_eq!((what, read), (value, Some(&zid[..])));
            }
            Message::Hello {
                whatami,
                zid: read,
                locators: listed,
            } => {
                assert_eq!((whatami, read), (value, &zid[..]));
                assert_eq!(listed.as_slice(), &locators[..]);
                assert_eq!(locators.len(), MAX_LOCATORS);
                assert!(locators.iter().all(|item| item.len() == MAX_LOCATOR_BYTES));
            }
        }
        line(&std::format!(
            "widest {kind} {value} {zid_field} {locator_field} {} {}",
            hex(&data),
            describe(&message)
        ));
    }
}

fn hostile_hellos(rows: &Rows<'_>) {
    for row in &rows.hostile {
        let (label, data) = (row[1], unhex(row[2]));
        let Err(refusal) = decode(&data) else {
            panic!("{label}: the codec accepted a hostile HELLO");
        };
        line(&std::format!(
            "refused hello {label} {} {}",
            row[2],
            refusal.name()
        ));
    }
}

fn inputs_the_encoder_refuses(rows: &Rows<'_>) {
    for row in &rows.encodes {
        let (label, kind, value) = (row[1], row[2], number(row[3]));
        let (zid, locators) = (unhex(row[4]), text_locators(row[5]));
        let Err(refusal) = encode_fields(kind, value, &zid, &locators) else {
            panic!("{label}: the encoder wrote a message it must refuse");
        };
        line(&std::format!(
            "refused encode {label} {kind} {value} {} {} {}",
            row[4],
            row[5],
            refusal.name()
        ));
    }
}

#[test]
fn the_scouting_exam() {
    let Ok(record) = std::env::var("ZENOH_SCOUTING_CAPTURES") else {
        return;
    };
    assert!(!record.is_empty(), "the checker handed over no row");
    for row in record.lines() {
        line(&std::format!("fed {row}"));
    }
    let rows = sort_rows(&record);
    stock_scouts(&rows);
    stock_hellos(&rows);
    inputs_sent_to_a_stock_peer(&rows);
    the_values_of_what(&rows);
    the_widest_messages(&rows);
    hostile_hellos(&rows);
    inputs_the_encoder_refuses(&rows);
}

#[test]
fn a_hello_with_no_locators_has_no_locator_flag() {
    let mut out = [0u8; 64];
    let length = encode_hello(&mut out, PEER, &[0xAA], &[]).expect("a HELLO");
    assert_eq!(&out[..length], &[0x02, 9, 0x01, 0xAA]);
}

#[test]
fn a_scout_for_nobody_is_answered_by_nobody() {
    let Ok(Message::Scout { what, .. }) = decode(&[0x01, 9, 0x00]) else {
        panic!("a SCOUT for nobody is decoded");
    };
    assert!(!answers(what, ROUTER) && !answers(what, PEER) && !answers(what, 2));
}

#[test]
fn a_role_the_hello_cannot_name_answers_no_scout() {
    assert!(!answers(7, 3));
    assert!(!answers(7, 200));
}

#[test]
fn a_locator_count_over_32_bits_is_over_the_bound() {
    // A canonical 5-byte LEB128 of 2^35 - 1: no locator list is that long.
    let datagram = unhex("220901aaffffffff7f");
    assert_eq!(decode(&datagram), Err(Refusal::OverBound));
}
