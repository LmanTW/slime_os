//! The router core exam: the core writes a server and a caller what `rmw_zenohd` wrote them.
//!
//! The runs reach the test through `ZENOH_RMW_ROUTER_RUNS`, one run to a line: its name, the alias of the queryable the server
//! declared, `1` when it was declared complete and `0` when not, then for each call the call, the REQUEST the router wrote the
//! server, the server's RESPONSE and RESPONSE_FINAL, and the reply the router wrote the caller, each a message from its header
//! byte on, in hex. A run that forwards nothing has no forwarded request, response or reply: its fifth field is the bare
//! RESPONSE_FINAL the router wrote the caller. The batches the seven refusals are fed reach it through
//! `ZENOH_RMW_ROUTER_REFUSED`, one to a line: the label, the class and the bytes. The test prints one `[zenoh-exam] routerfwd ...`
//! line for each thing it did, and `scripts/lib/zenoh_rmw_router_forward_exam.py` owns what those lines must be. Every byte a
//! line carries is a byte the core wrote or was fed.

use crate::zenoh_rmw_router::{Core, Queryable, Refusal, Wrote};
use std::string::String;
use std::vec::Vec;

fn line(text: &str) {
    std::println!("[zenoh-exam] routerfwd {text}");
}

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

/// A call the router forwarded: the REQUEST it wrote the server, the server's RESPONSE and RESPONSE_FINAL, and the reply it
/// wrote the caller.
struct Forwarded {
    request: Vec<u8>,
    response: Vec<u8>,
    response_final: Vec<u8>,
    reply: Vec<u8>,
}

/// What the router wrote for one call, as the captures hold it.
struct Call {
    call: Vec<u8>,
    /// None for a call the router ended.
    forwarded: Option<Forwarded>,
    /// The RESPONSE_FINAL the router wrote the caller when it forwarded nothing.
    ended: Option<Vec<u8>>,
}

struct Run {
    name: String,
    server: String,
    caller: String,
    alias: u32,
    complete: bool,
    calls: Vec<Call>,
}

fn runs() -> Option<Vec<Run>> {
    let record = std::env::var("ZENOH_RMW_ROUTER_RUNS").ok()?;
    Some(
        record
            .lines()
            .map(|row| {
                let fields: Vec<&str> = row.split(' ').collect();
                let complete = fields[4] == "1";
                let step = if complete { 5 } else { 2 };
                let calls = fields[5..]
                    .chunks(step)
                    .map(|chunk| {
                        if complete {
                            Call {
                                call: unhex(chunk[0]),
                                forwarded: Some(Forwarded {
                                    request: unhex(chunk[1]),
                                    response: unhex(chunk[2]),
                                    response_final: unhex(chunk[3]),
                                    reply: unhex(chunk[4]),
                                }),
                                ended: None,
                            }
                        } else {
                            Call {
                                call: unhex(chunk[0]),
                                forwarded: None,
                                ended: Some(unhex(chunk[1])),
                            }
                        }
                    })
                    .collect();
                Run {
                    name: String::from(fields[0]),
                    server: String::from(fields[1]),
                    caller: String::from(fields[2]),
                    alias: fields[3].parse().expect("an alias"),
                    complete,
                    calls,
                }
            })
            .collect(),
    )
}

fn refused() -> Vec<(String, String, Vec<u8>)> {
    let record =
        std::env::var("ZENOH_RMW_ROUTER_REFUSED").expect("the checker names the refused inputs");
    record
        .lines()
        .map(|row| {
            let fields: Vec<&str> = row.split(' ').collect();
            assert_eq!(
                fields.len(),
                3,
                "a refusal is a label, a class and its bytes"
            );
            (
                String::from(fields[0]),
                String::from(fields[1]),
                unhex(fields[2]),
            )
        })
        .collect()
}

fn id_of(message: &[u8]) -> u32 {
    u32::from(message[1])
}

fn split_reply(message: &[u8]) -> (&[u8], &[u8]) {
    let at = message.len() - 4;
    (&message[..at], &message[at..])
}

#[test]
fn the_router_exam() {
    let Some(runs) = runs() else {
        return;
    };
    for run in &runs {
        line(&std::format!(
            "fed {} server={} caller={}",
            run.name,
            run.server,
            run.caller
        ));
        let mut core = Core::new();
        core.declare(Queryable {
            alias: run.alias,
            complete: run.complete,
        })
        .expect("the queryable is held");
        line(&std::format!(
            "declared {} alias={} complete={}",
            run.name,
            core.queryable().expect("held").alias,
            if core.queryable().expect("held").complete {
                "yes"
            } else {
                "no"
            }
        ));
        for (number, entry) in run.calls.iter().enumerate() {
            line(&std::format!(
                "call {} {number} caller-id={} bytes={}",
                run.name,
                id_of(&entry.call),
                hex(&entry.call)
            ));
            let mut out = [0u8; 512];
            let wrote = core
                .call(&entry.call, &mut out)
                .expect("the core takes the call");
            match (&entry.forwarded, &entry.ended) {
                (Some(sent), None) => {
                    let Forwarded {
                        request: forwarded,
                        response,
                        response_final: final_,
                        reply,
                    } = sent;
                    let Wrote::ToServer(length) = wrote else {
                        panic!("a call to a complete queryable is written to the server");
                    };
                    assert_eq!(&out[..length], &forwarded[..], "the REQUEST the core wrote");
                    line(&std::format!(
                        "forwarded {} {number} router-id={} bytes={}",
                        run.name,
                        id_of(&out[..length]),
                        hex(&out[..length])
                    ));
                    assert_eq!(core.in_flight(), Some(id_of(forwarded)));
                    line(&std::format!(
                        "answer {} {number} server-id={} response={} final={}",
                        run.name,
                        id_of(response),
                        hex(response),
                        hex(final_)
                    ));
                    let mut reply_out = [0u8; 512];
                    let wrote = core
                        .answer(response, final_, &mut reply_out)
                        .expect("the core takes the answer");
                    let Wrote::ToCaller(length) = wrote else {
                        panic!("an answer is written to the caller");
                    };
                    assert_eq!(&reply_out[..length], &reply[..], "the reply the core wrote");
                    let (replied, _) = split_reply(&reply_out[..length]);
                    line(&std::format!(
                        "replied {} {number} caller-id={} bytes={}",
                        run.name,
                        id_of(replied),
                        hex(&reply_out[..length])
                    ));
                    assert_eq!(core.in_flight(), None, "the answer ends the call");
                }
                (None, Some(ended)) => {
                    let Wrote::ToCaller(length) = wrote else {
                        panic!("a call to no complete queryable is answered to the caller");
                    };
                    assert_eq!(
                        &out[..length],
                        &ended[..],
                        "the RESPONSE_FINAL the core wrote"
                    );
                    line(&std::format!(
                        "ended {} {number} caller-id={} bytes={} flight={} server=nothing",
                        run.name,
                        id_of(&out[..length]),
                        hex(&out[..length]),
                        core.in_flight()
                            .map_or_else(|| String::from("none"), |id| std::format!("{id}"))
                    ));
                }
                _ => panic!("a call is forwarded or ended, not both"),
            }
        }
        line(&std::format!("ok {}", run.name));
    }

    {
        let mut core = Core::new();
        core.declare(Queryable {
            alias: 2,
            complete: true,
        })
        .expect("held");
        let mut out = [0u8; 512];
        let Wrote::ToServer(length) = core
            .call(&runs[0].calls[0].call, &mut out)
            .expect("the call")
        else {
            panic!("a call to a complete queryable is written to the server");
        };
        line(&std::format!(
            "aliased alias=2 bytes={}",
            hex(&out[..length])
        ));
    }

    let rows = refused();
    let run = &runs[0];
    let call = &run.calls[0];
    for (label, want, bytes) in &rows {
        let mut out = [0u8; 512];
        let mut buffer = out.len();
        let (got, core): (Refusal, Core) = match label.as_str() {
            "second-queryable" => {
                let mut core = Core::new();
                core.declare(Queryable {
                    alias: run.alias,
                    complete: true,
                })
                .expect("the first is held");
                let error = core
                    .declare(Queryable {
                        alias: bytes[0].into(),
                        complete: bytes[1] == 1,
                    })
                    .expect_err("a second queryable");
                (error, core)
            }
            "call-while-one-is-in-flight" => {
                let mut core = Core::new();
                core.declare(Queryable {
                    alias: run.alias,
                    complete: true,
                })
                .expect("held");
                core.call(&call.call, &mut out).expect("the first call");
                let error = core.call(bytes, &mut out).expect_err("a call is in flight");
                (error, core)
            }
            "answer-with-no-call" => {
                let mut core = Core::new();
                core.declare(Queryable {
                    alias: run.alias,
                    complete: true,
                })
                .expect("held");
                let (response, final_) = split_reply(bytes);
                let error = core
                    .answer(response, final_, &mut out)
                    .expect_err("no call was made");
                (error, core)
            }
            "answer-under-another-id" => {
                let mut core = Core::new();
                core.declare(Queryable {
                    alias: run.alias,
                    complete: true,
                })
                .expect("held");
                core.call(&call.call, &mut out).expect("the call");
                let (response, final_) = split_reply(bytes);
                let mut reply = [0u8; 512];
                let error = core
                    .answer(response, final_, &mut reply)
                    .expect_err("another id");
                (error, core)
            }
            "call-with-an-id-over-one-byte" | "call-with-a-scope" => {
                let mut core = Core::new();
                core.declare(Queryable {
                    alias: run.alias,
                    complete: true,
                })
                .expect("held");
                let error = core
                    .call(bytes, &mut out)
                    .expect_err("a call the core refuses");
                (error, core)
            }
            "call-into-a-buffer-too-small" => {
                let mut core = Core::new();
                core.declare(Queryable {
                    alias: run.alias,
                    complete: true,
                })
                .expect("held");
                let mut short = [0u8; 70];
                buffer = short.len();
                let error = core
                    .call(bytes, &mut short)
                    .expect_err("a buffer one byte short");
                (error, core)
            }
            other => panic!("no refusal named {other}"),
        };
        assert_eq!(got.name(), want, "{label}: refused as {}", got.name());
        line(&std::format!(
            "refused {label} {want} flight={} buffer={buffer} {}",
            core.in_flight()
                .map_or_else(|| String::from("none"), |id| std::format!("{id}")),
            hex(bytes)
        ));
    }
}

/// A call the core reads: the header, id 7, scope 0, a key of one byte, then bytes the core passes on.
fn small_call() -> Vec<u8> {
    let mut message = Vec::new();
    message.extend_from_slice(&[0xFC, 7, 0, 1, b'k']);
    message.extend_from_slice(&[0xA1, 0x0D, 0xB4, 0x02]);
    message
}

#[test]
fn an_alias_over_one_byte_is_refused_and_leaves_no_call() {
    for alias in [128, 255] {
        let mut core = Core::new();
        core.declare(Queryable {
            alias,
            complete: true,
        })
        .expect("the queryable is held");
        let mut out = [0u8; 64];
        let error = core
            .call(&small_call(), &mut out)
            .expect_err("an alias over one byte");
        assert_eq!(error, Refusal::IdTooLarge, "alias {alias}");
        assert_eq!(core.in_flight(), None, "a refused call is not in flight");
    }
}

#[test]
fn the_router_id_over_one_byte_is_refused_and_leaves_no_call() {
    let mut core = Core::new();
    core.declare(Queryable {
        alias: 1,
        complete: true,
    })
    .expect("the queryable is held");
    let mut out = [0u8; 64];
    for expected in 1..=127u32 {
        let Wrote::ToServer(length) = core
            .call(&small_call(), &mut out)
            .expect("a call under an id of one byte")
        else {
            panic!("a call to a complete queryable is written to the server");
        };
        assert_eq!(out[1], u8::try_from(expected).expect("one byte"));
        let mut response = out[..length].to_vec();
        response[0] = 0xFB;
        let final_ = [0x9A, out[1], 0x21, 0x0D];
        let mut reply = [0u8; 64];
        core.answer(&response, &final_, &mut reply)
            .expect("the answer ends the call");
    }
    let error = core
        .call(&small_call(), &mut out)
        .expect_err("the 128th id");
    assert_eq!(error, Refusal::IdTooLarge);
    assert_eq!(core.in_flight(), None, "a refused call is not in flight");
}
