//! Run the Rust network application decoder over an object on disk and print what it read.
//!
//! The builder in `scripts/build/generation_resources.py` is the only producer of this object, and the decoder reads bytes linked into
//! the network service, so no host gate could hand the decoder a chosen object. This example is that seam. It prints the verdict by
//! name, and for each row the holder, the admitted-peer kind and the identities the row names, so a gate that forged a violation can
//! assert the decoder named the specific reason, and a gate that built a row can assert the decoder read back what was written.

use boot_contracts::network_application::NetworkApplications;

fn short(identity: &[u8; 32]) -> String {
    identity[..4]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn main() -> Result<(), String> {
    let mut arguments = std::env::args().skip(1);
    let path = arguments.next().ok_or("missing object path")?;
    if arguments.next().is_some() {
        return Err("too many arguments".into());
    }
    let bytes = std::fs::read(&path).map_err(|error| format!("{path}: {error}"))?;
    match NetworkApplications::decode(&bytes) {
        Ok(table) => {
            println!("admitted rows={}", table.application_count());
            for index in 0..table.application_count() {
                let row = table.application(index).ok_or("row vanished")?;
                println!(
                    "row holder={} kind={} first={} second={} sockets={}",
                    short(&row.holder_identity),
                    row.peer_kind,
                    short(&row.allowed_peer_identity),
                    short(&row.second_peer_identity),
                    row.accepted_socket_limit
                );
            }
        }
        Err(error) => println!("refused {error:?}"),
    }
    Ok(())
}
