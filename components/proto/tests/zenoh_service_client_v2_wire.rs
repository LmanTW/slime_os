//! The wire records of `contracts/zenoh-service-client/v2`, encoded and decoded.
//!
//! The test prints one `[zenoh-exam] clientv2wire ...` line for each thing it did. The judge in
//! `scripts/lib/zenoh_client_v2_wire_exam.py` writes the same bytes with Python's `struct` from the schema's layout, and
//! requires these lines to equal them. The values below are the judge's: every field holds a distinct nonzero pattern.

use slime_proto::zenoh_service_client_v2_wire::{
    COMPLETION_LEN, LOAN_LEN, REQUEST_LEN, SAMPLE_HEADER_LEN, WireSampleHeaderV2,
    WireServiceCompletionV2, WireServiceLoanV2, WireServiceRequestV2,
};

const MAGIC: u32 = 0x4356_535a;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn line(text: &str) {
    println!("[zenoh-exam] clientv2wire {text}");
}

fn bytes(from: u8, count: usize) -> Vec<u8> {
    (0..count)
        .map(|index| from.wrapping_add(index as u8))
        .collect()
}

#[test]
fn every_v2_record_encodes_to_the_layout_and_decodes_back() {
    let request = WireServiceRequestV2 {
        magic: MAGIC,
        version: 2,
        op: 5,
        flags: 0x40,
        row: 0x0201,
        chunk: 0x0403,
        sequence: -2,
        total: 0x8a0b_0c0d,
        reserved: bytes(0xb0, 8).try_into().unwrap(),
    };
    let completion = WireServiceCompletionV2 {
        magic: MAGIC,
        version: 2,
        op: 4,
        item: 1,
        status: -4,
        row: 0x0102,
        chunk: 0x0304,
        length: 0x1234,
        flags: 3,
    };
    let header = WireSampleHeaderV2 {
        sequence: 0x1112_1314_1516_1718,
        timestamp: -1000,
    };
    let loan = WireServiceLoanV2 {
        magic: MAGIC,
        version: 2,
        role: 1,
        reserved0: [0xd1],
        buffer: 0x2122_2324_2526_2728,
        lease: 0x3132_3334_3536_3738,
        length: 4096,
        reserved: bytes(0xe0, 32).try_into().unwrap(),
    };

    let encoded: [(&str, Vec<u8>); 4] = [
        ("request", request.encode().to_vec()),
        ("completion", completion.encode().to_vec()),
        ("header", header.encode().to_vec()),
        ("loan", loan.encode().to_vec()),
    ];
    for (name, bytes) in &encoded {
        line(&format!("size {name} {}", bytes.len()));
    }
    for (name, bytes) in &encoded {
        line(&format!("encode {name} {}", hex(bytes)));
    }
    assert_eq!(
        [
            encoded[0].1.len(),
            encoded[1].1.len(),
            encoded[2].1.len(),
            encoded[3].1.len()
        ],
        [REQUEST_LEN, COMPLETION_LEN, SAMPLE_HEADER_LEN, LOAN_LEN]
    );

    assert_eq!(WireServiceRequestV2::decode(&encoded[0].1), Some(request));
    line("roundtrip request ok");
    assert_eq!(
        WireServiceCompletionV2::decode(&encoded[1].1),
        Some(completion)
    );
    line("roundtrip completion ok");
    assert_eq!(WireSampleHeaderV2::decode(&encoded[2].1), Some(header));
    line("roundtrip header ok");
    assert_eq!(WireServiceLoanV2::decode(&encoded[3].1), Some(loan));
    line("roundtrip loan ok");

    // A buffer one byte short is refused, and a longer one is read from its start.
    assert!(WireServiceRequestV2::decode(&encoded[0].1[..REQUEST_LEN - 1]).is_none());
    line("short request refused");
    assert!(WireServiceCompletionV2::decode(&encoded[1].1[..COMPLETION_LEN - 1]).is_none());
    line("short completion refused");
    assert!(WireSampleHeaderV2::decode(&encoded[2].1[..SAMPLE_HEADER_LEN - 1]).is_none());
    line("short header refused");
    assert!(WireServiceLoanV2::decode(&encoded[3].1[..LOAN_LEN - 1]).is_none());
    line("short loan refused");
    let mut longer = encoded[0].1.clone();
    longer.push(0xff);
    assert_eq!(WireServiceRequestV2::decode(&longer), Some(request));

    line("ok every-v2-record-encodes-to-the-layout-and-decodes-back");
}
