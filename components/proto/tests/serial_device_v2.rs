use slime_proto::serial_device_v2::{
    FORMAT_VERSION, MAX_PAYLOAD, MAX_READ, OFF_REPLY_DATA, OP_READ, OP_WRITE, REPLY_LEN,
    REQUEST_LEN, SERIAL_MAGIC, STATUS_BAD_LENGTH, STATUS_BAD_OP, STATUS_DEVICE_ERROR,
    STATUS_MALFORMED, STATUS_NO_DEVICE, STATUS_OK, STATUS_TIMEOUT, WireSerialReply,
    WireSerialRequest,
};
use slime_proto::{valid_serial_v2_reply, valid_serial_v2_request};

fn request(op: u8, length: u16, payload: &[u8]) -> WireSerialRequest {
    let mut bytes = [0u8; MAX_PAYLOAD];
    bytes[..payload.len()].copy_from_slice(payload);
    WireSerialRequest {
        magic: SERIAL_MAGIC,
        version: FORMAT_VERSION,
        op,
        flags: 0,
        length,
        reserved: [0; 2],
        payload: bytes,
    }
}

fn write_request(bytes: &[u8]) -> WireSerialRequest {
    request(OP_WRITE, bytes.len() as u16, bytes)
}

fn read_request(length: u16) -> WireSerialRequest {
    request(OP_READ, length, &[])
}

fn reply(status: i32, data: &[u8]) -> WireSerialReply {
    let mut bytes = [0u8; MAX_READ];
    bytes[..data.len()].copy_from_slice(data);
    WireSerialReply {
        magic: SERIAL_MAGIC,
        version: FORMAT_VERSION,
        count: data.len() as u16,
        status,
        detail: 0,
        data: bytes,
    }
}

#[test]
fn the_version_is_two_and_both_messages_are_one_kernel_message() {
    assert_eq!(FORMAT_VERSION, 2);
    assert_eq!(REQUEST_LEN, 64);
    assert_eq!(REPLY_LEN, 64);
    assert_eq!(REPLY_LEN - MAX_READ, OFF_REPLY_DATA);
}

#[test]
fn request_and_reply_round_trip_byte_identically() {
    let write = write_request(b"slime");
    let bytes = write.encode();
    assert_eq!(&bytes[..4], b"SRDV");
    assert_eq!(WireSerialRequest::decode(&bytes), Some(write));
    assert_eq!(
        WireSerialRequest::decode(&bytes).expect("request").encode(),
        bytes
    );

    let answer = reply(STATUS_OK, &[1, 2, 3]);
    let bytes = answer.encode();
    assert_eq!(bytes.len(), REPLY_LEN);
    assert_eq!(WireSerialReply::decode(&bytes), Some(answer));
    assert_eq!(
        WireSerialReply::decode(&bytes).expect("reply").encode(),
        bytes
    );
    assert_eq!(&bytes[OFF_REPLY_DATA..OFF_REPLY_DATA + 3], &[1, 2, 3]);
}

#[test]
fn short_buffers_decode_to_none() {
    assert_eq!(
        WireSerialRequest::decode(&write_request(b"x").encode()[..REQUEST_LEN - 1]),
        None
    );
    assert_eq!(
        WireSerialReply::decode(&reply(STATUS_OK, &[]).encode()[..REPLY_LEN - 1]),
        None
    );
}

#[test]
fn a_write_takes_one_to_the_payload_bound_and_no_other_length() {
    assert!(valid_serial_v2_request(&write_request(&[0xA5])));
    assert!(valid_serial_v2_request(&write_request(
        &[0xA5; MAX_PAYLOAD]
    )));
    assert!(valid_serial_v2_request(&write_request(&[0, 0, 0])));
    assert!(!valid_serial_v2_request(&request(OP_WRITE, 0, &[])));
    assert!(!valid_serial_v2_request(&request(
        OP_WRITE,
        MAX_PAYLOAD as u16 + 1,
        &[0xA5; MAX_PAYLOAD]
    )));
}

#[test]
fn a_read_takes_one_to_the_read_bound_and_no_other_length() {
    assert!(valid_serial_v2_request(&read_request(1)));
    assert!(valid_serial_v2_request(&read_request(MAX_READ as u16)));
    assert!(!valid_serial_v2_request(&read_request(0)));
    assert!(!valid_serial_v2_request(&read_request(MAX_READ as u16 + 1)));
    assert!(!valid_serial_v2_request(&read_request(MAX_PAYLOAD as u16)));
}

#[test]
fn a_read_carries_no_payload() {
    assert!(!valid_serial_v2_request(&request(OP_READ, 4, &[1])));
}

#[test]
fn bad_identity_operation_and_flags_are_rejected() {
    let base = write_request(b"ok");
    for refused in [
        WireSerialRequest { magic: 0, ..base },
        WireSerialRequest { version: 1, ..base },
        WireSerialRequest {
            version: FORMAT_VERSION + 1,
            ..base
        },
        WireSerialRequest { op: 0, ..base },
        WireSerialRequest {
            op: OP_READ + 1,
            ..base
        },
        WireSerialRequest { flags: 1, ..base },
    ] {
        assert!(!valid_serial_v2_request(&refused));
    }
}

#[test]
fn dirty_reserved_and_unused_payload_are_rejected() {
    let mut reserved = write_request(b"ok");
    reserved.reserved[1] = 1;
    assert!(!valid_serial_v2_request(&reserved));
    let mut trailing = write_request(b"ok");
    trailing.payload[2] = 1;
    assert!(!valid_serial_v2_request(&trailing));
}

#[test]
fn every_status_is_distinct_and_only_named_statuses_are_admitted() {
    let statuses = [
        STATUS_OK,
        STATUS_BAD_LENGTH,
        STATUS_BAD_OP,
        STATUS_NO_DEVICE,
        STATUS_DEVICE_ERROR,
        STATUS_TIMEOUT,
        STATUS_MALFORMED,
    ];
    for (index, status) in statuses.iter().enumerate() {
        assert!(valid_serial_v2_reply(&reply(*status, &[])));
        assert!(statuses[index + 1..].iter().all(|other| other != status));
        assert!(*status == STATUS_OK || *status < 0);
    }
    assert!(!valid_serial_v2_reply(&reply(1, &[])));
    assert!(!valid_serial_v2_reply(&reply(STATUS_MALFORMED - 1, &[])));
    assert!(!valid_serial_v2_reply(&WireSerialReply {
        magic: 0,
        ..reply(STATUS_OK, &[])
    }));
    assert!(!valid_serial_v2_reply(&WireSerialReply {
        version: 1,
        ..reply(STATUS_OK, &[])
    }));
}

#[test]
fn an_empty_read_is_ok_with_no_data() {
    assert!(valid_serial_v2_reply(&reply(STATUS_OK, &[])));
}

#[test]
fn a_count_stays_within_the_data_area_and_data_past_it_is_zero() {
    assert!(valid_serial_v2_reply(&reply(STATUS_OK, &[7; MAX_READ])));
    let mut over = reply(STATUS_OK, &[]);
    over.count = MAX_PAYLOAD as u16 + 1;
    assert!(!valid_serial_v2_reply(&over));
    // A count above the read bound can only be a write's, and a write's reply carries no data.
    let mut write_with_data = reply(STATUS_OK, &[7; MAX_READ]);
    write_with_data.count = MAX_READ as u16 + 1;
    assert!(!valid_serial_v2_reply(&write_with_data));
    let mut dirty = reply(STATUS_OK, &[7, 7]);
    dirty.data[2] = 1;
    assert!(!valid_serial_v2_reply(&dirty));
}

#[test]
fn a_refused_call_moves_no_bytes_and_a_timeout_may_move_a_prefix() {
    for status in [
        STATUS_BAD_LENGTH,
        STATUS_BAD_OP,
        STATUS_NO_DEVICE,
        STATUS_DEVICE_ERROR,
        STATUS_MALFORMED,
    ] {
        assert!(valid_serial_v2_reply(&reply(status, &[])));
        assert!(!valid_serial_v2_reply(&reply(status, &[1])));
    }
    assert!(valid_serial_v2_reply(&reply(STATUS_TIMEOUT, &[1, 2])));
}

#[test]
fn the_reply_to_a_full_write_reports_every_byte_and_carries_no_data() {
    let mut full = reply(STATUS_OK, &[]);
    full.count = MAX_PAYLOAD as u16;
    assert!(valid_serial_v2_reply(&full));
}
