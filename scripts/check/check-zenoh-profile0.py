#!/usr/bin/env python3

"""Zenoh Profile 0 host gate for R0: encoder, session, CDR, transport and composition.

Each Rust slice prints one `[zenoh-exam] ...` line per case it judges:

  encode  ok <name> <hex>               a batch the encoder produced
  encode  refused <control>             an input the encoder refused
  session ok <scenario>                 a scenario the session machine completed
  session refused <control>             an input the session machine refused
  cdr     ok <sequence> <value> <hex>   a sample the CDR codec produced
  cdr     refused <control>             an input the CDR decoder refused
  link    ok <scenario>                 a transport-runtime scenario over a scripted byte link
  link    refused <control>             a link input the runtime refused

This checker owns the expectation, never the tests: it counts the lines it reads
and compares each against bytes from an independent source. The decoder corpus's
accepted batches were produced by the upstream eclipse-zenoh 1.0.0 encoder, and
`scripts/lib/zenoh_wire.py` re-derives every one from its summary before it is
trusted; the CDR samples are recomputed from the demo fixture's field values.
`--controls-only` proves, without Rust, that each judge refuses missing, extra,
duplicated, reordered and corrupted evidence.

`--slice xcheck` runs `verification/zenoh-xcheck`, which drives this repository's codec
and session against the real eclipse-zenoh 1.0.0 crates (`zenoh-codec`,
`zenoh-protocol`, `zenoh-buffers`), and judges the `[zenoh-xcheck] ...` lines it
prints. The expectation is pinned here, never read from the harness: the 17 corpus
batches as upstream's own encoder now produces them, a 6000-case sweep in which
our encoder equals upstream's byte for byte (5993 compared, 7 refused as a
non-canonical Zenoh ID), our decoder accepts what upstream encodes, upstream reads
and re-encodes ours, an 11-batch session read back identically, 45 token-frame
cases (the three forms upstream writes at nine ids across every LEB128 width of the id,
read by our decoder, and the two forms our encoder writes, read by upstream), and eight
Zenoh ID probes whose outcome this file derives from the byte pattern. It needs the crates
from a registry, so it is explicit and not in CI.

The harness prints one `[zenoh-xcheck] <word> ...` line per result:

  corpus <name> <hex>                              upstream's encoding of a corpus batch
  encoder cases=N compared=N differ=N refused=N    sweep, our encoder against upstream's
  refusal <reason> <count>                         why the sweep's refused cases were refused
  decoder cases=N differ=N                         our decoder against upstream's bytes
  reader compared=N differ=N                       upstream reading and re-encoding ours
  session batches=N checked=N differ=N             one session, every batch read back
  declarations cases=N differ=N                    token frames, in both directions, at every id width
  token <form>:<id> <hex>                          upstream's encoding of one token frame
  zid <hex> upstream=<v> encode=<v> wire-upstream=<v> wire-ours=<v>
                                                   one Zenoh ID probe, in both directions

`--slice stock` judges this repository's session against batches a stock eclipse-zenoh 1.0.0
peer put on a TCP link (`scripts/lib/zenoh_stock_peer.py`, captured once from the Python
wheel, with its hash and the way each batch was obtained). A Rust test module,
`zenoh_stock::`, replays every captured batch into the session, prints one
`[zenoh-exam] stock ...` line per scenario, and the checker owns the expectation:

  stock ok <scenario>                     a stock-peer interaction the session completed
  stock replay <fixture> ok               a captured batch the session took
  stock refused <name> <class>            a captured or constructed batch refused, with its class
  stock delivered <sequence> <hex> <ts>   a sample the subscriber side delivered: its payload from the demo
                                          contract, its timestamp from the captured attachment
  stock attachment <seq>:<ts> <gid-hex>   the attachment the decoder read from a captured push; the session
                                          event carries no GID, so the exam reads it from the decoded push
  stock property <fixture> ok             the decoder's properties held on a captured batch: no proper prefix is
                                          accepted unless it is a shorter frame, a flipped bit never panics or
                                          exceeds a bound, and every two-chunk split of the framed batch
                                          reassembles to it. One line per captured batch, in capture order

It also pins the captured pushes to the demo contract's four samples and attachments, so a
fixture cannot drift from the topic the demo exchanges. The recipe fails until the session
accepts a stock peer; nothing here claims `rmw_zenoh` interoperability or liveliness.

`--slice links` judges the link-limits and fragmentation change: the three configurations a link is
declared with (`demo`, `large`, `heap`), pinned and validated through `contracts/zenoh-link-limits/v1`;
the fragments a stock peer put on the wire for one large Put, reproduced byte for byte by the host
reference `scripts/lib/zenoh_fragment.py`; our own Put fragmented the same way; the edge between a
message that travels whole and one that is fragmented; and the refusals. The retained decoder, session,
encoder and link suites and the stock-peer tests are run and required by name beside it, so the
fixed decoder keeps refusing a fragment and the pinned corpus does not move.

`--slice undeclare` judges the one thing the stock-peer exam did not capture: a stock peer ending its
subscription with an UndeclareSubscriber that names the subscriber by id alone, inside a DECLARE that
carries the network QoS extension. It replays the eight batches that peer sent, in order, into a
connector session; checks that the host reference reproduces the undeclaration byte for byte; and
requires the ten variants of it the profile keeps refusing, by name and class. The stock corpus
judge, the retained suites and the stock-peer exam are run beside it, so accepting the bare form
cannot move a pinned refusal or a stock case.

`--slice liveliness` judges the answer a client-role session gives a router's INTEREST for tokens: one
DECLARE_TOKEN for each token it holds whose key the INTEREST selects, each carrying the interest id, then the
DeclareFinal. An INTEREST selects every key or the keys under one `<prefix>/**`. It also judges a listener that
takes a Client INIT_SYN only where configured to, and the INIT_ACK it answers with.
`scripts/lib/zenoh_wire.py` first reproduces 23 batches the upstream eclipse-zenoh 1.0.0 encoder wrote, then the
frames the session wrote. Router stays refused.

`--slice subscribers` judges a session that holds several subscriptions of its own. The session held
exactly one, whatever the link was declared with; it now holds as many as its parameters say. The exam
declares three, delivers to each key, undeclares one and keeps the others, reuses the freed slot,
delivers once for two subscriptions on one key, and releases all on close. It refuses a fourth, a
repeated id, an undeclaration of an id or key not held, a Put to a key not declared, a peer past its
own limit and three configurations whose slots do not add up; and the demo's parameters still hold
one. The links exam and the stock-peer exam run beside it, since both pin the subscriber limit.

`--slice holder-fault` judges what the Zenoh service does with a holder that faults or never detaches. A reference
model of the holder roster writes every line of eight scripted scenarios, with each publication's reach, peer flag and sample sequence, and the Rust test must print them. The
service reclaims a holder whose task the root reports dead, expires a holder that has not detached when the wait ends,
refuses a reclaimed holder every later request, and serves the other holder throughout. Eighteen wrong services are each
refused. The server half's exam runs beside it.
`--slice linkstate` judges a pure codec for the link-state body of an OAM message, which stock eclipse-zenoh peers and routers
gossip with after the handshake. The exam holds 21 bodies from four runs of stock nodes, requires the codec to read and write
those bytes, and requires the refusals the item names by class. The codec opens no socket and keeps no routing table.

`--slice scouting` judges a pure codec for the SCOUT and HELLO datagrams of Zenoh scouting. The exam holds what a stock
eclipse-zenoh 1.0.0 peer wrote and answered on 224.0.0.224 port 7446, requires the codec to read and write those bytes, and
requires the refusals the item names by class. The codec opens no socket and joins no group.

`--slice queries` judges a session that carries queries. Profile 0 refused a queryable declaration, a request
and a response as unsupported-message. The exam replays the eight batches a stock eclipse-zenoh 1.0.0 queryable
peer sent while it answered one query, and the six a stock peer sent while it asked one, into sessions of ours;
checks that the host reference reproduces each message byte for byte; and requires the fifteen variants the
profile keeps refusing, by name and class. The stock corpus judge, the retained suites and the stock-peer exam
run beside it, so taking queries cannot move a pinned refusal other than the two the item supersedes.

`--slice wildcard` judges a session whose parameters admit wildcard subscriptions from the peer. The peer
declares a canonical expression of exact chunks, `*` and `**`, and the session sends a Put to every key
that expression includes. `scripts/lib/zenoh_keyexpr.py` decides which keys those are, twice over, and
`scripts/lib/zenoh_wire.py` and `scripts/lib/zenoh_fragment.py` reproduce the frames and the fragments. The
exam holds 30 Puts under 10 expressions, 29 refusals by name and class, and a session with the default
parameters that still refuses every wildcard. The links, stock-peer and subscribers exams run beside it.

`--slice composition` judges the derived `sel4-zenoh` composition against the
demo contract's authority and refuses 15 mutations of an honest one. It is the
static half of the QEMU arm; the boot is `check-sel4-io-network-plane.py --arm zenoh`.
"""

from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path

_sys.path.insert(0, str(_Path(__file__).resolve().parents[1] / "lib"))

import argparse
import hashlib
import os as _os
import re
import select
import shutil
import signal as _signal
import struct
import subprocess
import tempfile
import time as _time
from collections.abc import Callable
from typing import NoReturn

import devloop_observations
import zenoh_congestion_exam
import zenoh_exchange
import zenoh_best_effort_exam
import zenoh_send_window_exam
import zenoh_priorities_exam
import zenoh_rmw_exam
import zenoh_rmw_graph_exam
import zenoh_rmw_arm
import zenoh_router_boot_exam
import zenoh_router_pair_boot_exam
import zenoh_rmw_component_exam
import zenoh_rmw_peer_component_exam
import zenoh_rmw_data_exam
import zenoh_rmw_client_exam
import zenoh_router_exam
import zenoh_close_full_exam
import zenoh_router_link_exam
import zenoh_linkstate_exam
import zenoh_scouting_exam
import zenoh_rmw_client_put_exam
import zenoh_rmw_token_exam
import zenoh_rmw_entity_exam
import zenoh_rmw_nodes_exam
import zenoh_rmw_topics_exam
import zenoh_rmw_live_exam
import zenoh_rmw_discover_exam
import zenoh_rmw_parity_live_exam
import zenoh_rmw_router
import zenoh_rmw_router_data
import zenoh_rmw_router_link_exam
import zenoh_rmw_caller_exam
import zenoh_rmw_durability_exam
import zenoh_rmw_link_caller_exam
import zenoh_rmw_router_decoder_exam
import zenoh_rmw_router_link_forward_exam
import zenoh_rmw_router_pair_exam
import zenoh_rmw_shared_io_exam
import zenoh_rmw_router_session_exam
import zenoh_rmw_router_forward_exam
import zenoh_rmw_service_exam
import zenoh_rmw_service_link_exam
import zenoh_rmw_durability_link_exam
import zenoh_rmw_graph_client_exam
import zenoh_rmw_graph_interest_exam
import zenoh_rmw_graph_match_exam
import zenoh_rmw_leb64_exam
import zenoh_rmw_graph_put_exam
import zenoh_rmw_graph_token_exam
import zenoh_rmw_data_link_exam
import zenoh_rmw_link_exam
import zenoh_lanes_exam
import zenoh_links_exam
import zenoh_liveliness_exam
import zenoh_link_v3_limits_exam
import zenoh_counts_exam
import zenoh_heap_wiring_exam
import zenoh_lease_start_exam
import zenoh_link_v3_reader_exam
import zenoh_grants_exam
import zenoh_client_exam
import zenoh_client_v2_exam
import zenoh_client_v2_io_exam
import zenoh_client_v2_wire_exam
import zenoh_client_abort_exam
import zenoh_client_io_exam
import zenoh_client_wire_exam
import zenoh_grants_reader_exam
import zenoh_grading_exam
import zenoh_server_exam
import zenoh_server_v2_exam
import zenoh_holder_fault_exam
import zenoh_lost_holder_exam
import zenoh_tls_dependency_exam
import zenoh_serial_frame_exam
import zenoh_serial_link_exam
import zenoh_serial_acceptor
import zenoh_serial_device_exam
import zserial_wire
import zenoh_service_arm
import zenoh_service_component_exam
import zenoh_service_fault_exam
import zenoh_service_hostile_exam
import zenoh_service_four_exam
import zenoh_service_chunks_exam
import exam_replay
import zenoh_service_peer_exam
import zenoh_grants_table_exam
import zenoh_limits_exam
import zenoh_limits_honor_exam
import zenoh_service_exam
import zenoh_service_link_exam
import zenoh_service_ranges_exam
import zenoh_service_receive_exam
import zenoh_service_send_exam
import zenoh_stack_boot_exam
import zenoh_stored_subscription_exam
import zenoh_reclaim_release_exam
import zenoh_stack_compositions_exam
import zenoh_stack_exam
import zenoh_qos_exam
import zenoh_stock_peer
import zenoh_subscribers_exam
import zenoh_queries_exam
import zenoh_tokens_exam
import zenoh_undeclare_exam
import zenoh_wildcard_exam
import zenoh_wire
import zutai_cli
from harness import GENERATION_COMPOSITIONS, ROOT

CORPUS = ROOT / "components" / "lib" / "src" / "zenoh_profile0" / "vectors.txt"
COMPOSITION = GENERATION_COMPOSITIONS / "sel4-zenoh.zti"
EXAM_LINE = re.compile(r"\[zenoh-exam\] (.*)$")

STOCK_FIXTURES = ROOT / "build" / "zenoh-stock" / "fixtures.zti"
ZENOH_DECODER = ROOT / "build" / "zenoh-stock" / "decode-fixtures.zt"
STOCK_FILTER = "zenoh_stock::"
# The decoder is held to the pinned corpus by running it: the digests above prove the corpus text is
# unchanged, and this test proves the decoder still gives every pinned row its pinned verdict.
STOCK_CORPUS_TEST = "zenoh_profile0::tests::corpus_agrees"
# The decoder's properties beside it: no prefix of an accepted batch is mistaken for a whole one,
# a flipped byte never panics or exceeds the bounds, every two-chunk split reassembles, and the
# framer holds exactly a maximum batch. They run over inputs the pinned rows do not list, so they
# catch a QoS or alias change that the corpus text cannot.
STOCK_DECODER_FILTER = "zenoh_profile0::tests"
STOCK_DECODER_TESTS = tuple(f"zenoh_profile0::tests::{name}" for name in (
    "a_refusal_does_not_poison_the_next_decode",
    "bounds_equal_the_frozen_demo_contract",
    "byte_flips_never_panic_and_stay_bounded",
    "corpus_agrees",
    "decoded_values_borrow_from_the_batch",
    "every_prefix_of_every_accepted_batch_is_refused_or_a_shorter_frame",
    "every_refusal_class_is_drawn",
    "every_two_chunk_split_reassembles",
    "framer_holds_a_maximum_batch_and_refuses_the_next_byte_of_overflow",
    "framer_refuses_a_bad_prefix_before_the_body_arrives",
    "refusal_codes_and_names_round_trip",
))
# The session refusals and behaviours the item keeps ("every unnamed refusal"): none of them is a
# stock scenario, so a filter on zenoh_stock:: would not run them. The alias and keep-alive change
# edits the session, so each is run and required by name. Two of them assert the current lease
# behaviour (no keep-alive); the implementation updates those two knowingly, in its own diff, and
# the gate still requires them to pass afterwards.
STOCK_SESSION_FILTER = "zenoh_profile0::session::tests"
# The encoder and link suites: key, payload, cookie and batch bounds, and the link's refusals
# (send after close, stale handles, a full receive queue) and its stream handling. A keep-alive and
# alias change edits the link and the session, so these are run and required by name too.
STOCK_ENCODE_FILTER = "zenoh_profile0::encode::tests"
STOCK_LINK_FILTER = "zenoh_link::tests"
STOCK_ENCODE_TESTS = tuple(f"zenoh_profile0::encode::tests::{name}" for name in (
    "corpus_has_seventeen_accepted_batches",
    "encoded_batches_decode_to_the_corpus_summary",
    "encoder_refuses_what_the_profile_forbids",
    "encoder_reproduces_every_upstream_batch",
    "failed_message_leaves_the_frame_unchanged",
    "small_storage_is_refused_not_truncated",
    "stream_framer_reads_back_what_the_encoder_wrote",
    "stream_prefix_is_two_little_endian_bytes",
    "values_the_decoder_refuses_are_not_encoded",
))
STOCK_LINK_TESTS = tuple(f"zenoh_link::tests::{name}" for name in (
    "backpressure_resumes",
    "close_with_a_frame_pending_is_refused_and_leaves_the_link_open",
    "connector_opens_and_publishes",
    "end_of_stream_before_the_handshake_ends_the_link",
    "end_of_stream_does_not_discard_a_batch_already_received",
    "listener_accepts_and_delivers",
    "peer_close_ends_session",
    "receiving_close_closes_the_link_and_stops_reading",
    "refusals",
    "restart_uses_fresh_session",
    "split_and_coalesced_batches",
    "taps_hold_the_exact_batches_exchanged",
    "the_received_tap_names_the_batch_behind_each_notice",
))
STOCK_SESSION_TESTS = tuple(f"zenoh_profile0::session::tests::{name}" for name in (
    "a_quiet_link_closes_at_the_lease_and_traffic_renews_it",
    "a_refused_tick_does_not_advance_the_clock",
    "a_tiny_own_lease_still_spaces_keep_alives",
    "connect_handshake",
    "declare_then_push_delivered",
    "frames_the_session_sends_use_the_sender_key_mapping",
    "keep_alives_follow_the_lease_this_side_announced",
    "lease_expiry_closes",
    "listen_handshake",
    "refuses_cookie_mismatch",
    "refuses_frame_before_open",
    "refuses_push_to_undeclared_key",
    "refuses_replayed_sequence",
    "refuses_router_peer",
    "refuses_version_mismatch",
    "refuses_wildcard_key_declaration",
    "teardown_undeclare_then_close",
))
# Everything run by the second invocation, in the order the gate reports a missing one.
STOCK_RETAINED_TESTS = (*STOCK_DECODER_TESTS, *STOCK_SESSION_TESTS, *STOCK_ENCODE_TESTS, *STOCK_LINK_TESTS)
# The refused vectors in components/lib/src/zenoh_profile0/vectors.txt that the stock-peer change
# may turn from refused to accepted: only those whose bytes a captured stock batch repeats exactly.
# The KEEP_ALIVE vector is the single byte 0x04, and the stock peer sent that byte four times.
# Every other refused vector stays refused, including the ones whose names sound related (an
# extension flag, an alias, a scope, a suffix, an OAM): each was compared byte for byte against the
# capture and none matches, because the stock peer attaches a QoS extension and a body those
# vectors do not have. An implementation accepts the shapes the capture shows, and the 19 replays
# below prove it does.
STOCK_MAY_CHANGE = frozenset({"transport_keep_alive", "transport_fragment", "declare_queryable", "frame_network_request", "frame_network_response", "declare_token", "frame_network_interest"})
# transport_fragment is the single reliable final fragment `2601aa`. Once the decoder reads a
# FRAGMENT message it is a valid one, so the row cannot stay refused; it cannot become an accepted
# row either, for the reason the keep-alive row cannot. The link-limits change removes it
# (`--slice links` requires fragments to be taken, and the stock slice allows the row to go).
# declare_queryable, frame_network_request and frame_network_response are the three refused vectors that name a
# query message. Once the decoder reads a queryable declaration, a request and a response, the first is a valid
# declaration and the other two are no longer refused as unsupported-message but as truncated, so none can stay
# as it is; none can become an accepted row either, for the reason the keep-alive row cannot. The queries change
# removes them, and `--slice queries` requires the messages they stood for to be taken.
# declare_token and frame_network_interest are the two that name a token declaration and an INTEREST. Once the
# decoder reads them neither is refused as unsupported-message, so neither can stay as it is, and neither can
# become an accepted row. The peer-tokens change removes them.
STOCK_MAY_CHANGE_BYTES = {
    "transport_keep_alive": "04",
    "transport_fragment": "2601aa",
    "declare_queryable": "25011e64010003612f62",
    "frame_network_request": "25011c00",
    "frame_network_response": "25011b00",
    "declare_token": "25011e66010003612f62",
    "frame_network_interest": "25011900",
}
# The class it is refused with today. While the row stays it keeps its class too: the retained
# corpus test agrees with whatever the row says, so a class changed in the row and the decoder
# together would otherwise pass.
STOCK_MAY_CHANGE_CLASS = {
    "transport_keep_alive": "unsupported-message",
    "transport_fragment": "unsupported-message",
    "declare_queryable": "unsupported-message",
    "frame_network_request": "unsupported-message",
    "frame_network_response": "unsupported-message",
    "declare_token": "unsupported-message",
    "frame_network_interest": "unsupported-message",
}
# The refused vectors that must stay exactly as they were when the exam landed, by name, with a
# digest of `<name> <class> <bytes>` for each in name order. The checker reads the working tree's
# corpus and compares; a refused vector may be added, and transport_keep_alive may go, but none of
# these may move and no accepted row may be added.
STOCK_CORPUS = ROOT / "components" / "lib" / "src" / "zenoh_profile0" / "vectors.txt"
STOCK_FIXED_NAMES = tuple((
    "batch_513_bytes close_extension_present close_reason_unknown close_reserved_flag "
    "close_trailing_byte close_truncated declare_extension_flag declare_interest_flag "
    "declare_keyexpr_alias declare_reserved_flag "
    "declare_truncated_kind dsub_double_slash dsub_empty_suffix dsub_extension_flag "
    "dsub_id_overflow dsub_invalid_utf8 dsub_key_130_bytes dsub_leading_slash dsub_no_suffix "
    "dsub_nonzero_scope dsub_truncated_suffix dsub_wildcard_double_star dsub_wildcard_star "
    "dsub_wildcard_sub empty_batch frame_best_effort frame_empty frame_extension_present "
    "frame_network_oam "
    "frame_partial_network_message frame_reserved_flag frame_sn_missing frame_sn_overflow "
    "init_ack_cookie_65_bytes init_ack_cookie_empty init_ack_cookie_len_noncanonical "
    "init_ack_cookie_len_over_u16 init_ack_cookie_len_u16_max init_ack_cookie_truncated "
    "init_ack_zid_trailing_zero init_batch_size_zero init_extension_present "
    "init_reserved_packed_bits init_resolution_64bit init_trailing_byte "
    "init_truncated_after_version init_truncated_zid init_version_8 init_whatami_client "
    "init_whatami_router init_zid_all_zero init_zid_one_byte_zero init_zid_trailing_zero "
    "open_ack_extension_present open_ack_truncated open_syn_cookie_65_bytes "
    "open_syn_cookie_empty open_syn_cookie_truncated open_syn_lease_over_32_bits "
    "open_syn_lease_zero open_syn_sn_overflow push_del_body push_extension_flag "
    "push_key_130_bytes push_no_suffix push_nonzero_scope "
    "push_put_no_attachment_upstream_valid push_truncated_body push_wildcard_key "
    "put_attachment_32_bytes put_attachment_34_bytes put_attachment_gid_len_15 "
    "put_attachment_truncated put_encoding_flag put_extension_chained put_payload_13_bytes "
    "put_payload_len_noncanonical put_payload_len_overflow put_payload_truncated "
    "put_timestamp_flag put_unknown_extension transport_join transport_oam "
    "transport_unknown_id usub_ext_chained usub_ext_not_mandatory usub_flags_reserved_bits "
    "usub_missing_wire_expr_ext usub_no_suffix usub_nonzero_scope usub_reserved_header_bit "
    "usub_wildcard usub_wrong_ext_id usub_zbuf_length_132 usub_zbuf_truncated"
).split())
STOCK_FIXED_DIGEST = "0d240fade98096600a826406fd65e3225667afb37645902a2e3f90b270356158"
# The accepted batches are the upstream encoder's output and are pinned by name, bytes and
# summary: replacing one, dropping one or renaming a copy all change the digest.
STOCK_ACCEPTED_NAMES = tuple((
    "close_link_invalid close_session_generic close_session_unsupported "
    "frame_declare_and_push_coalesced_sn2 frame_declare_recv_mapping_id300_sn4294967295 "
    "frame_declare_subscriber_sn0 frame_push_put_sn1 frame_undeclare_subscriber_sn7 "
    "init_ack_batch512_cookie3 init_ack_default_zid1_cookie1 init_syn_batch512 "
    "init_syn_default init_syn_default_zid16 open_ack_lease2s_sn9 "
    "open_syn_lease1500ms_sn300_cookie1 open_syn_lease2s_sn5_cookie3 "
    "open_syn_lease60s_snmax_cookie16"
).split())
STOCK_ACCEPTED_DIGEST = "1260d9d725d5fb2055d1ffb2be8f4e33f73e029f950901389c6ca586b350f7ef"
# The stream-framing rows (ten accepted, four refused) carry the 512-byte stream bound and the
# reassembly rules. None of them is something a stock peer sent, so none may change: each is pinned
# by name and by a digest of everything after its kind, which covers its verdict, class, chunks
# and summary.
STOCK_STREAM_NAMES = tuple((
    "stream_batch_split_mid_body stream_byte_at_a_time stream_complete_then_partial "
    "stream_empty_chunks_interleaved stream_incomplete_body_pending "
    "stream_incomplete_prefix_pending stream_length_513 stream_length_65535 "
    "stream_length_zero stream_max_batch_512 stream_prefix_split_across_chunks "
    "stream_refusal_after_valid_batch stream_single_batch stream_two_batches_one_chunk"
).split())
STOCK_STREAM_DIGEST = "e25ae97153255e290cab357f9a5b97bbb862a40a7caf8ffec63ac784663ca070"
STOCK_PUSHES = tuple(f"connects/connects-{n:02d}-push-{n - 4}" for n in (5, 6, 7, 8))

XCHECK_CRATE = ROOT / "verification" / "zenoh-xcheck"
XCHECK_LINE = re.compile(r"\[zenoh-xcheck\] (.*)$")
XCHECK_SWEEP = 6000
XCHECK_REFUSED = 7
XCHECK_SESSION_BATCHES = 11
XCHECK_SESSION_CHECKED = 27
# Token frames compared with upstream: three forms upstream writes at nine ids, read by our decoder, and the two forms our encoder writes at those ids, read by upstream. A case is one frame read one way.
XCHECK_DECLARATIONS = zenoh_tokens_exam.XCHECK_CASES
# Zenoh IDs: upstream holds one as a little-endian integer, so it refuses zero and
# drops trailing zero bytes; Profile 0 refuses a trailing zero byte so that every
# ID it accepts round-trips.
XCHECK_ZIDS = (
    "0000000000000000",
    "00",
    "0102030405060700",
    "0102030405000000",
    "0002030405060708",
    "0102000405060708",
    "a1a1a1a1a1a1a1a1",
    "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
)

ENCODE_REFUSALS = (
    "key-over-129-bytes",
    "attachment-not-33-bytes",
    "payload-over-12-bytes",
    "cookie-over-64-bytes",
    "zid-empty-or-over-16-bytes",
    "wildcard-key",
    "batch-over-512-bytes",
)
SESSION_SCENARIOS = (
    "connect-handshake",
    "listen-handshake",
    "declare-then-push-delivered",
    "teardown-undeclare-then-close",
    "lease-expiry-closes",
)
SESSION_REFUSALS = (
    "router-peer",
    "version-mismatch",
    "wildcard-key-declaration",
    "push-to-undeclared-key",
    "replayed-sequence",
    "frame-before-open",
    "cookie-mismatch",
)
CDR_REFUSALS = (
    "truncated-header",
    "truncated-body",
    "trailing-bytes",
    "big-endian-encapsulation",
    "unknown-encapsulation",
    "nonzero-options",
    "over-max-serialized",
)
LINK_SCENARIOS = (
    "connector-opens-and-publishes",
    "listener-accepts-and-delivers",
    "split-and-coalesced-batches",
    "backpressure-resumes",
    "peer-close-ends-session",
    "restart-uses-fresh-session",
)
LINK_REFUSALS = (
    "oversized-length-prefix",
    "zero-length-prefix",
    "garbage-after-open",
    "receive-queue-full",
    "retry-limit-reached",
    "send-after-close",
    "stale-session-handle",
)

# slice -> (the Rust test filter, scenario names, refusal names, word on the exam line)
RUST = {
    "encoder": ("zenoh_profile0::", None, ENCODE_REFUSALS, "encode"),
    "session": ("zenoh_profile0::", SESSION_SCENARIOS, SESSION_REFUSALS, "session"),
    "cdr": ("ros_cdr::", None, CDR_REFUSALS, "cdr"),
    "transport": ("zenoh_link::", LINK_SCENARIOS, LINK_REFUSALS, "link"),
}


def fail(message: str) -> NoReturn:
    raise SystemExit(f"zenoh profile 0 check failed: {message}")


def reference() -> list[tuple[str, str, str]]:
    """The corpus's accepted batches, after proving the reference reproduces each."""
    if not CORPUS.is_file():
        fail(f"{CORPUS.relative_to(ROOT)} is missing; the decoder corpus must land first")
    try:
        zenoh_wire.self_test(CORPUS)
    except zenoh_wire.WireError as error:
        fail(f"the host wire reference disagrees with the upstream corpus: {error}")
    return zenoh_wire.corpus_accepted(CORPUS)


def demo_samples() -> dict[int, tuple[int, str]]:
    contract = zenoh_exchange.demo()
    samples = {seq: (value, hexed) for seq, value, hexed in contract["samples"]}
    for seq, (value, hexed) in samples.items():
        # Classic CDR_LE: representation id and options are big-endian (00 01, 00 00)
        # and name the byte order of the body that follows.
        independent = (struct.pack(">HH", 1, 0) + struct.pack("<Ii", seq, value)).hex()
        if hexed != independent:
            fail(f"demo sample {seq}: contract hex {hexed} differs from {independent}")
    return samples


def exam_lines(output: str) -> list[str]:
    return [match.group(1).strip() for line in output.splitlines() if (match := EXAM_LINE.search(line))]


# The four slices judged by `run_tests` keep every marker, so a bare `[zenoh-exam]`, or one with text glued to it,
# reaches the judge as a line it does not recognise. `exam_lines` drops those, and the other slices still use it.
EXAM_MARKER = re.compile(r"\[zenoh-exam\](.*)$")


def exam_lines_strict(output: str) -> list[str]:
    """Every marker line, with the marker kept in front of any text that is not set off by a space.

    A marker followed by a space gives its text. A bare marker, or text glued to it or set off by another
    character, gives a line that starts with the marker, which no judge recognises, so the delimiter is enforced
    and a payload glued to the marker cannot pass as a valid line.
    """
    lines = []
    for line in output.splitlines():
        if (match := EXAM_MARKER.search(line)) is None:
            continue
        text = match.group(1)
        lines.append(text.strip() if text.startswith(" ") else "[zenoh-exam]" + text)
    return lines


# The shape of every line a Rust slice may print, by its word: the verdict and the number of fields that
# verdict carries, the word included. The encoder and the session slice share one cargo filter, so a run
# of either prints the lines of both words.
LINE_SHAPES: dict[str, dict[str, int]] = {
    "encode": {"ok": 4, "refused": 3},
    "session": {"ok": 3, "refused": 3},
    "cdr": {"ok": 5, "refused": 3},
    "link": {"ok": 3, "refused": 3},
}
RUN_WORDS: dict[str, tuple[str, ...]] = {
    "encoder": ("encode", "session"),
    "session": ("encode", "session"),
    "cdr": ("cdr",),
    "transport": ("link",),
}


def known_names(word: str, verdict: str) -> set[str]:
    """The names an honest run may print for a word and verdict. A `cdr ok` row is judged by its own judge."""
    if word == "encode":
        return {name for name, _hexed, _ in reference()} if verdict == "ok" else set(ENCODE_REFUSALS)
    if word == "session":
        return set(SESSION_SCENARIOS) if verdict == "ok" else set(SESSION_REFUSALS)
    if word == "link":
        return set(LINK_SCENARIOS) if verdict == "ok" else set(LINK_REFUSALS)
    return set(CDR_REFUSALS) if verdict == "refused" else set()


def require_consumed(slice_name: str, lines: list[str]) -> None:
    """Refuse any exam line that no judge of this run reads, so an invented or malformed line cannot pass.

    The encoder and session slices share one cargo filter, so each run prints the lines of both words and only one
    judge reads each word. A line of the other word is checked here against the names that word may print. A
    repeated line is refused for every word.
    """
    allowed = RUN_WORDS[slice_name]
    repeated = sorted({line for line in lines if lines.count(line) > 1})
    if repeated:
        fail(f"{slice_name}: exam line repeated: {repeated[0]!r}")
    for line in lines:
        fields = line.split()
        shape = LINE_SHAPES[fields[0]] if fields and fields[0] in allowed else {}
        if len(fields) < 2 or shape.get(fields[1]) != len(fields):
            fail(f"{slice_name}: unrecognised exam line {line!r}")
        if fields[0] != "cdr" or fields[1] == "refused":
            if fields[2] not in known_names(fields[0], fields[1]):
                fail(f"{slice_name}: exam line {line!r} names something no honest run prints")


def exactly(label: str, wanted: tuple[str, ...], seen: list[str]) -> None:
    duplicated = sorted({name for name in seen if seen.count(name) > 1})
    if duplicated:
        fail(f"{label}: reported twice: {', '.join(duplicated)}")
    missing = [name for name in wanted if name not in seen]
    extra = [name for name in seen if name not in wanted]
    if missing:
        fail(f"{label}: not reported: {', '.join(missing)}")
    if extra:
        fail(f"{label}: not in the exam: {', '.join(extra)}")


def names(lines: list[str], word: str, verdict: str) -> list[str]:
    split = [line.split() for line in lines]
    return [fields[2] for fields in split if len(fields) == 3 and fields[0] == word and fields[1] == verdict]


def judge_encoder(lines: list[str]) -> tuple[int, int]:
    """The encoder's cases and refusals. The shared cargo filter also prints the session rows, which are judged too."""
    require_consumed("encoder", lines)
    result = encode_rows(lines)
    named_rows("session")(lines)
    return result


def encode_rows(lines: list[str]) -> tuple[int, int]:
    golden = {name: hexed for name, hexed, _ in reference()}
    produced: dict[str, str] = {}
    for line in lines:
        fields = line.split()
        if len(fields) == 4 and fields[:2] == ["encode", "ok"]:
            if fields[2] in produced:
                fail(f"encoder reported {fields[2]} twice")
            produced[fields[2]] = fields[3]
    exactly("encoder batches", tuple(golden), list(produced))
    for name, hexed in produced.items():
        if hexed != golden[name]:
            fail(f"encoder batch {name}: produced {hexed}, upstream bytes are {golden[name]}")
    refused = names(lines, "encode", "refused")
    exactly("encoder refusals", ENCODE_REFUSALS, refused)
    return len(produced), len(refused)


def named_rows(slice_name: str) -> Callable[[list[str]], tuple[int, int]]:
    _, scenarios, refusals, word = RUST[slice_name]

    def rows(lines: list[str]) -> tuple[int, int]:
        done = names(lines, word, "ok")
        refused = names(lines, word, "refused")
        exactly(f"{slice_name} scenarios", scenarios, done)
        exactly(f"{slice_name} refusals", refusals, refused)
        return len(done), len(refused)

    return rows


def judge_named(slice_name: str) -> Callable[[list[str]], tuple[int, int]]:
    rows = named_rows(slice_name)

    def judge(lines: list[str]) -> tuple[int, int]:
        require_consumed(slice_name, lines)
        result = rows(lines)
        if slice_name == "session":
            # The shared cargo filter also prints the encoder rows, so their bytes are judged in this run too.
            encode_rows(lines)
        return result

    return judge


def judge_cdr(lines: list[str]) -> tuple[int, int]:
    require_consumed("cdr", lines)
    wanted = demo_samples()
    produced: dict[int, tuple[int, str]] = {}
    for line in lines:
        fields = line.split()
        if len(fields) == 5 and fields[:2] == ["cdr", "ok"]:
            if not (fields[2].isdigit() and fields[3].isdigit()):
                fail(f"CDR sample row {line!r} does not carry a numeric sequence and value")
            seq = int(fields[2])
            if seq in produced:
                fail(f"CDR reported sample {seq} twice")
            produced[seq] = (int(fields[3]), fields[4])
    if sorted(produced) != sorted(wanted):
        fail(f"CDR samples reported {sorted(produced)}, the demo contract has {sorted(wanted)}")
    for seq, (value, hexed) in produced.items():
        if (value, hexed) != wanted[seq]:
            fail(f"CDR sample {seq}: produced {value} {hexed}, contract has {wanted[seq]}")
    refused = names(lines, "cdr", "refused")
    exactly("CDR refusals", CDR_REFUSALS, refused)
    return len(produced), len(refused)


JUDGES: dict[str, Callable[[list[str]], tuple[int, int]]] = {
    "encoder": judge_encoder,
    "session": judge_named("session"),
    "cdr": judge_cdr,
    "transport": judge_named("transport"),
}


def good_lines(slice_name: str) -> list[str]:
    _, scenarios, refusals, word = RUST[slice_name]
    refused = [f"{word} refused {c}" for c in refusals]
    if slice_name in ("encoder", "session"):
        # One cargo filter serves both slices, so a real run of either prints the rows of both words.
        encode = [f"encode ok {n} {h}" for n, h, _ in reference()] + [f"encode refused {c}" for c in ENCODE_REFUSALS]
        session = [f"session ok {s}" for s in SESSION_SCENARIOS] + [f"session refused {c}" for c in SESSION_REFUSALS]
        return encode + session
    if slice_name == "cdr":
        return [f"cdr ok {seq} {value} {hexed}" for seq, (value, hexed) in demo_samples().items()] + refused
    return [f"{word} ok {s}" for s in scenarios] + refused


def controls(slice_name: str) -> int:
    """Refuse corrupted evidence before trusting the judge; returns the count."""
    judge = JUDGES[slice_name]
    good = good_lines(slice_name)
    judge(good)
    word = RUST[slice_name][3]
    mutations: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a dropped first line", good[1:]),
        ("a dropped last line", good[:-1]),
        ("a duplicated line", good + [good[0]]),
        ("an unknown refusal", good + [f"{word} refused invented"]),
        ("every refusal removed", [line for line in good if " refused " not in line]),
        ("an unrecognised line", good + ["invented line"]),
        ("a line of an unknown word", good + ["bogus ok invented"]),
        ("a known word with an unknown verdict", good + [f"{word} bogus invented"]),
        ("a known word and verdict with an unknown field count", good + [f"{word} refused invented extra"]),
        ("an ok line with too few fields", good + [f"{word} ok"]),
        ("an ok line with too many fields", good + [f"{word} ok invented a b c d"]),
        ("a refused line that names no honest control", good + [f"{word} refused invented"]),
    ]
    # These go through the serialized stdout and `exam_lines_strict`, the path a real run takes, so a marker that
    # carries no text, or text glued to it, reaches the judge instead of being dropped on the way.
    stdout = "".join(f"[zenoh-exam] {line}\n" for line in good)
    for label, tail in (
        ("a bare exam marker", "[zenoh-exam]\n"),
        ("an exam marker followed only by spaces", "[zenoh-exam]   \n"),
        ("an exam marker with text glued to it", "[zenoh-exam]invented\n"),
    ):
        mutations.append((label, exam_lines_strict(stdout + tail)))
    # A valid payload with the delimiter removed or replaced must fail too, not only an unknown word glued on.
    mutations.append(("every marker glued to its payload", exam_lines_strict("".join(f"[zenoh-exam]{line}\n" for line in good))))
    mutations.append(("one marker glued to its payload", exam_lines_strict(f"[zenoh-exam]{good[0]}\n" + "".join(f"[zenoh-exam] {line}\n" for line in good[1:]))))
    mutations.append(("a tab after the marker", exam_lines_strict("".join(f"[zenoh-exam]\t{line}\n" for line in good))))
    if slice_name in ("encoder", "session"):
        # The two slices share one cargo filter, so a real run prints the other word's lines too.
        other, honest = ("session", f"session ok {SESSION_SCENARIOS[0]}") if word == "encode" else ("encode", f"encode refused {ENCODE_REFUSALS[0]}")
        mutations.append(("a line of the shared word that names nothing honest", good + [f"{other} refused invented"]))
        mutations.append(("a repeated line of the shared word", good + [honest, honest]))
        # Both runs judge the bytes of the encode rows and the names of the session rows, whichever slice was asked for.
        encode_at = [i for i, line in enumerate(good) if line.startswith("encode ok ")]
        first, second = (good[i].split() for i in encode_at[:2])
        swapped = list(good)
        swapped[encode_at[0]] = " ".join([*first[:3], second[3]])
        swapped[encode_at[1]] = " ".join([*second[:3], first[3]])
        mutations.append(("two encode batches with their bytes swapped", swapped))
        mutations.append(("an encode batch reported again with wrong bytes", good + [f"encode ok {first[2]} 00"]))
        mutations.append(("an encode batch no honest run prints", good + ["encode ok invented-batch 00"]))
        mutations.append(("a session scenario reported again", good + [f"session ok {SESSION_SCENARIOS[1]}"]))
        mutations.append(("every encode row removed", [line for line in good if not line.startswith("encode ")]))
        mutations.append(("every session row removed", [line for line in good if not line.startswith("session ")]))
    if slice_name == "cdr":
        mutations.append(("a sample with a non-numeric sequence and value", good + ["cdr ok bogus bogus 00"]))
        mutations.append(("a sample with a non-numeric value", good + ["cdr ok 1 bogus 00"]))
        mutations.append(("a sample with a non-numeric sequence", good + ["cdr ok bogus 5 00"]))
    if slice_name in ("encoder", "session", "cdr"):
        at = next(i for i, line in enumerate(good) if " ok " in line)
        fields = good[at].split()
        flipped = fields[-1][:-1] + ("0" if fields[-1][-1] != "0" else "1")
        mutations.append(("a corrupted byte", good[:at] + [" ".join(fields[:-1] + [flipped])] + good[at + 1 :]))
        mutations.append(("a truncated hex string", good[:at] + [" ".join(fields[:-1] + [fields[-1][:-2]])] + good[at + 1 :]))
    for label, mutated in mutations:
        try:
            judge(mutated)
        except SystemExit:
            continue
        fail(f"control: {label} was accepted by the {slice_name} judge")
    return len(mutations)


def run_tests(slice_name: str) -> list[str]:
    host = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True)
    target = next(line.split(": ", 1)[1] for line in host.stdout.splitlines() if line.startswith("host: "))
    filter_ = RUST[slice_name][0]
    command = [
        "cargo", "test", "--target", target, "-p", "slime-components", "--no-default-features",
        filter_, "--", "--nocapture", "--test-threads=1",
    ]
    result = subprocess.run(command, cwd=ROOT / "components", capture_output=True, text=True)
    output = result.stdout + result.stderr
    if result.returncode != 0:
        _sys.stderr.write(output[-4000:])
        fail(f"{' '.join(command)} exited {result.returncode}")
    results = re.findall(r"test result: (\w+)\. (\d+) passed; (\d+) failed", output)
    if not any(status == "ok" and int(passed) > 0 for status, passed, _ in results) or any(
        status != "ok" or int(failed) for status, _, failed in results
    ):
        fail(f"no passing test result for filter {filter_!r}")
    return exam_lines_strict(result.stdout)


def keyed(lines: list[str], word: str) -> dict[str, str]:
    """The `key=value` fields of the one `[zenoh-xcheck] <word> ...` line."""
    found = [line.split()[1:] for line in lines if line.split()[:1] == [word]]
    if len(found) != 1:
        fail(f"xcheck: {len(found)} {word!r} lines, expected exactly one")
    pairs = [field.partition("=") for field in found[0]]
    if any(not sep for _, sep, _ in pairs):
        fail(f"xcheck: malformed {word!r} line: {' '.join(found[0])}")
    return {key: value for key, _, value in pairs}


def expect(word: str, actual: dict[str, str], wanted: dict[str, int]) -> None:
    if set(actual) != set(wanted):
        fail(f"xcheck {word}: fields {sorted(actual)}, expected {sorted(wanted)}")
    for key, value in wanted.items():
        if actual[key] != str(value):
            fail(f"xcheck {word}: {key}={actual[key]}, expected {value}")


def judge_xcheck(lines: list[str]) -> tuple[int, int]:
    golden = {name: hexed for name, hexed, _ in reference()}
    corpus: dict[str, str] = {}
    for line in lines:
        fields = line.split()
        if len(fields) == 3 and fields[0] == "corpus":
            if fields[1] in corpus:
                fail(f"xcheck: corpus batch {fields[1]} reported twice")
            corpus[fields[1]] = fields[2]
    exactly("xcheck corpus batches", tuple(golden), list(corpus))
    for name, hexed in corpus.items():
        if hexed != golden[name]:
            fail(f"xcheck corpus {name}: upstream encodes {hexed}, the corpus has {golden[name]}")

    compared = XCHECK_SWEEP - XCHECK_REFUSED
    expect("encoder", keyed(lines, "encoder"), {"cases": XCHECK_SWEEP, "compared": compared, "differ": 0, "refused": XCHECK_REFUSED})
    expect("decoder", keyed(lines, "decoder"), {"cases": XCHECK_SWEEP, "differ": 0})
    expect("reader", keyed(lines, "reader"), {"compared": compared, "differ": 0})
    expect("session", keyed(lines, "session"), {"batches": XCHECK_SESSION_BATCHES, "checked": XCHECK_SESSION_CHECKED, "differ": 0})
    expect("declarations", keyed(lines, "declarations"), {"cases": XCHECK_DECLARATIONS, "differ": 0})
    tokens: dict[str, str] = {}
    for line in lines:
        fields = line.split()
        if len(fields) == 3 and fields[0] == "token":
            if fields[1] in tokens:
                fail(f"xcheck: token frame {fields[1]} reported twice")
            tokens[fields[1]] = fields[2]
    wanted_tokens = zenoh_tokens_exam.xcheck_frames()
    exactly("xcheck token frames", tuple(wanted_tokens), list(tokens))
    for name, hexed in tokens.items():
        if hexed != wanted_tokens[name]:
            fail(f"xcheck token {name}: upstream encodes {hexed}, the reference builds {wanted_tokens[name]}")

    reasons = [line.split()[1:] for line in lines if line.split()[:1] == ["refusal"]]
    if reasons != [["ZidNotCanonical", str(XCHECK_REFUSED)]]:
        fail(f"xcheck: sweep refusals {reasons}, expected only ZidNotCanonical x {XCHECK_REFUSED}")

    probes: dict[str, dict[str, str]] = {}
    for line in lines:
        fields = line.split()
        if fields[:1] == ["zid"] and len(fields) == 6:
            if fields[1] in probes:
                fail(f"xcheck: Zenoh ID probe {fields[1]} reported twice")
            probes[fields[1]] = dict(field.partition("=")[::2] for field in fields[2:])
    exactly("xcheck Zenoh ID probes", XCHECK_ZIDS, list(probes))
    for zid, seen in probes.items():
        raw = bytes.fromhex(zid)
        wanted = {
            "upstream": "refuses" if not any(raw) else "accepts",
            "encode": "refuses" if raw[-1] == 0 else "encodes",
            "wire-upstream": "refuses" if not any(raw) else "accepts",
            "wire-ours": "refuses" if raw[-1] == 0 else "accepts",
        }
        if seen != wanted:
            fail(f"xcheck Zenoh ID {zid}: {seen}, expected {wanted}")
    return len(corpus) + XCHECK_SWEEP + XCHECK_SESSION_BATCHES + XCHECK_DECLARATIONS + len(probes), XCHECK_REFUSED


def xcheck_good_lines() -> list[str]:
    lines = [f"corpus {name} {hexed}" for name, hexed, _ in reference()]
    compared = XCHECK_SWEEP - XCHECK_REFUSED
    lines += [
        f"encoder cases={XCHECK_SWEEP} compared={compared} differ=0 refused={XCHECK_REFUSED}",
        f"refusal ZidNotCanonical {XCHECK_REFUSED}",
        f"decoder cases={XCHECK_SWEEP} differ=0",
        f"reader compared={compared} differ=0",
        f"session batches={XCHECK_SESSION_BATCHES} checked={XCHECK_SESSION_CHECKED} differ=0",
        f"declarations cases={XCHECK_DECLARATIONS} differ=0",
    ]
    lines += [f"token {name} {hexed}" for name, hexed in zenoh_tokens_exam.xcheck_frames().items()]
    for zid in XCHECK_ZIDS:
        raw = bytes.fromhex(zid)
        up = "refuses" if not any(raw) else "accepts"
        ours = "refuses" if raw[-1] == 0 else None
        lines.append(f"zid {zid} upstream={up} encode={ours or 'encodes'} wire-upstream={up} wire-ours={'refuses' if ours else 'accepts'}")
    return lines


def xcheck_controls() -> int:
    """Refuse corrupted or hollowed-out harness output before trusting a real one."""
    good = xcheck_good_lines()
    judge_xcheck(good)

    def swap(prefix: str, new: str) -> list[str]:
        at = next(i for i, line in enumerate(good) if line.startswith(prefix))
        return good[:at] + [new] + good[at + 1 :]

    first = next(i for i, line in enumerate(good) if line.startswith("corpus "))
    fields = good[first].split()
    flipped = fields[2][:-1] + ("0" if fields[2][-1] != "0" else "1")
    compared = XCHECK_SWEEP - XCHECK_REFUSED
    mutations: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a dropped corpus batch", good[:first] + good[first + 1 :]),
        ("a corrupted corpus byte", swap("corpus ", f"corpus {fields[1]} {flipped}")),
        ("a duplicated corpus batch", good + [good[first]]),
        ("an encoder difference", swap("encoder ", f"encoder cases={XCHECK_SWEEP} compared={compared} differ=1 refused={XCHECK_REFUSED}")),
        ("a decoder difference", swap("decoder ", f"decoder cases={XCHECK_SWEEP} differ=1")),
        ("a reader difference", swap("reader ", f"reader compared={compared} differ=1")),
        ("a session difference", swap("session ", f"session batches={XCHECK_SESSION_BATCHES} checked={XCHECK_SESSION_CHECKED} differ=1")),
        ("a short session", swap("session ", f"session batches=10 checked={XCHECK_SESSION_CHECKED} differ=0")),
        ("a declarations difference", swap("declarations ", f"declarations cases={XCHECK_DECLARATIONS} differ=1")),
        ("a short declarations sweep", swap("declarations ", f"declarations cases={XCHECK_DECLARATIONS - 1} differ=0")),
        ("a dropped declarations line", [line for line in good if not line.startswith("declarations ")]),
        ("a duplicated declarations line", good + [good[next(i for i, line in enumerate(good) if line.startswith("declarations "))]]),
        ("a dropped token frame", [line for line in good if not line.startswith("token declare:1 ")]),
        ("a duplicated token frame", good + [next(line for line in good if line.startswith("token declare:1 "))]),
        ("a corrupted token frame", swap("token declare:1 ", "token declare:1 " + good[next(i for i, line in enumerate(good) if line.startswith("token declare:1 "))].split()[2][:-1] + "0")),
        ("a token frame at an id width the exam does not name", good + ["token declare:3 25051e66030017402f6c6976656c696e6573732f736c696d652f6e6f6465"]),
        ("the five-byte id frame dropped", [line for line in good if not line.startswith("token declare:268435456 ")]),
        ("a short sweep", swap("encoder ", f"encoder cases=5999 compared={compared - 1} differ=0 refused={XCHECK_REFUSED}")),
        ("the Zenoh ID rule silently dropped", swap("encoder ", f"encoder cases={XCHECK_SWEEP} compared={XCHECK_SWEEP} differ=0 refused=0")),
        ("an unexplained refusal", good + ["refusal KeyTooLong 1"]),
        ("a wrong refusal count", swap("refusal ", "refusal ZidNotCanonical 6")),
        ("an all-zero Zenoh ID that upstream accepts", [line.replace("upstream=refuses", "upstream=accepts", 1) if line.startswith("zid 0000") else line for line in good]),
        ("a trailing-zero Zenoh ID that the encoder emits", [line.replace("encode=refuses", "encode=encodes", 1) if line.startswith("zid 0102030405060700") else line for line in good]),
        ("a dropped Zenoh ID probe", [line for line in good if not line.startswith("zid 5a")]),
        ("a duplicated encoder line", good + [good[next(i for i, line in enumerate(good) if line.startswith("encoder "))]]),
    ]
    for label, mutated in mutations:
        try:
            judge_xcheck(mutated)
        except SystemExit:
            continue
        fail(f"control: {label} was accepted by the xcheck judge")
    return len(mutations)


def run_xcheck() -> list[str]:
    manifest = XCHECK_CRATE / "Cargo.toml"
    if not manifest.is_file():
        fail(f"{manifest.relative_to(ROOT)} does not exist; the cross-check harness has not landed")
    command = [
        "cargo", "run", "--release", "--locked", "--manifest-path", str(manifest),
        "--target-dir", str(ROOT / "build" / "zenoh-xcheck-target"), "--", str(XCHECK_SWEEP),
    ]
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    if result.returncode != 0:
        _sys.stderr.write((result.stdout + result.stderr)[-4000:])
        fail(f"{' '.join(command)} exited {result.returncode}")
    return [match.group(1).strip() for line in result.stdout.splitlines() if (match := XCHECK_LINE.search(line))]


def xcheck_main(controls_only: bool) -> int:
    refused_controls = xcheck_controls()
    if controls_only:
        print(f"zenoh profile 0 xcheck judge: refused {refused_controls} corrupted transcripts")
        return 0
    cases, refusals = judge_xcheck(run_xcheck())
    print(f"[zenoh-profile0] slice=xcheck cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 xcheck: the codec and session agree with the upstream eclipse-zenoh 1.0.0 crates")
    return 0


def stock_fixtures() -> list[tuple[str, str]]:
    """The captured batches as `group/name`, after tying the pushes to the demo contract."""
    rows = [(f"{group}/{name}", hexed) for group in ("connects", "listens", "refuse") for name, hexed in zenoh_stock_peer.batches(group)]
    names = [name for name, _ in rows]
    if len(set(names)) != len(names):
        fail("stock fixtures: a fixture name is used twice")
    by_name = dict(rows)
    attachments: list[tuple[int, str]] = []
    samples = zenoh_exchange.demo()["samples"]
    if len(STOCK_PUSHES) != len(samples):
        fail("stock fixtures: the captured pushes do not match the demo's sample count")
    for push, (sequence, _value, payload) in zip(STOCK_PUSHES, samples, strict=True):
        raw = bytes.fromhex(by_name.get(push, ""))
        if len(raw) < 12 + 1 + 33 or raw[-12:].hex() != payload:
            fail(f"stock fixtures: {push} does not end in the demo payload for sample {sequence}")
        attachment = raw[-12 - 1 - 33 : -12 - 1]
        if int.from_bytes(attachment[:8], "little") != sequence or attachment[16] != 16:
            fail(f"stock fixtures: {push} has attachment sequence/GID length differing from sample {sequence}")
        if raw[-13] != 12 or raw[-47] != 33:
            fail(f"stock fixtures: {push} does not carry the 12-byte payload and 33-byte attachment lengths")
        attachments.append((int.from_bytes(attachment[8:16], "little", signed=True), attachment[17:].hex()))
    # The demo contract's attachments come from one publisher: one GID, and timestamps that never go
    # back. The expected transcript is derived from these bytes, so they are checked here and not
    # taken on trust from the capture they came from.
    if len({gid for _ts, gid in attachments}) != 1:
        fail("stock fixtures: the captured pushes carry more than one GID")
    if [ts for ts, _gid in attachments] != sorted(ts for ts, _gid in attachments):
        fail("stock fixtures: the captured pushes' timestamps go backwards")
    # The wrong-position batches are captured batches plus the two-byte QoS extension and a set
    # extension flag, and nothing else: anything more would make them a different test.
    undeclare_source = next(
        (fields[3] for fields in (line.split() for line in STOCK_CORPUS.read_text().splitlines())
         if len(fields) == 5 and fields[:3] == ["batch", "frame_undeclare_subscriber_sn7", "ok"]),
        "",
    ) if STOCK_CORPUS.is_file() else zenoh_stock_peer.UNDECLARE_SOURCE
    if undeclare_source != zenoh_stock_peer.UNDECLARE_SOURCE:
        fail("stock fixtures: the UndeclareSubscriber source is not the corpus row frame_undeclare_subscriber_sn7")
    # (source batch, whether the extension flag is set on a header byte of the source, the extension
    # bytes: in a Put the QoS extension is followed by the attachment, so it carries the more-flag)
    sources = {
        "frame": (by_name["connects/connects-05-push-1"], True, b"\x21\x08"),
        "push": (by_name["connects/connects-05-push-1"], True, b"\x21\x08"),
        "put": (by_name["connects/connects-05-push-1"], False, b"\xa1\x08"),
        "inner-subscriber-header": (by_name["listens/listens-05-declare-subscriber-declare-final"], True, b"\x21\x08"),
        "declare-final": (by_name["listens/listens-05-declare-subscriber-declare-final"], True, b"\x21\x08"),
        "undeclare-subscriber": (undeclare_source, True, b"\x21\x08"),
    }
    key_source = bytes.fromhex(by_name["connects/connects-04-declare-keyexpr-declare-subscriber"])
    key_built = bytes.fromhex(by_name.get("refuse/refuse-alias-key-130-bytes", ""))
    at = key_source.find(bytes.fromhex("2001008101"))
    key_end = at + 5 + 129
    if not (
        at >= 0
        and len(key_built) == len(key_source) + 1
        and key_built[: at + 3] == key_source[: at + 3]
        and key_built[at + 3 : at + 5] == bytes.fromhex("8201")
        and key_built[at + 5 : key_end] == key_source[at + 5 : key_end]
        and key_built[key_end : key_end + 1] == b"a"
        and key_built[key_end + 1 :] == key_source[key_end:]
    ):
        fail("stock fixtures: refuse-alias-key-130-bytes is not the captured DeclareKeyExpr with a 130-byte key")
    for suffix_path, suffix_source in (("subscriber", "listens/listens-05-declare-subscriber-declare-final"), ("put", "connects/connects-05-push-1")):
        suffixed = bytes.fromhex(by_name.get(f"refuse/refuse-alias-suffix-on-{suffix_path}", ""))
        original_bytes = bytes.fromhex(by_name[suffix_source])
        if len(suffixed) != len(original_bytes) + 2 or b"\x01a" not in suffixed or suffixed == original_bytes:
            fail(f"stock fixtures: refuse-alias-suffix-on-{suffix_path} is not {suffix_source} plus a one-byte suffix on the alias")
    undeclare_alias = bytes.fromhex(by_name.get("refuse/refuse-alias-on-undeclare", ""))
    undeclare_row = bytes.fromhex(undeclare_source)
    if not (len(undeclare_alias) == 9 and undeclare_alias[:6] == undeclare_row[:6] and undeclare_alias[6:] == bytes.fromhex("020201")):
        fail("stock fixtures: refuse-alias-on-undeclare is not the corpus undeclaration with scope 1 and no suffix")
    for position, (source_hex, sets_flag, extension) in sources.items():
        built = bytes.fromhex(by_name.get(f"refuse/refuse-qos-on-{position}", ""))
        original = bytes.fromhex(source_hex)
        # Removing the two extension bytes at some offset and clearing the extension flag on one
        # header byte must give the source back exactly, so the batch is the source plus the extension.
        restored = False
        for at in range(len(built) - 1):
            if built[at : at + 2] != extension or len(built) != len(original) + 2:
                continue
            candidate = built[:at] + built[at + 2 :]
            differing = [i for i in range(len(original)) if candidate[i] != original[i]]
            if sets_flag and len(differing) == 1 and candidate[differing[0]] == original[differing[0]] | 0x80:
                restored = True
                break
            if not sets_flag and not differing:
                restored = True
                break
        if not restored:
            fail(f"stock fixtures: refuse-qos-on-{position} is not its source batch plus the QoS extension and flag")
    for name, hexed in rows:
        try:
            bytes.fromhex(hexed)
        except ValueError:
            fail(f"stock fixtures: {name} is not hexadecimal")
    return rows


# What the admitted item fixes, held here as well so the gate stays correct after the item is
# completed and retired to .tasks/terminal, where its body is no longer an active item. While the
# item is active its stored body is compared with these; once it is gone these still bind.
STOCK_PINNED_CASES = 69
STOCK_PINNED_CONTROLS = 138


def stock_item_pins() -> tuple[int, int]:
    """The case count and the control floor the admitted stock-peer item fixes, read from its stored
    body, so the number the checker reports and the number the acceptance requires cannot drift."""
    items = sorted((ROOT / ".tasks" / "items").glob("*.md"))
    for path in items:
        text = path.read_text()
        if "zenoh_stock_check" not in text or "slime-zenoh-profile0-stock-peer-" not in text:
            continue
        cases = re.search(r'id = "all-cases-observed";.*?intValue = (\d+);', text, re.S)
        floor = re.search(r'observation = "negativeControlsRefused";.*?lower = (\d+);', text, re.S)
        if cases and floor:
            return int(cases.group(1)), int(floor.group(1))
    return 0, 0


def stock_attachments() -> list[tuple[int, int, str]]:
    """Sequence, source timestamp and GID of each captured push, read from the captured bytes."""
    by_name = {f"{group}/{name}": hexed for group in ("connects", "listens") for name, hexed in zenoh_stock_peer.batches(group)}
    rows = []
    for push in STOCK_PUSHES:
        raw = bytes.fromhex(by_name[push])
        attachment = raw[-12 - 1 - 33 : -12 - 1]
        rows.append((int.from_bytes(attachment[:8], "little"), int.from_bytes(attachment[8:16], "little", signed=True), attachment[17:].hex()))
    return rows


def judge_stock_corpus(text: str) -> int:
    """The corpus the stock-peer change may not widen: the refused vectors outside
    STOCK_MAY_CHANGE keep their name, class and bytes, STOCK_MAY_CHANGE may go but not become
    accepted, and the accepted batches are exactly the 17 with their name, bytes and summary. A
    refused vector may be added; none may be duplicated."""
    refused: dict[str, tuple[str, str]] = {}
    accepted: dict[str, tuple[str, str]] = {}
    streams: dict[str, list[str]] = {}
    for number, line in enumerate(text.splitlines(), 1):
        fields = line.split()
        if fields[:1] == ["stream"] and len(fields) >= 3:
            if fields[1] in streams or fields[1] in refused or fields[1] in accepted:
                fail(f"stock corpus: line {number}: vector {fields[1]} appears twice")
            streams[fields[1]] = fields[2:]
            continue
        if len(fields) != 5 or fields[0] != "batch":
            continue
        name, kind = fields[1], fields[2]
        if kind == "refused":
            table = refused
        elif kind == "ok":
            table = accepted
        else:
            continue
        if name in refused or name in accepted or name in streams:
            fail(f"stock corpus: line {number}: vector {name} appears twice")
        table[name] = (fields[3], fields[4])
    missing = sorted(set(STOCK_FIXED_NAMES) - set(refused))
    if missing:
        fail(f"stock corpus: refused vectors removed or renamed: {', '.join(missing[:6])}")
    digest = hashlib.sha256(
        "\n".join(f"{name} {refused[name][0]} {refused[name][1]}" for name in sorted(STOCK_FIXED_NAMES)).encode()
    ).hexdigest()
    if digest != STOCK_FIXED_DIGEST:
        fail(f"stock corpus: a refused vector outside the stock-peer change has a different class or bytes (digest {digest[:16]}, pinned {STOCK_FIXED_DIGEST[:16]})")
    # The one row allowed to change is the vector the stock peer sent, and only by going: while it
    # exists it is refused, with the captured bytes. It cannot become an accepted row, because every
    # accepted row is read by consumers the implementation cannot change (the encoder gate rebuilds
    # each from its summary, the cross-check harness encodes each, and a Rust test counts them).
    for name, captured_bytes in STOCK_MAY_CHANGE_BYTES.items():
        if name in accepted:
            fail(f"stock corpus: {name} is an accepted row; it may be removed or stay refused, not become accepted")
        row = refused.get(name)
        if row is not None and row[1] != captured_bytes:
            fail(f"stock corpus: {name} must keep the captured bytes {captured_bytes}, not {row[1]}")
        if row is not None and row[0] != STOCK_MAY_CHANGE_CLASS[name]:
            fail(f"stock corpus: {name} must stay refused as {STOCK_MAY_CHANGE_CLASS[name]}, not {row[0]}")
    absent = sorted(set(STOCK_ACCEPTED_NAMES) - set(accepted))
    if absent:
        fail(f"stock corpus: accepted upstream batches removed or renamed: {', '.join(absent[:6])}")
    # No accepted row is added, whatever its name or bytes: the accepted rows are exactly the 17 the
    # upstream encoder produced. The stock batches are exercised by the stock tests, not the corpus.
    extra = sorted(set(accepted) - set(STOCK_ACCEPTED_NAMES))
    if extra:
        fail(f"stock corpus: accepted rows outside the 17 the upstream encoder produced: {', '.join(extra[:6])}")
    accepted_digest = hashlib.sha256(
        "\n".join(f"{name} {accepted[name][0]} {accepted[name][1]}" for name in sorted(STOCK_ACCEPTED_NAMES)).encode()
    ).hexdigest()
    if accepted_digest != STOCK_ACCEPTED_DIGEST:
        fail(f"stock corpus: an accepted upstream batch has different bytes or summary (digest {accepted_digest[:16]}, pinned {STOCK_ACCEPTED_DIGEST[:16]})")
    missing_streams = sorted(set(STOCK_STREAM_NAMES) - set(streams))
    if missing_streams:
        fail(f"stock corpus: stream vectors removed or renamed: {', '.join(missing_streams[:6])}")
    added_streams = sorted(set(streams) - set(STOCK_STREAM_NAMES))
    if added_streams:
        fail(f"stock corpus: stream vectors outside the pinned set: {', '.join(added_streams[:6])}")
    stream_digest = hashlib.sha256(
        "\n".join(f"{name} {' '.join(streams[name])}" for name in sorted(STOCK_STREAM_NAMES)).encode()
    ).hexdigest()
    if stream_digest != STOCK_STREAM_DIGEST:
        fail(f"stock corpus: a stream-framing vector has a different verdict, class or chunks (digest {stream_digest[:16]}, pinned {STOCK_STREAM_DIGEST[:16]})")
    return len(STOCK_FIXED_NAMES) + len(STOCK_ACCEPTED_NAMES) + len(STOCK_STREAM_NAMES)


def stock_expected() -> tuple[tuple[str, ...], tuple[tuple[str, str], ...], tuple[str, ...]]:
    return zenoh_stock_peer.OK_SCENARIOS, zenoh_stock_peer.REFUSED_SCENARIOS, zenoh_stock_peer.replay_names()


def judge_stock(lines: list[str]) -> tuple[int, int]:
    ok_wanted, refused_wanted, replay_wanted = stock_expected()
    split = [line.split() for line in lines]
    done = [f[2] for f in split if len(f) == 3 and f[0] == "stock" and f[1] == "ok"]
    replays = [f[2] for f in split if len(f) == 4 and f[:2] == ["stock", "replay"] and f[3] == "ok"]
    refused = [(f[2], f[3]) for f in split if len(f) == 4 and f[:2] == ["stock", "refused"]]
    pushes = [(f[2], f[3]) for f in split if len(f) == 4 and f[:2] == ["stock", "attachment"]]
    attachments = stock_attachments()
    expected_pushes = [(f"{sequence}:{timestamp}", gid) for sequence, timestamp, gid in attachments]
    if pushes != expected_pushes:
        fail(f"stock attachments decoded {pushes}, the captured pushes carry {expected_pushes}")
    delivered = [(f[2], f[3], f[4]) for f in split if len(f) == 5 and f[:2] == ["stock", "delivered"]]
    wanted = [(str(sequence), payload, str(attachments[index][1])) for index, (sequence, _value, payload) in enumerate(zenoh_exchange.demo()["samples"])]
    if [seq for seq, _, _ in delivered] != [seq for seq, _, _ in wanted]:
        fail(f"stock delivered samples {[seq for seq, _, _ in delivered]}, the demo contract has {[seq for seq, _, _ in wanted]}")
    for (seq, got, stamp), (_, payload, source) in zip(delivered, wanted, strict=True):
        if got != payload:
            fail(f"stock delivered sample {seq}: {got}, the demo contract has {payload}")
        if stamp != source:
            fail(f"stock delivered sample {seq}: timestamp {stamp}, the captured attachment has {source}")
    exactly("stock scenarios", ok_wanted, done)
    if done != list(ok_wanted):
        fail(f"stock scenarios are out of order: {done}, the exam runs them as {list(ok_wanted)}")
    reported = [f for f in split if f[:2] == ["stock", "property"]]
    unsuccessful = [" ".join(f) for f in reported if f[3:] != ["ok"]]
    if unsuccessful:
        fail(f"stock properties reported a failure or a malformed record: {', '.join(unsuccessful[:3])}")
    properties = [f[2] for f in reported]
    if properties != [name[len("replay:") :] for name in replay_wanted]:
        fail(f"stock properties held for {properties}, the exam requires every captured batch in capture order")
    exactly("stock replays", replay_wanted, [f"replay:{name}" for name in replays])
    if [f"replay:{name}" for name in replays] != list(replay_wanted):
        fail(f"stock replays are out of order: {[f'replay:{name}' for name in replays]}, the exam replays {list(replay_wanted)}")
    for group in ("connects", "listens"):
        seen = [name for name in replays if name.startswith(f"{group}-")]
        order = [name[len("replay:") :] for name in replay_wanted if name.startswith(f"replay:{group}-")]
        if seen != order:
            fail(f"stock replays of {group} are out of capture order: {seen}, captured as {order}")
    exactly("stock refusals", tuple(name for name, _ in refused_wanted), [name for name, _ in refused])
    wrong = [f"{name}={cls} (expected {dict(refused_wanted)[name]})" for name, cls in refused if cls != dict(refused_wanted)[name]]
    if wrong:
        fail(f"stock refusal classes differ: {', '.join(wrong)}")
    shapes = {
        ("stock", "ok"): 3,
        ("stock", "replay"): 4,
        ("stock", "refused"): 4,
        ("stock", "delivered"): 5,
        ("stock", "attachment"): 4,
        ("stock", "property"): 4,
    }
    for line, fields in zip(lines, split, strict=True):
        if fields[:1] != ["stock"]:
            fail(f"stock: a record that is not a stock exam line: {line!r}")
        kind = tuple(fields[:2])
        if kind not in shapes:
            fail(f"stock: unrecognised line: {line}")
        if len(fields) != shapes[kind]:
            fail(f"stock: a {kind[1]} line has {len(fields)} fields, expected {shapes[kind]}: {line}")
        if kind == ("stock", "replay") and fields[3] != "ok":
            fail(f"stock: a replay line must end in ok: {line}")
    # The attachment lines are validated above but are not cases: the item fixes the count at the
    # scenarios, replays and delivered samples plus the refusals.
    return len(done) + len(replays) + len(delivered), len(refused)


def stock_good_lines() -> list[str]:
    ok_wanted, refused_wanted, replay_wanted = stock_expected()
    return (
        [f"stock ok {name}" for name in ok_wanted]
        + [f"stock replay {name[len('replay:'):]} ok" for name in replay_wanted]
        + [f"stock delivered {sequence} {payload} {stock_attachments()[index][1]}" for index, (sequence, _value, payload) in enumerate(zenoh_exchange.demo()["samples"])]
        + [f"stock attachment {sequence}:{timestamp} {gid}" for sequence, timestamp, gid in stock_attachments()]
        + [f"stock property {name[len('replay:'):]} ok" for name in replay_wanted]
        + [f"stock refused {name} {cls}" for name, cls in refused_wanted]
    )


def first_replay_index(lines: list[str], prefix: str) -> int:
    return next(i for i, line in enumerate(lines) if line.startswith(f"stock replay {prefix}"))


def swap_lines(lines: list[str], first: int, second: int) -> list[str]:
    swapped = list(lines)
    swapped[first], swapped[second] = swapped[second], swapped[first]
    return swapped


def stock_handoff_controls() -> int:
    """The contract's decoder accepts the honest hand-off and refuses each corrupted one."""
    import tempfile

    honest = zenoh_stock_peer.fixture_zti()
    # The same record spelled across lines is still the same record: the contract's decoder reads
    # both, so the exam must too (checked below, beside the refusals).
    respelled = honest.replace(
        '    { name = "connects-11-close"; hex = "0300"; };\n',
        '    {\n      name = "connects-11-close";\n      hex = "0300";\n    };\n',
        1,
    ).replace("formatVersion = 1;", "formatVersion =\n    1;", 1)
    mutations = [
        ("a missing group", honest.replace("  refuse = [", "  refuze = [")),
        ("a wrong format version", honest.replace("formatVersion = 1;", "formatVersion = 2;")),
        ("a group of the wrong size", honest.replace('    { name = "connects-11-close"; hex = "0300"; };\n', "", 1)),
        ("a name of 64 two-byte characters, 128 bytes", honest.replace('"connects-11-close"', '"' + "\u00e9" * 64 + '"', 1)),
        ("a hex string with an odd length", honest.replace('hex = "0300"', 'hex = "030"', 1)),
        ("a hex string in capitals", honest.replace('hex = "0300"', 'hex = "03AB"', 1)),
        ("a cookie of the right length but another value", honest.replace(zenoh_stock_peer.COOKIE.encode().hex(), "a" * 58, 1)),
        ("a cookie followed by extra characters", honest.replace(f'"{zenoh_stock_peer.COOKIE.encode().hex()}"', f'"{zenoh_stock_peer.COOKIE.encode().hex()}zz"', 1)),
        ("a cookie of the wrong length", re.sub(r'cookieHex = "[0-9a-f]{2}', 'cookieHex = "', honest, count=1)),
        ("a row with no hex", honest.replace('hex = "', 'hxx = "', 1)),
        ("a hex that is not text", honest.replace('hex = "', "hex = 7; zz = \"", 1)),
        ("an unknown extra field", honest.replace("formatVersion = 1;", "formatVersion = 1;\n  surprise = 1;")),
        ("a twelfth connects entry written over several lines", honest.replace("  connects = [\n", "  connects = [\n" + '    {\n      name = "extra";\n      hex = "00";\n    };\n', 1)),
        ("an unknown extra field on the same line as a known one", honest.replace("formatVersion = 1;", "formatVersion = 1; surprise = 1;", 1)),
        ("an unknown extra field on the opening line", honest.replace("{\n  formatVersion", "{ surprise = 1;\n  formatVersion", 1)),
        ("an unknown extra field inside an entry", honest.replace('{ name = "connects-11-close"; hex = "0300"; };', '{ name = "connects-11-close"; hex = "0300"; extra = 1; };', 1)),
        ("an unknown extra field written over several lines", honest.replace("formatVersion = 1;", "formatVersion = 1;\n  surprise =\n    1;", 1)),
        ("a wrong format version written over several lines", honest.replace("formatVersion = 1;", "formatVersion =\n    2;", 1)),
        ("a sixteenth refuse entry written over several lines", honest.replace("  refuse = [\n", "  refuse = [\n" + '    {\n      name = "extra";\n      hex = "00";\n    };\n', 1)),
    ]
    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as scratch:
        path = _Path(scratch) / "handoff.zti"
        path.write_text(honest)
        stock_validate_handoff(path)
        if respelled == honest:
            fail("control: the respelled honest hand-off equals the original")
        path.write_text(respelled)
        stock_validate_handoff(path)
        for label, text in mutations:
            path.write_text(text)
            try:
                stock_validate_handoff(path)
            except SystemExit:
                continue
            fail(f"control: {label} was accepted by the fixture contract")
    return len(mutations)


def stock_controls() -> int:
    """Refuse corrupted or hollowed-out stock evidence before trusting a real transcript."""
    stock_fixtures()
    good = stock_good_lines()
    judge_stock(good)

    def swap(prefix: str, new: str) -> list[str]:
        at = next(i for i, line in enumerate(good) if line.startswith(prefix))
        return good[:at] + [new] + good[at + 1 :]

    without_replays = [line for line in good if not line.startswith("stock replay ")]
    connects_replays = [line for line in good if line.startswith("stock replay connects-")]
    listens_replays = [line for line in good if line.startswith("stock replay listens-")]
    interleaved_replays = [
        line
        for pair in zip(connects_replays, listens_replays, strict=False)
        for line in pair
    ] + connects_replays[len(listens_replays) :]
    first_ok = good[0]
    first_replay = next(line for line in good if line.startswith("stock replay "))
    first_refused = next(line for line in good if line.startswith("stock refused "))
    mutations: list[tuple[str, list[str]]] = [
        ("an empty transcript", []),
        ("a dropped scenario", [line for line in good if line != first_ok]),
        ("a duplicated scenario", good + [first_ok]),
        ("an unknown scenario", good + ["stock ok invented-scenario"]),
        ("a dropped replay", [line for line in good if line != first_replay]),
        ("a duplicated replay", good + [first_replay]),
        ("a replay of a batch that was never captured", good + ["stock replay stock-connects-99-invented ok"]),
        ("a replay reported refused", [("stock refused " + line.split()[2] + " unsupported-extension") if line == first_replay else line for line in good]),
        ("every refusal removed", [line for line in good if not line.startswith("stock refused ")]),
        ("a dropped refusal", [line for line in good if line != first_refused]),
        ("the second subscriber admitted instead of refused", [line for line in good if not line.startswith("stock refused second-subscriber-received ")]),
        ("the two replay groups swapped", without_replays + listens_replays + connects_replays),
        ("the replay groups interleaved, each in its own order", without_replays + interleaved_replays),
        ("a keep-alive with a trailing byte admitted instead of refused", [line for line in good if not line.startswith("stock refused keep-alive-trailing-byte ")]),
        ("a keep-alive with a trailing byte refused with the wrong class", swap("stock refused keep-alive-trailing-byte ", "stock refused keep-alive-trailing-byte unsupported-message")),
        ("a captured batch whose properties were not run", [line for line in good if line != "stock property connects-04-declare-keyexpr-declare-subscriber ok"]),
        ("a property reported for a batch that was never captured", good + ["stock property stock-connects-99-invented ok"]),
        ("a property line that does not end in ok", [line.replace("stock property listens-03-oam ok", "stock property listens-03-oam failed") for line in good]),
        ("the properties run on the batches in another order", [line for line in good if not line.startswith("stock property ")] + list(reversed([line for line in good if line.startswith("stock property ")]))),
        ("a failed property record added to an honest transcript", good + ["stock property invented failed"]),
        ("a failed property record for a captured batch added to an honest transcript", good + ["stock property connects-01-init-syn failed"]),
        ("a property record with no verdict added to an honest transcript", good + ["stock property invented"]),
        ("an alias on an undeclaration admitted instead of refused", [line for line in good if not line.startswith("stock refused refuse-alias-on-undeclare ")]),
        ("an alias on an undeclaration refused with the wrong class", swap("stock refused refuse-alias-on-undeclare ", "stock refused refuse-alias-on-undeclare over-bound")),
        ("an identical alias redeclaration admitted instead of refused", [line for line in good if not line.startswith("stock refused alias-redeclared-same-key ")]),
        ("an identical alias redeclaration refused with the wrong class", swap("stock refused alias-redeclared-same-key ", "stock refused alias-redeclared-same-key over-bound")),
        ("a keep-alive sent over pending traffic that was not reported", [line for line in good if line != "stock ok keep-alive-suppressed-by-traffic"]),
        ("a suffix on the declared alias admitted on a subscriber", [line for line in good if not line.startswith("stock refused refuse-alias-suffix-on-subscriber ")]),
        ("a suffix on the declared alias admitted on a Put", [line for line in good if not line.startswith("stock refused refuse-alias-suffix-on-put ")]),
        ("a suffix on the declared alias refused with the wrong class", swap("stock refused refuse-alias-suffix-on-put ", "stock refused refuse-alias-suffix-on-put over-bound")),
        ("an alias key over the bound admitted instead of refused", [line for line in good if not line.startswith("stock refused refuse-alias-key-130-bytes ")]),
        ("an alias key over the bound refused with the wrong class", swap("stock refused refuse-alias-key-130-bytes ", "stock refused refuse-alias-key-130-bytes invalid-keyexpr")),
        ("a received unknown undeclaration admitted instead of refused", [line for line in good if not line.startswith("stock refused unknown-subscriber-received ")]),
        ("a sent unknown undeclaration refused with the wrong class", swap("stock refused unknown-subscriber-sent ", "stock refused unknown-subscriber-sent invalid-keyexpr")),
        ("a tick before OPEN that sent something in the idle state", [line for line in good if line != "stock ok tick-silent-in-idle"]),
        ("a tick while awaiting OPEN_ACK that sent something", [line for line in good if line != "stock ok tick-silent-while-awaiting-open-ack"]),
        ("a keep-alive in the idle state admitted instead of refused", [line for line in good if not line.startswith("stock refused keep-alive-in-idle ")]),
        ("a keep-alive while awaiting OPEN_ACK admitted instead of refused", [line for line in good if not line.startswith("stock refused keep-alive-while-awaiting-open-ack ")]),
        ("a keep-alive before open refused with the wrong class", swap("stock refused keep-alive-while-awaiting-open-syn ", "stock refused keep-alive-while-awaiting-open-syn invalid-keyexpr")),
        ("the five-event frame admitted instead of refused", [line for line in good if not line.startswith("stock refused frame-five-events ")]),
        ("the five-event frame refused with the wrong class", swap("stock refused frame-five-events ", "stock refused frame-five-events invalid-keyexpr")),
        ("QoS on a FRAME header admitted instead of refused", [line for line in good if not line.startswith("stock refused refuse-qos-on-frame ")]),
        ("QoS on a PUSH reported as refused instead of taken", good + ["stock refused refuse-qos-on-push unsupported-extension"]),
        ("QoS on the inner header of a subscriber declaration admitted instead of refused", [line for line in good if not line.startswith("stock refused refuse-qos-on-inner-subscriber-header ")]),
        ("QoS on a Put admitted instead of refused", [line for line in good if not line.startswith("stock refused refuse-qos-on-put ")]),
        ("QoS on a DeclareFinal admitted instead of refused", [line for line in good if not line.startswith("stock refused refuse-qos-on-declare-final ")]),
        ("QoS on an UndeclareSubscriber admitted instead of refused", [line for line in good if not line.startswith("stock refused refuse-qos-on-undeclare-subscriber ")]),
        ("QoS on a PUSH not reported as taken", [line for line in good if line != "stock ok qos-on-push-is-taken"]),
        ("a second subscriber refused with the wrong class", swap("stock refused second-subscriber-sent ", "stock refused second-subscriber-sent invalid-keyexpr")),
        ("a refusal with the wrong class", swap("stock refused refuse-wildcard", "stock refused refuse-wildcard unsupported-message")),
        ("a refusal with no class", swap("stock refused refuse-client", "stock refused refuse-client")),
        ("a stock peer that was accepted as a client", [line for line in good if not line.startswith("stock refused refuse-client")] + ["stock ok refuse-client"]),
        ("an unrecognised line kind", good + ["stock maybe silence-past-lease-closes"]),
        ("a refusal line with no class", good + ["stock refused refuse-client"]),
        ("a replay line with no verdict", good + ["stock replay stock-connects-01-init-syn"]),
        ("a replay line with an extra field", good + [first_replay + " extra"]),
        ("a replay line whose verdict is not ok", good + [first_replay.rsplit(" ", 1)[0] + " refused"]),
        ("an ok line with an extra field", good + [first_ok + " and-more"]),
        ("a bare stock line", good + ["stock"]),
        ("a record that is not a stock line", good + ["session ok invented"]),
        ("a record from another slice", good + ["encode ok somebatch aabb"]),
        ("free text among the stock lines", good + ["random noise"]),
        ("two scenarios reported in the other order", swap_lines(good, good.index(f"stock ok {zenoh_stock_peer.OK_SCENARIOS[0]}"), good.index(f"stock ok {zenoh_stock_peer.OK_SCENARIOS[1]}"))),
        ("the last scenario reported first", [f"stock ok {zenoh_stock_peer.OK_SCENARIOS[-1]}"] + [line for line in good if line != f"stock ok {zenoh_stock_peer.OK_SCENARIOS[-1]}"]),
        ("a delivered sample dropped", [line for line in good if not line.startswith("stock delivered 3 ")]),
        ("a delivered sample duplicated", good + [next(line for line in good if line.startswith("stock delivered 0 "))]),
        ("a delivered sample out of order", [line for line in good if not line.startswith("stock delivered")] + [next(line for line in good if line.startswith(f"stock delivered {n} ")) for n in (1, 0, 2, 3)]),
        ("a delivered payload that differs from the demo's", swap("stock delivered 2 ", f"stock delivered 2 00010000020000001e000001 {stock_attachments()[2][1]}")),
        ("a delivered timestamp that differs from the captured attachment's", swap("stock delivered 1 ", f"stock delivered 1 000100000100000014000000 {stock_attachments()[1][1] + 1}")),
        ("a decoded attachment GID with one byte changed", swap("stock attachment 2:", f"stock attachment 2:{stock_attachments()[2][1]} " + stock_attachments()[2][2][:-2] + "00")),
        ("a decoded attachment with the wrong sequence", swap("stock attachment 1:", f"stock attachment 9:{stock_attachments()[1][1]} {stock_attachments()[1][2]}")),
        ("a decoded attachment dropped", [line for line in good if not line.startswith("stock attachment 3:")]),
        ("a decoded attachment with no GID", swap("stock attachment 0:", f"stock attachment 0:{stock_attachments()[0][1]}")),
        ("a delivered line with no timestamp", swap("stock delivered 0 ", "stock delivered 0 00010000000000000a000000")),
        ("the first two replays of the stock-connects capture swapped", swap_lines(good, first_replay_index(good, "connects-01-"), first_replay_index(good, "connects-02-"))),
        ("the first two replays of the stock-listens capture swapped", swap_lines(good, first_replay_index(good, "listens-01-"), first_replay_index(good, "listens-02-"))),
        ("the close replayed before the handshake it ends", swap_lines(good, first_replay_index(good, "connects-01-"), first_replay_index(good, "connects-11-"))),
        ("the lease-silence scenario missing", [line for line in good if line != "stock ok silence-past-lease-closes"]),
        ("the 2000 ms keep-alive scenario missing", [line for line in good if line != "stock ok keep-alive-sent-lease-2000"]),
        ("the 10000 ms keep-alive scenario missing", [line for line in good if line != "stock ok keep-alive-sent-lease-10000"]),
    ]
    for label, mutated in mutations:
        try:
            judge_stock(mutated)
        except SystemExit:
            continue
        fail(f"control: {label} was accepted by the stock judge")
    handoff_refused = stock_handoff_controls()
    corpus_text = STOCK_CORPUS.read_text() if STOCK_CORPUS.is_file() else ""
    if corpus_text:
        judge_stock_corpus(corpus_text)
        def drop(name: str) -> str:
            return "\n".join(line for line in corpus_text.splitlines() if not line.startswith((f"batch {name} ", f"stream {name} ")))

        def rekeep(tail: str) -> str:
            # The keep-alive row may be gone from the corpus, which the exam allows. The variant is
            # then added as a row, so each control still puts the variant in front of the judge
            # instead of handing it the unchanged corpus.
            row = f"batch transport_keep_alive {tail}"
            lines = corpus_text.splitlines()
            if any(line.startswith("batch transport_keep_alive ") for line in lines):
                return "\n".join(row if line.startswith("batch transport_keep_alive ") else line for line in lines)
            return "\n".join([*lines, row])

        def refragment(tail: str) -> str:
            # As rekeep: the fragment row may be gone, so a variant is added as a row when it is.
            row = f"batch transport_fragment {tail}"
            lines = corpus_text.splitlines()
            if any(line.startswith("batch transport_fragment ") for line in lines):
                return "\n".join(row if line.startswith("batch transport_fragment ") else line for line in lines)
            return "\n".join([*lines, row])

        def remay(name: str, tail: str) -> str:
            # As rekeep, for a row the queries change may remove.
            row = f"batch {name} {tail}"
            lines = corpus_text.splitlines()
            if any(line.startswith(f"batch {name} ") for line in lines):
                return "\n".join(row if line.startswith(f"batch {name} ") else line for line in lines)
            return "\n".join([*lines, row])

        def restream(name: str, position: int, value: str) -> str:
            return "\n".join(
                " ".join(line.split()[:position] + [value] + line.split()[position + 1 :])
                if line.startswith(f"stream {name} ")
                else line
                for line in corpus_text.splitlines()
            )
        def retarget(name: str, cls: str) -> str:
            return "\n".join(
                " ".join(line.split()[:3] + [cls] + line.split()[4:]) if line.startswith(f"batch {name} ") else line
                for line in corpus_text.splitlines()
            )
        def rebytes(name: str, accepted: bool = False) -> str:
            column = 3 if accepted else 4
            return "\n".join(
                " ".join(
                    line.split()[:column]
                    + [line.split()[column][:-2] + ("00" if line.split()[column][-2:] != "00" else "01")]
                    + line.split()[column + 1 :]
                )
                if line.startswith(f"batch {name} ")
                else line
                for line in corpus_text.splitlines()
            )
        first_accepted = next(line.split()[1] for line in corpus_text.splitlines() if line.startswith("batch ") and line.split()[2:3] == ["ok"])
        corpus_mutations = [
            ("a fixed refused vector removed", drop(STOCK_FIXED_NAMES[0])),
            ("a fixed refused vector reclassified", retarget(STOCK_FIXED_NAMES[1], "invented-class")),
            ("a fixed refused vector with different bytes", rebytes(STOCK_FIXED_NAMES[2])),
            ("a router peer vector reclassified", retarget("init_whatami_router", "unsupported-message")),
            ("an accepted upstream batch removed", drop(first_accepted)),
            ("an accepted upstream batch with different bytes", rebytes(first_accepted, accepted=True)),
            ("an accepted batch dropped and a renamed copy of another added", drop(first_accepted) + "\n" + next(line for line in corpus_text.splitlines() if line.startswith("batch ") and line.split()[2:3] == ["ok"] and line.split()[1] != first_accepted).replace(next(line for line in corpus_text.splitlines() if line.startswith("batch ") and line.split()[2:3] == ["ok"] and line.split()[1] != first_accepted).split()[1], first_accepted, 1)),
            ("an accepted batch repeated", corpus_text + "\n" + next(line for line in corpus_text.splitlines() if line.startswith(f"batch {first_accepted} "))),
            ("an accepted batch the upstream encoder did not produce", corpus_text + "\nbatch invented_by_the_implementation ok 00 invented"),
            ("an unobserved extension position now accepted (frame_extension_present)", retarget("frame_extension_present", "ok")),
            ("an unobserved extension position removed (push_extension_flag)", drop("push_extension_flag")),
            ("a fixed refused vector turned into an accepted one (init_whatami_router)", retarget("init_whatami_router", "ok")),
            ("an invented accepted vector outside the upstream corpus and the stock-peer change", corpus_text + "\nbatch invented_by_the_implementation ok 00 x"),
            ("every stream-framing row deleted", "\n".join(line for line in corpus_text.splitlines() if not line.startswith("stream "))),
            ("the 512-byte stream refusal turned into an accepted one (stream_length_513)", restream("stream_length_513", 2, "ok")),
            ("a stream refusal reclassified (stream_length_zero)", restream("stream_length_zero", 3, "invented-class")),
            ("a stream refusal removed (stream_refusal_after_valid_batch)", drop("stream_refusal_after_valid_batch")),
            ("an accepted stream row with other chunks (stream_single_batch)", restream("stream_single_batch", 3, "00")),
            ("an invented stream row", corpus_text + "\nstream invented_stream_row ok 00 x 0"),
            ("a vector with a stock-sounding name turned accepted (declare_extension_flag)", retarget("declare_extension_flag", "ok")),
            ("a vector with a stock-sounding name turned accepted (declare_keyexpr_alias)", retarget("declare_keyexpr_alias", "ok")),
            ("a vector with a stock-sounding name turned accepted (frame_network_oam)", retarget("frame_network_oam", "ok")),
            ("a vector with a stock-sounding name turned accepted (dsub_nonzero_scope)", retarget("dsub_nonzero_scope", "ok")),
            ("a vector with a stock-sounding name turned accepted (push_no_suffix)", retarget("push_no_suffix", "ok")),
            ("a stock_ row whose bytes are not a captured batch", corpus_text + "\nbatch stock_invented ok 00ff invented"),
            ("a captured batch's bytes under a name that is not stock_", corpus_text + f"\nbatch invented_name ok {zenoh_stock_peer.batches('connects')[0][1]} invented"),
            ("a batch row reusing a stream row's name", corpus_text + "\nbatch stream_single_batch refused empty-batch -"),
            ("a stream row reusing a batch row's name", corpus_text + "\nstream init_syn_default ok 00 x 0"),
            ("a batch row reusing an accepted batch's name", corpus_text + f"\nbatch {first_accepted} refused empty-batch -"),
            ("the keep-alive row accepted with invented bytes", rekeep("ok 00 invented")),
            ("the keep-alive row still refused but with other bytes", rekeep("refused unsupported-message ff")),
            ("the keep-alive row refused with another existing class", rekeep("refused malformed-message 04")),
            ("the keep-alive row refused with an invented class", rekeep("refused invented-class 04")),
            ("the keep-alive row turned into an accepted row with the captured byte", rekeep(f"ok {STOCK_MAY_CHANGE_BYTES['transport_keep_alive']} KEEP_ALIVE;captured")),
            ("the fragment row accepted with invented bytes", refragment("ok 00 invented")),
            ("the fragment row still refused but with other bytes", refragment("refused unsupported-message ff")),
            ("the fragment row refused with another existing class", refragment("refused malformed-message 2601aa")),
            ("the fragment row refused with an invented class", refragment("refused invented-class 2601aa")),
            ("the fragment row turned into an accepted row with the captured bytes", refragment(f"ok {STOCK_MAY_CHANGE_BYTES['transport_fragment']} FRAGMENT;captured")),
            *[
                (label, remay(name, tail))
                for name in ("declare_queryable", "frame_network_request", "frame_network_response")
                for label, tail in (
                    (f"the {name} row accepted with invented bytes", "ok 00 invented"),
                    (f"the {name} row still refused but with other bytes", "refused unsupported-message ff"),
                    (f"the {name} row refused with another existing class", f"refused malformed-message {STOCK_MAY_CHANGE_BYTES[name]}"),
                    (f"the {name} row refused with an invented class", f"refused invented-class {STOCK_MAY_CHANGE_BYTES[name]}"),
                    (f"the {name} row turned into an accepted row with the captured bytes", f"ok {STOCK_MAY_CHANGE_BYTES[name]} QUERY;captured"),
                )
            ],
            ("an accepted stock_ row for a captured batch", corpus_text + f"\nbatch stock_init_syn ok {zenoh_stock_peer.batches('connects')[0][1]} INIT_SYN;captured"),
        ]
        for label, mutated in corpus_mutations:
            try:
                judge_stock_corpus(mutated)
            except SystemExit:
                continue
            fail(f"control: {label} was accepted by the stock corpus judge")
        # The keep-alive row may go or stay refused with the captured byte: the exam must not stand in
        # the way of the item, whichever of those it chooses.
        for may_change in sorted(STOCK_MAY_CHANGE):
            judge_stock_corpus(drop(may_change))
        judge_stock_corpus(rekeep(f"refused unsupported-message {STOCK_MAY_CHANGE_BYTES['transport_keep_alive']}"))
        judge_stock_corpus(refragment(f"refused unsupported-message {STOCK_MAY_CHANGE_BYTES['transport_fragment']}"))
        extra = len(corpus_mutations)
    else:
        extra = 0
    # The reader of the retained suites: a verdict printed after a test's own output counts, and a
    # failed, unfinished or absent test does not.
    sample = "\n".join((
        "test a::one ... ok",
        "test a::two ... [zenoh-exam] x", "[zenoh-exam] y", "ok",
        "test a::three ... [zenoh-exam] z", "FAILED",
        "test a::four ... [zenoh-exam] w",
        "test a::five ... ok",
    ))
    if tests_passed(sample) != {"a::one", "a::two", "a::five"}:
        fail("control: the retained-test reader misjudged a passed, failed or unfinished test")
    extra += 1
    # The fixtures themselves are held to the demo contract: a push whose payload is changed is refused.
    # The capture itself is held to the demo contract: a push whose payload differs, a push from
    # another GID, and a push whose timestamp goes back are each refused.
    def flip_payload(raw: bytearray) -> None:
        raw[-1] ^= 1

    def flip_gid(raw: bytearray) -> None:
        raw[-13 - 1] ^= 1

    def timestamp_back(raw: bytearray) -> None:
        start = len(raw) - 12 - 1 - 33
        raw[start + 8 : start + 16] = (-1).to_bytes(8, "little", signed=True)

    original = zenoh_stock_peer.CONNECTS
    refused_captures = 0
    try:
        for label, push, mutate in (
            ("a capture whose push payload differs from the demo sample", STOCK_PUSHES[0], flip_payload),
            ("a capture whose second push comes from another GID", STOCK_PUSHES[1], flip_gid),
            ("a capture whose third push has a timestamp that goes back", STOCK_PUSHES[2], timestamp_back),
        ):
            broken = list(original)
            index = next(i for i, (name, _h) in enumerate(broken) if name == push.split("/", 1)[1])
            name, hexed = broken[index]
            raw = bytearray.fromhex(hexed)
            mutate(raw)
            broken[index] = (name, raw.hex())
            zenoh_stock_peer.CONNECTS = tuple(broken)
            try:
                stock_fixtures()
            except SystemExit:
                refused_captures += 1
                continue
            fail(f"control: {label} was accepted")
        zenoh_stock_peer.CONNECTS = original
        stock_fixtures()
    finally:
        zenoh_stock_peer.CONNECTS = original
    return len(mutations) + refused_captures + extra + handoff_refused

STOCK_DECODED_ENTRY = re.compile(r'\s*\{ hex = "([^"\\]*)";\s+name = "([^"\\]*)" \}\s*')


def stock_decoded_rows(decoded: str, group: str) -> list[tuple[str, str]]:
    """The (name, hex) entries of one group in the decoder's own output, which spells every entry
    one way however the source wrote it. The whole group must be consumed: an entry the reader
    cannot parse is refused, not skipped, so no entry the contract's decoder accepted goes uncounted."""
    start = re.search(rf"\b{group} = \[", decoded)
    if not start:
        fail(f"stock hand-off: the decoded record has no {group} group")
    position, rows = start.end(), []
    if decoded[position:position + 1] == "]":
        return rows
    while True:
        entry = STOCK_DECODED_ENTRY.match(decoded, position)
        if not entry:
            fail(f"stock hand-off: {group} holds an entry the checker cannot read at offset {position}")
        rows.append((entry.group(2), entry.group(1)))
        position = entry.end()
        if decoded[position:position + 1] == "]":
            return rows
        if decoded[position:position + 1] != ";":
            fail(f"stock hand-off: {group} is not a list of entries at offset {position}")
        position += 1


def stock_validate_handoff(path: _Path) -> None:
    """Decode the hand-off with the contract's own decoder; the Rust tests read the same file."""
    # Zutai imports stay inside the project, so the decoder and a copy of the schema sit in one
    # scratch directory under build/, rebuilt from the contract on every call.
    scratch = ZENOH_DECODER.parent
    scratch.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / "contracts" / "zenoh-stock-fixtures" / "v1" / "schema.zt", scratch / "schema.zt")
    ZENOH_DECODER.write_text(
        's ::= import "schema.zt"; env ::= import stdlib.env; load ::= import stdlib.load; '
        "main :: { env : Env; load : Load; } -> Validation DecodeIssue s.Capture ! { * env.GetEffects; * load.ZtiEffects; } "
        '= caps => [ path := env.get caps.env "SLIME_ZENOH_STOCK_FIXTURES_PATH" ?? ""; s.decodeCapture (load.zti caps.load path) ]; main\n'
    )
    try:
        decoded = zutai_cli.evaluate("run", ZENOH_DECODER, input_path=path, env_var="SLIME_ZENOH_STOCK_FIXTURES_PATH")
    except zutai_cli.ZutaiError as error:
        fail(f"stock hand-off does not decode under contracts/zenoh-stock-fixtures/v1: {error}")
    if not decoded.startswith("#valid"):
        fail(f"stock hand-off is refused by contracts/zenoh-stock-fixtures/v1: {decoded[:200]}")
    # The decoder fixes shape and types; the values the schema names are held here, as the other
    # contracts' exams do: the version, the counts per group, the cookie, and the bounds.
    # The field set is closed by the contract's decoder, wherever a field is written; nothing here
    # reads the source layout.
    version = re.search(r"\bformatVersion = (\d+)", decoded)
    if not version or int(version.group(1)) != 1:
        fail("stock hand-off: formatVersion is not 1")
    for group, count in (("connects", 11), ("listens", 8), ("refuse", 15)):
        rows = stock_decoded_rows(decoded, group)
        if len(rows) != count:
            fail(f"stock hand-off: {group} has {len(rows)} rows, the contract fixes {count}")
        for name, hexed in rows:
            if len(name.encode("utf-8")) > 64 or len(hexed) % 2 or len(hexed) // 2 > 512 or not re.fullmatch(r"[0-9a-f]*", hexed):
                fail(f"stock hand-off: {group}/{name} breaks the contract's bounds or is not lowercase hexadecimal")
    cookie = re.search(r'\bcookieHex = "([^"]*)"', decoded)
    if not cookie or cookie.group(1) != zenoh_stock_peer.COOKIE.encode().hex():
        fail("stock hand-off: cookieHex is not the cookie issued for the capture")


def tests_passed(output: str) -> set[str]:
    """Names of the tests libtest reports as ok. With --nocapture a test that prints puts its
    verdict on a line of its own after everything it printed, so a test counts when its line ends
    `... ok`, or when the first bare `ok` or `FAILED` line before the next test line is `ok`."""
    lines = output.splitlines()
    passed: set[str] = set()
    for index, line in enumerate(lines):
        started = re.match(r"^test (\S+) \.\.\. (.*)$", line)
        if not started:
            continue
        name, rest = started.groups()
        if rest == "ok":
            passed.add(name)
        elif rest != "FAILED":
            for later in lines[index + 1:]:
                if later.startswith("test "):
                    break
                if later in ("ok", "FAILED"):
                    if later == "ok":
                        passed.add(name)
                    break
    return passed


def cargo_tests(filters: tuple[str, ...], environment: dict[str, str]) -> tuple[str, str]:
    """One `cargo test` over the given name filters; returns (stdout, combined output)."""
    host = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True)
    target = next(line.split(": ", 1)[1] for line in host.stdout.splitlines() if line.startswith("host: "))
    command = [
        "cargo", "test", "--target", target, "-p", "slime-components", "--no-default-features",
        "--", *filters, "--nocapture", "--test-threads=1",
    ]
    result = subprocess.run(command, cwd=ROOT / "components", capture_output=True, text=True, env=environment)
    output = result.stdout + result.stderr
    if result.returncode != 0:
        _sys.stderr.write(output[-4000:])
        fail(f"{' '.join(command)} exited {result.returncode}")
    results = re.findall(r"test result: (\w+)\. (\d+) passed; (\d+) failed", output)
    if not any(status == "ok" and int(passed) > 0 for status, passed, _ in results) or any(
        status != "ok" or int(failed) for status, _, failed in results
    ):
        fail(f"no passing test result for filters {list(filters)!r}")
    return result.stdout, output


def run_stock() -> list[str]:
    stock_fixtures()
    if not STOCK_CORPUS.is_file():
        fail(f"{STOCK_CORPUS.relative_to(ROOT)} is missing")
    judge_stock_corpus(STOCK_CORPUS.read_text())
    STOCK_FIXTURES.parent.mkdir(parents=True, exist_ok=True)
    STOCK_FIXTURES.write_text(zenoh_stock_peer.fixture_zti())
    stock_validate_handoff(STOCK_FIXTURES)
    environment = {**_os.environ, "ZENOH_STOCK_FIXTURES": str(STOCK_FIXTURES)}
    # The retained suites run in their own process. Their tests print `[zenoh-exam]` lines for the
    # recipes that own them, which are not stock records, so nothing from this process reaches the
    # stock judge; only which tests passed is read, by name, because a filter that matches nothing
    # passes silently.
    _stdout, retained = cargo_tests(
        (STOCK_DECODER_FILTER, STOCK_SESSION_FILTER, STOCK_ENCODE_FILTER, STOCK_LINK_FILTER), environment
    )
    passed = tests_passed(retained)
    missing = [name for name in STOCK_RETAINED_TESTS if name not in passed]
    if missing:
        fail(f"retained tests did not run and pass ({len(missing)} of {len(STOCK_RETAINED_TESTS)}): {', '.join(missing[:4])}")
    # The stock tests run alone, and their evidence is all the stock judge sees.
    stock_stdout, _output = cargo_tests((STOCK_FILTER,), environment)
    return exam_lines(stock_stdout)


def stock_main(controls_only: bool) -> int:
    refused_controls = stock_controls()
    item_cases, item_floor = stock_item_pins()
    positive, refusals_total = judge_stock(stock_good_lines())
    if positive + refusals_total != STOCK_PINNED_CASES:
        fail(f"stock: an honest transcript is {positive + refusals_total} cases, the checker pins {STOCK_PINNED_CASES}")
    if refused_controls < STOCK_PINNED_CONTROLS:
        fail(f"stock: {refused_controls} controls, the checker pins at least {STOCK_PINNED_CONTROLS}")
    # While the item is an active work item, its stored body must say the same. A retired item has no
    # body here, so this comparison is skipped and the pins above are the whole guard.
    if item_cases and item_cases != STOCK_PINNED_CASES:
        fail(f"stock: the admitted item fixes {item_cases} cases, the checker pins {STOCK_PINNED_CASES}")
    if item_floor and item_floor != STOCK_PINNED_CONTROLS:
        fail(f"stock: the admitted item requires {item_floor} controls, the checker pins {STOCK_PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 stock judge: refused {refused_controls} corrupted transcripts")
        return 0
    cases, refusals = judge_stock(run_stock())
    print(f"[zenoh-profile0] slice=stock cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 stock check: the session took every batch a stock Zenoh peer sent and refused what a bounded profile must")
    return 0


LINKS_FILTER = "zenoh_links::"
# The stock-peer exam's own Rust tests, by name. They print the stock transcript the stock judge
# grades, so a link implementation that deletes or renames one, or lets it emit incomplete evidence,
# fails this gate and not only `zenoh_stock_check`.
LINKS_STOCK_TESTS = tuple(f"zenoh_stock::{name}" for name in (
    "alias_id_zero_is_refused_at_its_declaration",
    "an_alias_id_wider_than_a_reference_is_refused_at_its_declaration",
    "an_alias_in_the_receiver_mapping_is_not_resolved",
    "the_constants_are_the_handed_off_record",
    "the_cookie_is_the_captured_one",
    "the_stock_peer_exam",
))
# Everything the stock-peer exam already requires to keep passing, plus its own tests: a fragment
# change edits the decoder, session and link, and the fixed decoder must keep refusing a fragment.
LINKS_RETAINED_TESTS = (*STOCK_RETAINED_TESTS,)
# A mutation of the list above proves the gate would notice a stock test going missing: see links_main.


def links_item_pins() -> tuple[int, int]:
    """The case count and the control floor the admitted links item fixes, read from its stored body,
    so the number the checker reports and the number the acceptance requires cannot drift."""
    for path in sorted((ROOT / ".tasks" / "items").glob("*.md")):
        text = path.read_text()
        if "zenoh_links_check" not in text or "slime-zenoh-profile0-link-limits-" not in text:
            continue
        cases = re.search(r'id = "all-cases-observed";.*?intValue = (\d+);', text, re.S)
        floor = re.search(r'observation = "negativeControlsRefused";.*?lower = (\d+);', text, re.S)
        if cases and floor:
            return int(cases.group(1)), int(floor.group(1))
    return 0, 0


def run_links() -> list[str]:
    # The pinned corpus is judged on this path too, not only by `zenoh_stock_check`: an
    # implementation that removes `transport_fragment` could otherwise drop or alter another pinned
    # refusal and update the Rust corpus count while every named test and the links transcript pass.
    if not STOCK_CORPUS.is_file():
        fail(f"{STOCK_CORPUS.relative_to(ROOT)} is missing")
    judge_stock_corpus(STOCK_CORPUS.read_text())
    environment = dict(_os.environ)
    stock_environment = {**environment, "ZENOH_STOCK_FIXTURES": str(STOCK_FIXTURES)}
    _stdout, retained = cargo_tests(
        (STOCK_DECODER_FILTER, STOCK_SESSION_FILTER, STOCK_ENCODE_FILTER, STOCK_LINK_FILTER), stock_environment
    )
    passed = tests_passed(retained)
    missing = [name for name in LINKS_RETAINED_TESTS if name not in passed]
    if missing:
        fail(f"links: retained tests did not run and pass ({len(missing)} of {len(LINKS_RETAINED_TESTS)}): {', '.join(missing[:4])}")
    # The stock-peer exam's tests run alone, as `run_stock` runs them, and their transcript is
    # judged by the stock judge: all six are required by name and the lines must be the stock exam's.
    stock_stdout, stock_output = cargo_tests((STOCK_FILTER,), stock_environment)
    stock_passed = tests_passed(stock_output)
    stock_missing = [name for name in LINKS_STOCK_TESTS if name not in stock_passed]
    if stock_missing:
        fail(f"links: the stock-peer exam's tests did not run and pass ({len(stock_missing)} of {len(LINKS_STOCK_TESTS)}): {', '.join(stock_missing[:4])}")
    judge_stock(exam_lines(stock_stdout))
    # The links tests run alone, and their evidence is all the links judge sees.
    links_stdout, _output = cargo_tests((LINKS_FILTER,), environment)
    return exam_lines(links_stdout)


def links_main(controls_only: bool) -> int:
    # The corpus judge and its mutations run here as a precondition: this gate relies on them to keep
    # the 100 pinned refused vectors where they are. Their refusals belong to the stock gate's count,
    # so they are not added to this one's.
    stock_controls()
    sample = "\n".join(f"test {name} ... ok" for name in LINKS_STOCK_TESTS[1:])
    if all(name in tests_passed(sample) for name in LINKS_STOCK_TESTS):
        fail("control: a run with a stock-peer exam test missing was read as complete")
    try:
        refused_controls = zenoh_links_exam.all_controls()
        item_cases, item_floor = links_item_pins()
        positive, refusals = zenoh_links_exam.judge(zenoh_links_exam.good_lines())
    except (zenoh_links_exam.LinksError, zenoh_exchange.ExchangeError) as error:
        fail(str(error))
    if positive + refusals != zenoh_links_exam.PINNED_CASES:
        fail(f"links: an honest transcript is {positive + refusals} cases, the checker pins {zenoh_links_exam.PINNED_CASES}")
    if refused_controls < zenoh_links_exam.PINNED_CONTROLS:
        fail(f"links: {refused_controls} controls, the checker pins at least {zenoh_links_exam.PINNED_CONTROLS}")
    # While the item is an active work item, its stored body must say the same. A retired item has no
    # body here, so this comparison is skipped and the pins above are the whole guard.
    if item_cases and item_cases != zenoh_links_exam.PINNED_CASES:
        fail(f"links: the admitted item fixes {item_cases} cases, the checker pins {zenoh_links_exam.PINNED_CASES}")
    if item_floor and item_floor != zenoh_links_exam.PINNED_CONTROLS:
        fail(f"links: the admitted item requires {item_floor} controls, the checker pins {zenoh_links_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 links judge: refused {refused_controls} corrupted records")
        return 0
    stock_fixtures()
    STOCK_FIXTURES.parent.mkdir(parents=True, exist_ok=True)
    STOCK_FIXTURES.write_text(zenoh_stock_peer.fixture_zti())
    try:
        cases, refusals = zenoh_links_exam.judge(run_links())
    except zenoh_links_exam.LinksError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=links cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 links check: a link takes the limits it declares, fragments and reassembles as a stock peer does, and refuses what it must")
    return 0


UNDECLARE_FILTER = "zenoh_undeclare::"
UNDECLARE_FIXTURES = ROOT / "build" / "zenoh-undeclare" / "fixtures.zti"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
UNDECLARE_TESTS = tuple(f"zenoh_undeclare::{name}" for name in (
    "the_constants_are_the_handed_off_record",
    "the_stock_peer_undeclare_exam",
))


def run_undeclare() -> list[str]:
    # The pinned corpus and the stock-peer exam are judged on this path too: an implementation that
    # accepts the bare undeclaration by loosening the decoder could otherwise move a pinned refusal or
    # a stock case while every undeclare test passes.
    if not STOCK_CORPUS.is_file():
        fail(f"{STOCK_CORPUS.relative_to(ROOT)} is missing")
    judge_stock_corpus(STOCK_CORPUS.read_text())
    stock_fixtures()
    STOCK_FIXTURES.parent.mkdir(parents=True, exist_ok=True)
    STOCK_FIXTURES.write_text(zenoh_stock_peer.fixture_zti())
    UNDECLARE_FIXTURES.parent.mkdir(parents=True, exist_ok=True)
    UNDECLARE_FIXTURES.write_text(zenoh_undeclare_exam.fixture_zti())
    try:
        zenoh_undeclare_exam.validate_handoff(UNDECLARE_FIXTURES.read_text())
    except zenoh_undeclare_exam.UndeclareError as error:
        fail(str(error))
    environment = {**_os.environ, "ZENOH_STOCK_FIXTURES": str(STOCK_FIXTURES), "ZENOH_UNDECLARE_FIXTURES": str(UNDECLARE_FIXTURES)}
    _stdout, retained = cargo_tests(
        (STOCK_DECODER_FILTER, STOCK_SESSION_FILTER, STOCK_ENCODE_FILTER, STOCK_LINK_FILTER), environment
    )
    passed = tests_passed(retained)
    missing = [name for name in LINKS_RETAINED_TESTS if name not in passed]
    if missing:
        fail(f"undeclare: retained tests did not run and pass ({len(missing)} of {len(LINKS_RETAINED_TESTS)}): {', '.join(missing[:4])}")
    stock_stdout, stock_output = cargo_tests((STOCK_FILTER,), environment)
    stock_passed = tests_passed(stock_output)
    stock_missing = [name for name in LINKS_STOCK_TESTS if name not in stock_passed]
    if stock_missing:
        fail(f"undeclare: the stock-peer exam's tests did not run and pass ({len(stock_missing)} of {len(LINKS_STOCK_TESTS)}): {', '.join(stock_missing[:4])}")
    judge_stock(exam_lines(stock_stdout))
    undeclare_stdout, undeclare_output = cargo_tests((UNDECLARE_FILTER,), environment)
    undeclare_passed = tests_passed(undeclare_output)
    undeclare_missing = [name for name in UNDECLARE_TESTS if name not in undeclare_passed]
    if undeclare_missing:
        fail(f"undeclare: the exam's tests did not run and pass ({len(undeclare_missing)} of {len(UNDECLARE_TESTS)}): {', '.join(undeclare_missing[:4])}")
    return exam_lines(undeclare_stdout)


def undeclare_main(controls_only: bool) -> int:
    # The stock corpus judge and its mutations run here as a precondition, as they do for `--slice links`:
    # this gate relies on them to keep the pinned refused vectors where they are, and their refusals
    # belong to the stock gate's count, not to this one's.
    stock_controls()
    sample = "\n".join(f"test {name} ... ok" for name in UNDECLARE_TESTS[1:])
    if all(name in tests_passed(sample) for name in UNDECLARE_TESTS):
        fail("control: a run with an undeclare exam test missing was read as complete")
    try:
        refused_controls = zenoh_undeclare_exam.all_controls()
        item_cases, item_controls = zenoh_undeclare_exam.item_pins()
        positive, refusals = zenoh_undeclare_exam.judge(zenoh_undeclare_exam.good_lines())
    except zenoh_undeclare_exam.UndeclareError as error:
        fail(str(error))
    if positive + refusals != zenoh_undeclare_exam.PINNED_CASES:
        fail(f"undeclare: an honest transcript is {positive + refusals} cases, the checker pins {zenoh_undeclare_exam.PINNED_CASES}")
    if refused_controls != zenoh_undeclare_exam.PINNED_CONTROLS:
        fail(f"undeclare: {refused_controls} controls, the checker pins {zenoh_undeclare_exam.PINNED_CONTROLS}")
    # While the item is an active work item, its stored body must say the same. A retired item has no
    # body here, so this comparison is skipped and the pins above are the whole guard.
    if item_cases and item_cases != zenoh_undeclare_exam.PINNED_CASES:
        fail(f"undeclare: the admitted item fixes {item_cases} cases, the checker pins {zenoh_undeclare_exam.PINNED_CASES}")
    if item_controls and item_controls != zenoh_undeclare_exam.PINNED_CONTROLS:
        fail(f"undeclare: the admitted item requires {item_controls} controls, the checker pins {zenoh_undeclare_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 undeclare judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = zenoh_undeclare_exam.judge(run_undeclare())
    except zenoh_undeclare_exam.UndeclareError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=undeclare cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 undeclare check: the session carried the queries a stock Zenoh peer sends and answers, and refused every variant of them the profile must")
    return 0


QUERIES_FILTER = "zenoh_queries::"
QUERIES_FIXTURES = ROOT / "build" / "zenoh-queries" / "fixtures.zti"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
QUERIES_TESTS = tuple(f"zenoh_queries::{name}" for name in (
    "the_constants_are_the_handed_off_record",
    "the_stock_peer_queries_exam",
))


def run_queries() -> list[str]:
    # The pinned corpus and the stock-peer exam are judged on this path too: an implementation that
    # accepts the bare undeclaration by loosening the decoder could otherwise move a pinned refusal or
    # a stock case while every queries test passes.
    if not STOCK_CORPUS.is_file():
        fail(f"{STOCK_CORPUS.relative_to(ROOT)} is missing")
    judge_stock_corpus(STOCK_CORPUS.read_text())
    stock_fixtures()
    STOCK_FIXTURES.parent.mkdir(parents=True, exist_ok=True)
    STOCK_FIXTURES.write_text(zenoh_stock_peer.fixture_zti())
    QUERIES_FIXTURES.parent.mkdir(parents=True, exist_ok=True)
    QUERIES_FIXTURES.write_text(zenoh_queries_exam.fixture_zti())
    try:
        zenoh_queries_exam.validate_handoff(QUERIES_FIXTURES.read_text())
    except zenoh_queries_exam.QueriesError as error:
        fail(str(error))
    environment = {**_os.environ, "ZENOH_STOCK_FIXTURES": str(STOCK_FIXTURES), "ZENOH_QUERIES_FIXTURES": str(QUERIES_FIXTURES)}
    _stdout, retained = cargo_tests(
        (STOCK_DECODER_FILTER, STOCK_SESSION_FILTER, STOCK_ENCODE_FILTER, STOCK_LINK_FILTER), environment
    )
    passed = tests_passed(retained)
    missing = [name for name in LINKS_RETAINED_TESTS if name not in passed]
    if missing:
        fail(f"queries: retained tests did not run and pass ({len(missing)} of {len(LINKS_RETAINED_TESTS)}): {', '.join(missing[:4])}")
    stock_stdout, stock_output = cargo_tests((STOCK_FILTER,), environment)
    stock_passed = tests_passed(stock_output)
    stock_missing = [name for name in LINKS_STOCK_TESTS if name not in stock_passed]
    if stock_missing:
        fail(f"queries: the stock-peer exam's tests did not run and pass ({len(stock_missing)} of {len(LINKS_STOCK_TESTS)}): {', '.join(stock_missing[:4])}")
    judge_stock(exam_lines(stock_stdout))
    queries_stdout, queries_output = cargo_tests((QUERIES_FILTER,), environment)
    queries_passed = tests_passed(queries_output)
    queries_missing = [name for name in QUERIES_TESTS if name not in queries_passed]
    if queries_missing:
        fail(f"queries: the exam's tests did not run and pass ({len(queries_missing)} of {len(QUERIES_TESTS)}): {', '.join(queries_missing[:4])}")
    return exam_lines(queries_stdout)


def queries_main(controls_only: bool) -> int:
    # The stock corpus judge and its mutations run here as a precondition, as they do for `--slice links`:
    # this gate relies on them to keep the pinned refused vectors where they are, and their refusals
    # belong to the stock gate's count, not to this one's.
    stock_controls()
    sample = "\n".join(f"test {name} ... ok" for name in QUERIES_TESTS[1:])
    if all(name in tests_passed(sample) for name in QUERIES_TESTS):
        fail("control: a run with a queries exam test missing was read as complete")
    try:
        refused_controls = zenoh_queries_exam.all_controls()
        item_cases, item_controls = zenoh_queries_exam.item_pins()
        positive, refusals = zenoh_queries_exam.judge(zenoh_queries_exam.good_lines())
    except zenoh_queries_exam.QueriesError as error:
        fail(str(error))
    if positive + refusals != zenoh_queries_exam.PINNED_CASES:
        fail(f"queries: an honest transcript is {positive + refusals} cases, the checker pins {zenoh_queries_exam.PINNED_CASES}")
    if refused_controls != zenoh_queries_exam.PINNED_CONTROLS:
        fail(f"queries: {refused_controls} controls, the checker pins {zenoh_queries_exam.PINNED_CONTROLS}")
    # While the item is an active work item, its stored body must say the same. A retired item has no
    # body here, so this comparison is skipped and the pins above are the whole guard.
    if item_cases and item_cases != zenoh_queries_exam.PINNED_CASES:
        fail(f"queries: the admitted item fixes {item_cases} cases, the checker pins {zenoh_queries_exam.PINNED_CASES}")
    if item_controls and item_controls != zenoh_queries_exam.PINNED_CONTROLS:
        fail(f"queries: the admitted item requires {item_controls} controls, the checker pins {zenoh_queries_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 queries judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = zenoh_queries_exam.judge(run_queries())
    except zenoh_queries_exam.QueriesError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=queries cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 queries check: the session carried the queries a stock Zenoh peer sends and answers, and refused every variant of them the profile must")
    return 0


TOKENS_FILTER = "zenoh_tokens::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
TOKENS_TESTS = tuple(f"zenoh_tokens::{name}" for name in (
    "the_peer_tokens_exam",
))


def run_tokens() -> list[str]:
    # The pinned corpus is judged on this path too: an implementation that takes a token by loosening the
    # decoder could otherwise move a pinned refusal while the tokens test passes.
    if not STOCK_CORPUS.is_file():
        fail(f"{STOCK_CORPUS.relative_to(ROOT)} is missing")
    judge_stock_corpus(STOCK_CORPUS.read_text())
    try:
        zenoh_tokens_exam.reference_agrees()
    except zenoh_tokens_exam.TokensError as error:
        fail(str(error))
    environment = {**_os.environ, zenoh_tokens_exam.FRAMES_VARIABLE: zenoh_tokens_exam.handoff()}
    stdout, output = cargo_tests((TOKENS_FILTER,), environment)
    passed = tests_passed(output)
    missing = [name for name in TOKENS_TESTS if name not in passed]
    if missing:
        fail(f"tokens: the exam's tests did not run and pass ({len(missing)} of {len(TOKENS_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines(stdout)


def tokens_main(controls_only: bool) -> int:
    stock_controls()
    sample = "\n".join(f"test {name} ... ok" for name in TOKENS_TESTS[1:])
    if all(name in tests_passed(sample) for name in TOKENS_TESTS):
        fail("control: a run with a tokens exam test missing was read as complete")
    try:
        refused_controls = zenoh_tokens_exam.all_controls()
        item_cases, item_controls = zenoh_tokens_exam.item_pins()
        positive, refusals = zenoh_tokens_exam.judge(zenoh_tokens_exam.good_lines())
    except zenoh_tokens_exam.TokensError as error:
        fail(str(error))
    if positive + refusals != zenoh_tokens_exam.PINNED_CASES:
        fail(f"tokens: an honest transcript is {positive + refusals} cases, the checker pins {zenoh_tokens_exam.PINNED_CASES}")
    if refused_controls != zenoh_tokens_exam.PINNED_CONTROLS:
        fail(f"tokens: {refused_controls} controls, the checker pins {zenoh_tokens_exam.PINNED_CONTROLS}")
    if item_cases and item_cases != zenoh_tokens_exam.PINNED_CASES:
        fail(f"tokens: the admitted item fixes {item_cases} cases, the checker pins {zenoh_tokens_exam.PINNED_CASES}")
    if item_controls and item_controls != zenoh_tokens_exam.PINNED_CONTROLS:
        fail(f"tokens: the admitted item requires {item_controls} controls, the checker pins {zenoh_tokens_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 tokens judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = zenoh_tokens_exam.judge(run_tokens())
    except zenoh_tokens_exam.TokensError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=tokens cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 tokens check: the session decoded the token declarations and INTERESTs a stock Zenoh peer writes, tracked them by id, and refused every variant of them the profile must")
    return 0


RMW_FILTER = "zenoh_rmw::"
RMW_FIXTURES = ROOT / "build" / "zenoh-rmw" / "fixtures.zti"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_TESTS = tuple(f"zenoh_rmw::{name}" for name in (
    "the_constants_are_the_handed_off_record",
    "the_rmw_peer_exam",
))


def run_rmw() -> list[str]:
    # The pinned corpus, the stock-peer exam and the undeclare exam are judged on this path too: an
    # implementation that accepts the graph by loosening the decoder could otherwise move a pinned
    # refusal or a stock case while every rmw test passes.
    if not STOCK_CORPUS.is_file():
        fail(f"{STOCK_CORPUS.relative_to(ROOT)} is missing")
    judge_stock_corpus(STOCK_CORPUS.read_text())
    stock_fixtures()
    STOCK_FIXTURES.parent.mkdir(parents=True, exist_ok=True)
    STOCK_FIXTURES.write_text(zenoh_stock_peer.fixture_zti())
    UNDECLARE_FIXTURES.parent.mkdir(parents=True, exist_ok=True)
    UNDECLARE_FIXTURES.write_text(zenoh_undeclare_exam.fixture_zti())
    RMW_FIXTURES.parent.mkdir(parents=True, exist_ok=True)
    RMW_FIXTURES.write_text(zenoh_rmw_exam.fixture_zti())
    try:
        zenoh_rmw_exam.validate_handoff(RMW_FIXTURES.read_text())
    except zenoh_rmw_exam.RmwError as error:
        fail(str(error))
    environment = {
        **_os.environ,
        "ZENOH_STOCK_FIXTURES": str(STOCK_FIXTURES),
        "ZENOH_UNDECLARE_FIXTURES": str(UNDECLARE_FIXTURES),
        "ZENOH_RMW_FIXTURES": str(RMW_FIXTURES),
    }
    _stdout, retained = cargo_tests(
        (STOCK_DECODER_FILTER, STOCK_SESSION_FILTER, STOCK_ENCODE_FILTER, STOCK_LINK_FILTER), environment
    )
    passed = tests_passed(retained)
    missing = [name for name in LINKS_RETAINED_TESTS if name not in passed]
    if missing:
        fail(f"rmw: retained tests did not run and pass ({len(missing)} of {len(LINKS_RETAINED_TESTS)}): {', '.join(missing[:4])}")
    stock_stdout, stock_output = cargo_tests((STOCK_FILTER,), environment)
    stock_passed = tests_passed(stock_output)
    stock_missing = [name for name in LINKS_STOCK_TESTS if name not in stock_passed]
    if stock_missing:
        fail(f"rmw: the stock-peer exam's tests did not run and pass ({len(stock_missing)} of {len(LINKS_STOCK_TESTS)}): {', '.join(stock_missing[:4])}")
    judge_stock(exam_lines(stock_stdout))
    undeclare_stdout, undeclare_output = cargo_tests((UNDECLARE_FILTER,), environment)
    undeclare_passed = tests_passed(undeclare_output)
    undeclare_missing = [name for name in UNDECLARE_TESTS if name not in undeclare_passed]
    if undeclare_missing:
        fail(f"rmw: the undeclare exam's tests did not run and pass ({len(undeclare_missing)} of {len(UNDECLARE_TESTS)}): {', '.join(undeclare_missing[:4])}")
    try:
        zenoh_undeclare_exam.judge(exam_lines(undeclare_stdout))
    except zenoh_undeclare_exam.UndeclareError as error:
        fail(str(error))
    rmw_stdout, rmw_output = cargo_tests((RMW_FILTER,), environment)
    rmw_passed = tests_passed(rmw_output)
    rmw_missing = [name for name in RMW_TESTS if name not in rmw_passed]
    if rmw_missing:
        fail(f"rmw: the exam's tests did not run and pass ({len(rmw_missing)} of {len(RMW_TESTS)}): {', '.join(rmw_missing[:4])}")
    return exam_lines(rmw_stdout)


def rmw_main(controls_only: bool) -> int:
    # The neighbours' judges and their mutations run here as a precondition, as they do for
    # `--slice undeclare`: this gate relies on them to keep the pinned refusals where they are, and their
    # refusals belong to their own gates' counts, not to this one's.
    stock_controls()
    try:
        zenoh_undeclare_exam.all_controls()
    except zenoh_undeclare_exam.UndeclareError as error:
        fail(str(error))
    sample = "\n".join(f"test {name} ... ok" for name in RMW_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_TESTS):
        fail("control: a run with an rmw exam test missing was read as complete")
    try:
        refused_controls = zenoh_rmw_exam.all_controls()
        item_cases, item_controls = zenoh_rmw_exam.item_pins()
        positive, refusals = zenoh_rmw_exam.judge(zenoh_rmw_exam.good_lines())
    except zenoh_rmw_exam.RmwError as error:
        fail(str(error))
    if positive + refusals != zenoh_rmw_exam.PINNED_CASES:
        fail(f"rmw: an honest transcript is {positive + refusals} cases, the checker pins {zenoh_rmw_exam.PINNED_CASES}")
    if refused_controls != zenoh_rmw_exam.PINNED_CONTROLS:
        fail(f"rmw: {refused_controls} controls, the checker pins {zenoh_rmw_exam.PINNED_CONTROLS}")
    # While the item is open, its stored predicates must say the same. A retired item has no body here, so
    # this comparison is skipped and the pins above are the whole guard.
    if item_cases and item_cases != zenoh_rmw_exam.PINNED_CASES:
        fail(f"rmw: the item fixes {item_cases} cases, the checker pins {zenoh_rmw_exam.PINNED_CASES}")
    if item_controls and item_controls != zenoh_rmw_exam.PINNED_CONTROLS:
        fail(f"rmw: the item requires {item_controls} controls, the checker pins {zenoh_rmw_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = zenoh_rmw_exam.judge(run_rmw())
    except zenoh_rmw_exam.RmwError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw check: the session took the graph an rmw_zenoh peer declares and refused every variant of it the profile must")
    return 0


RMW_GRAPH_FILTER = "zenoh_rmw_graph::"
RMW_GRAPH_FIXTURES = ROOT / "build" / "zenoh-rmw-graph" / "fixtures.zti"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_GRAPH_TESTS = tuple(f"zenoh_rmw_graph::{name}" for name in (
    "the_constants_are_the_handed_off_record",
    "the_rmw_graph_exam",
))


def run_rmw_graph() -> list[str]:
    # The session exam runs first and is judged on this path: a graph built on a session that no longer
    # takes the peer's declarations proves nothing, and the session exam's own pins stay where they are.
    session_lines = run_rmw()
    try:
        zenoh_rmw_exam.judge(session_lines)
    except zenoh_rmw_exam.RmwError as error:
        fail(str(error))
    RMW_GRAPH_FIXTURES.parent.mkdir(parents=True, exist_ok=True)
    RMW_GRAPH_FIXTURES.write_text(zenoh_rmw_graph_exam.fixture_zti())
    try:
        zenoh_rmw_graph_exam.validate_handoff(RMW_GRAPH_FIXTURES.read_text())
    except zenoh_rmw_graph_exam.GraphExamError as error:
        fail(str(error))
    environment = {**_os.environ, "ZENOH_RMW_FIXTURES": str(RMW_FIXTURES), "ZENOH_RMW_GRAPH_FIXTURES": str(RMW_GRAPH_FIXTURES)}
    graph_stdout, graph_output = cargo_tests((RMW_GRAPH_FILTER,), environment)
    graph_passed = tests_passed(graph_output)
    graph_missing = [name for name in RMW_GRAPH_TESTS if name not in graph_passed]
    if graph_missing:
        fail(f"rmw-graph: the exam's tests did not run and pass ({len(graph_missing)} of {len(RMW_GRAPH_TESTS)}): {', '.join(graph_missing[:4])}")
    return exam_lines_graph(graph_stdout)


def exam_lines_graph(output: str) -> list[str]:
    """The `[zenoh-exam] graph ...` lines of a run, with the marker removed.

    With `--nocapture`, libtest starts a test's output on the line that names the test, as in
    `test zenoh_rmw_graph::the_rmw_graph_exam ... [zenoh-exam] graph entity ...`, so the marker is searched
    for in each line and not matched at its start, as `exam_lines` does.
    """
    return [line for line in exam_lines(output) if line.startswith("graph ")]


def rmw_graph_main(controls_only: bool) -> int:
    # The session exam's judge and its mutations run here as a precondition; their refusals belong to
    # the session gate's count, not to this one's.
    try:
        zenoh_rmw_exam.all_controls()
    except zenoh_rmw_exam.RmwError as error:
        fail(str(error))
    sample = "\n".join(f"test {name} ... ok" for name in RMW_GRAPH_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_GRAPH_TESTS):
        fail("control: a run with an rmw-graph exam test missing was read as complete")
    try:
        refused_controls = zenoh_rmw_graph_exam.all_controls()
        item_cases, item_controls = zenoh_rmw_graph_exam.item_pins()
        positive, refusals = zenoh_rmw_graph_exam.judge(zenoh_rmw_graph_exam.good_lines())
    except zenoh_rmw_graph_exam.GraphExamError as error:
        fail(str(error))
    if positive + refusals != zenoh_rmw_graph_exam.PINNED_CASES:
        fail(f"rmw-graph: an honest transcript is {positive + refusals} cases, the checker pins {zenoh_rmw_graph_exam.PINNED_CASES}")
    if refused_controls != zenoh_rmw_graph_exam.PINNED_CONTROLS:
        fail(f"rmw-graph: {refused_controls} controls, the checker pins {zenoh_rmw_graph_exam.PINNED_CONTROLS}")
    if item_cases and item_cases != zenoh_rmw_graph_exam.PINNED_CASES:
        fail(f"rmw-graph: the item fixes {item_cases} cases, the checker pins {zenoh_rmw_graph_exam.PINNED_CASES}")
    if item_controls and item_controls != zenoh_rmw_graph_exam.PINNED_CONTROLS:
        fail(f"rmw-graph: the item requires {item_controls} controls, the checker pins {zenoh_rmw_graph_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-graph judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = zenoh_rmw_graph_exam.judge(run_rmw_graph())
    except zenoh_rmw_graph_exam.GraphExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-graph cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-graph check: the graph held the entities an rmw_zenoh peer's tokens declare and refused every token it must")
    return 0


RMW_LINK_FILTER = "zenoh_rmw_link::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_LINK_TESTS = tuple(f"zenoh_rmw_link::{name}" for name in (
    "the_graph_link_exam",
))


def exam_lines_link(output: str) -> list[str]:
    """The `[zenoh-exam] link ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("link ")]


def run_rmw_link() -> list[str]:
    # The session exam and the graph exam run first and are judged on this path: a link built on a session
    # or a graph that no longer takes the peer's declarations proves nothing.
    graph_lines = run_rmw_graph()
    try:
        zenoh_rmw_graph_exam.judge(graph_lines)
    except zenoh_rmw_graph_exam.GraphExamError as error:
        fail(str(error))
    environment = {**_os.environ, "ZENOH_RMW_FIXTURES": str(RMW_FIXTURES), "ZENOH_RMW_GRAPH_FIXTURES": str(RMW_GRAPH_FIXTURES)}
    link_stdout, link_output = cargo_tests((RMW_LINK_FILTER,), environment)
    link_passed = tests_passed(link_output)
    link_missing = [name for name in RMW_LINK_TESTS if name not in link_passed]
    if link_missing:
        fail(f"rmw-link: the exam's tests did not run and pass ({len(link_missing)} of {len(RMW_LINK_TESTS)}): {', '.join(link_missing[:4])}")
    return exam_lines_link(link_stdout)


def rmw_link_main(controls_only: bool) -> int:
    # The neighbours' judges and their mutations run here as a precondition; their refusals belong to their
    # own gates' counts, not to this one's.
    try:
        zenoh_rmw_exam.all_controls()
        zenoh_rmw_graph_exam.all_controls()
    except (zenoh_rmw_exam.RmwError, zenoh_rmw_graph_exam.GraphExamError) as error:
        fail(str(error))
    sample = "\n".join(f"test {name} ... ok" for name in RMW_LINK_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_LINK_TESTS):
        fail("control: a run with an rmw-link exam test missing was read as complete")
    try:
        refused_controls = zenoh_rmw_link_exam.all_controls()
        item_cases, item_controls = zenoh_rmw_link_exam.item_pins()
        positive, refusals = zenoh_rmw_link_exam.judge(zenoh_rmw_link_exam.good_lines())
    except zenoh_rmw_link_exam.LinkExamError as error:
        fail(str(error))
    if positive + refusals != zenoh_rmw_link_exam.PINNED_CASES:
        fail(f"rmw-link: an honest transcript is {positive + refusals} cases, the checker pins {zenoh_rmw_link_exam.PINNED_CASES}")
    if refused_controls != zenoh_rmw_link_exam.PINNED_CONTROLS:
        fail(f"rmw-link: {refused_controls} controls, the checker pins {zenoh_rmw_link_exam.PINNED_CONTROLS}")
    if item_cases and item_cases != zenoh_rmw_link_exam.PINNED_CASES:
        fail(f"rmw-link: the item fixes {item_cases} cases, the checker pins {zenoh_rmw_link_exam.PINNED_CASES}")
    if item_controls and item_controls != zenoh_rmw_link_exam.PINNED_CONTROLS:
        fail(f"rmw-link: the item requires {item_controls} controls, the checker pins {zenoh_rmw_link_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-link judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = zenoh_rmw_link_exam.judge(run_rmw_link())
    except zenoh_rmw_link_exam.LinkExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-link cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-link check: the graph link carried the sessions of an rmw_zenoh peer three ways and ended on every fault it must")
    return 0


RMW_DATA_FILTER = "zenoh_rmw_data::"
RMW_DATA_FIXTURES = ROOT / "build" / "zenoh-rmw-data" / "fixtures.zti"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_DATA_TESTS = tuple(f"zenoh_rmw_data::{name}" for name in (
    "the_data_exam",
))


def exam_lines_data(output: str) -> list[str]:
    """The `[zenoh-exam] data ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("data ")]


def run_rmw_data() -> list[str]:
    # The graph exam runs first and is judged on this path: a data session built on a graph session that no
    # longer takes the peer's declarations proves nothing.
    graph_lines = run_rmw_graph()
    try:
        zenoh_rmw_graph_exam.judge(graph_lines)
    except zenoh_rmw_graph_exam.GraphExamError as error:
        fail(str(error))
    RMW_DATA_FIXTURES.parent.mkdir(parents=True, exist_ok=True)
    RMW_DATA_FIXTURES.write_text(zenoh_rmw_data_exam.fixture_zti())
    try:
        zenoh_rmw_data_exam.validate_handoff(RMW_DATA_FIXTURES.read_text())
    except zenoh_rmw_data_exam.DataExamError as error:
        fail(str(error))
    environment = {
        **_os.environ,
        "ZENOH_RMW_FIXTURES": str(RMW_FIXTURES),
        "ZENOH_RMW_GRAPH_FIXTURES": str(RMW_GRAPH_FIXTURES),
        "ZENOH_RMW_DATA_FIXTURES": str(RMW_DATA_FIXTURES),
    }
    data_stdout, data_output = cargo_tests((RMW_DATA_FILTER,), environment)
    data_passed = tests_passed(data_output)
    data_missing = [name for name in RMW_DATA_TESTS if name not in data_passed]
    if data_missing:
        fail(f"rmw-data: the exam's tests did not run and pass ({len(data_missing)} of {len(RMW_DATA_TESTS)}): {', '.join(data_missing[:4])}")
    return exam_lines_data(data_stdout)


def rmw_data_main(controls_only: bool) -> int:
    try:
        zenoh_rmw_exam.all_controls()
        zenoh_rmw_graph_exam.all_controls()
    except (zenoh_rmw_exam.RmwError, zenoh_rmw_graph_exam.GraphExamError) as error:
        fail(str(error))
    sample = "\n".join(f"test {name} ... ok" for name in RMW_DATA_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_DATA_TESTS):
        fail("control: a run with an rmw-data exam test missing was read as complete")
    try:
        refused_controls = zenoh_rmw_data_exam.all_controls()
        item_cases, item_controls = zenoh_rmw_data_exam.item_pins()
        positive, refusals = zenoh_rmw_data_exam.judge(zenoh_rmw_data_exam.good_lines())
    except zenoh_rmw_data_exam.DataExamError as error:
        fail(str(error))
    if positive + refusals != zenoh_rmw_data_exam.PINNED_CASES:
        fail(f"rmw-data: an honest transcript is {positive + refusals} cases, the checker pins {zenoh_rmw_data_exam.PINNED_CASES}")
    if refused_controls != zenoh_rmw_data_exam.PINNED_CONTROLS:
        fail(f"rmw-data: {refused_controls} controls, the checker pins {zenoh_rmw_data_exam.PINNED_CONTROLS}")
    if item_cases and item_cases != zenoh_rmw_data_exam.PINNED_CASES:
        fail(f"rmw-data: the item fixes {item_cases} cases, the checker pins {zenoh_rmw_data_exam.PINNED_CASES}")
    if item_controls and item_controls != zenoh_rmw_data_exam.PINNED_CONTROLS:
        fail(f"rmw-data: the item requires {item_controls} controls, the checker pins {zenoh_rmw_data_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-data judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = zenoh_rmw_data_exam.judge(run_rmw_data())
    except zenoh_rmw_data_exam.DataExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-data cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-data check: the graph session delivered the samples of an rmw_zenoh talker and wrote the Puts a listener asked for")
    return 0


RMW_DATA_LINK_FILTER = "zenoh_rmw_data_link::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_DATA_LINK_TESTS = tuple(f"zenoh_rmw_data_link::{name}" for name in (
    "the_data_link_exam",
))


def exam_lines_data_link(output: str) -> list[str]:
    """The `[zenoh-exam] datalink ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("datalink ")]


def run_rmw_data_link() -> list[str]:
    # The data exam and the link exam run first and are judged on this path: a data link built on a session or a
    # link whose own exam no longer passes proves nothing.
    try:
        zenoh_rmw_data_exam.judge(run_rmw_data())
        zenoh_rmw_link_exam.judge(run_rmw_link())
    except (zenoh_rmw_data_exam.DataExamError, zenoh_rmw_link_exam.LinkExamError) as error:
        fail(str(error))
    environment = {
        **_os.environ,
        "ZENOH_RMW_FIXTURES": str(RMW_FIXTURES),
        "ZENOH_RMW_GRAPH_FIXTURES": str(RMW_GRAPH_FIXTURES),
        "ZENOH_RMW_DATA_FIXTURES": str(RMW_DATA_FIXTURES),
    }
    stdout, output = cargo_tests((RMW_DATA_LINK_FILTER,), environment)
    passed = tests_passed(output)
    missing = [name for name in RMW_DATA_LINK_TESTS if name not in passed]
    if missing:
        fail(f"rmw-data-link: the exam's tests did not run and pass ({len(missing)} of {len(RMW_DATA_LINK_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_data_link(stdout)


RMW_CLIENT_FILTER = "zenoh_profile0::client_tests::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_CLIENT_TESTS = tuple(f"zenoh_profile0::client_tests::{name}" for name in (
    "the_client_exam",
))


def exam_lines_client(output: str) -> list[str]:
    """The `[zenoh-exam] client ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("client ")]


def run_rmw_client() -> list[str]:
    # The captures reach the Rust test only through this variable, one run to a line: name, INIT_SYN, INIT_ACK, OPEN_ACK.
    environment = {**_os.environ, "ZENOH_RMW_ROUTER_RUNS": "\n".join(" ".join(run) for run in zenoh_rmw_router.RUNS)}
    stdout, output = cargo_tests((RMW_CLIENT_FILTER,), environment)
    passed = tests_passed(output)
    missing = [name for name in RMW_CLIENT_TESTS if name not in passed]
    if missing:
        fail(f"rmw-client: the exam's tests did not run and pass ({len(missing)} of {len(RMW_CLIENT_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_client(stdout)


def rmw_client_main(controls_only: bool) -> int:
    sample = "\n".join(f"test {name} ... ok" for name in RMW_CLIENT_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_CLIENT_TESTS):
        fail("control: a run with an rmw-client exam test missing was read as complete")
    exam = zenoh_rmw_client_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.ClientExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-client: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-client: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-client: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-client: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-client judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_client())
    except exam.ClientExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-client cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-client check: a client-role connector opened a session with the captured handshakes of rmw_zenohd, and a session with no client role still refused them")
    return 0


RMW_ROUTER_LINK_FILTER = "zenoh_link::router_tests::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_ROUTER_LINK_TESTS = tuple(f"zenoh_link::router_tests::{name}" for name in (
    "the_router_link_exam",
))


def exam_lines_router_link(output: str) -> list[str]:
    """The `[zenoh-exam] routerlink ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("routerlink ")]


def run_rmw_router_link() -> list[str]:
    # The client exam runs first and is judged on this path: a link with the client role built on a session
    # that no longer takes a router's INIT_ACK proves nothing.
    try:
        zenoh_rmw_client_exam.judge(run_rmw_client())
    except zenoh_rmw_client_exam.ClientExamError as error:
        fail(str(error))
    # The captures reach the Rust test only through this variable, one run to a line: name, INIT_SYN, INIT_ACK,
    # OPEN_ACK and the four forwarded FRAMEs.
    rows = ("\n".join(" ".join((name, syn, ack, open_ack, *forwarded)) for name, syn, ack, open_ack, forwarded in zenoh_rmw_router_data.RUNS))
    stdout, output = cargo_tests((RMW_ROUTER_LINK_FILTER,), {**_os.environ, "ZENOH_RMW_ROUTER_DATA_RUNS": rows})
    passed = tests_passed(output)
    missing = [name for name in RMW_ROUTER_LINK_TESTS if name not in passed]
    if missing:
        fail(f"rmw-router-link: the exam's tests did not run and pass ({len(missing)} of {len(RMW_ROUTER_LINK_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_router_link(stdout)


def rmw_router_link_main(controls_only: bool) -> int:
    try:
        zenoh_rmw_client_exam.all_controls()
    except zenoh_rmw_client_exam.ClientExamError as error:
        fail(str(error))
    sample = "\n".join(f"test {name} ... ok" for name in RMW_ROUTER_LINK_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_ROUTER_LINK_TESTS):
        fail("control: a run with an rmw-router-link exam test missing was read as complete")
    exam = zenoh_rmw_router_link_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.RouterLinkExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-router-link: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-router-link: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-router-link: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-router-link: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-router-link judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_router_link())
    except exam.RouterLinkExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-router-link cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-router-link check: a client-role link subscribed through the captured handshakes of rmw_zenohd and delivered the samples the router forwarded, and the plain decoder still refused its timestamp without the role")
    return 0


RMW_GRAPH_CLIENT_FILTER = "zenoh_rmw_link::client_tests::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_GRAPH_CLIENT_TESTS = tuple(f"zenoh_rmw_link::client_tests::{name}" for name in (
    "the_graph_client_exam",
))


def exam_lines_graph_client(output: str) -> list[str]:
    """The `[zenoh-exam] graphclient ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("graphclient ")]


def run_rmw_graph_client() -> list[str]:
    # The plain client-role link is judged first on this path: a graph link held to its bytes proves nothing if the
    # reference it is held to no longer matches the router.
    try:
        zenoh_rmw_router_link_exam.judge(run_rmw_router_link())
    except zenoh_rmw_router_link_exam.RouterLinkExamError as error:
        fail(str(error))
    # The captures reach the Rust test only through this variable, one run to a line: name, INIT_SYN, INIT_ACK,
    # OPEN_ACK and the four forwarded FRAMEs.
    rows = ("\n".join(" ".join((name, syn, ack, open_ack, *forwarded)) for name, syn, ack, open_ack, forwarded in zenoh_rmw_router_data.RUNS))
    stdout, output = cargo_tests((RMW_GRAPH_CLIENT_FILTER,), {**_os.environ, "ZENOH_RMW_ROUTER_DATA_RUNS": rows})
    passed = tests_passed(output)
    missing = [name for name in RMW_GRAPH_CLIENT_TESTS if name not in passed]
    if missing:
        fail(f"rmw-graph-client: the exam's tests did not run and pass ({len(missing)} of {len(RMW_GRAPH_CLIENT_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_graph_client(stdout)


def rmw_graph_client_main(controls_only: bool) -> int:
    try:
        zenoh_rmw_router_link_exam.all_controls()
    except zenoh_rmw_router_link_exam.RouterLinkExamError as error:
        fail(str(error))
    sample = "\n".join(f"test {name} ... ok" for name in RMW_GRAPH_CLIENT_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_GRAPH_CLIENT_TESTS):
        fail("control: a run with an rmw-graph-client exam test missing was read as complete")
    exam = zenoh_rmw_graph_client_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.GraphClientExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-graph-client: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-graph-client: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-graph-client: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-graph-client: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-graph-client judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_graph_client())
    except exam.GraphClientExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-graph-client cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-graph-client check: a graph link with the client role opened a session with the captured handshakes of rmw_zenohd and delivered the samples the router forwarded, and a graph link with no client role still refused them")
    return 0


RMW_SERVICE_FILTER = "zenoh_rmw_service::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_SERVICE_TESTS = tuple(f"zenoh_rmw_service::{name}" for name in (
    "the_service_exam",
))


def exam_lines_service(output: str) -> list[str]:
    """The `[zenoh-exam] service ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("service ")]


def run_rmw_service() -> list[str]:
    # The captures reach the Rust test only through this variable, one run to a line: name, INIT_SYN, INIT_ACK, OPEN_ACK and
    # the REQUEST FRAME the router forwarded.
    # The two captured runs and the derived one, then the batches the six decoder refusals are fed, one to a line: label, class, hex.
    rows = "\n".join(" ".join(run) for run in zenoh_rmw_service_exam.all_runs())
    refused = "\n".join(f"{label} {cls} {batch.hex()}" for label, cls, batch in zenoh_rmw_service_exam.refused_batches())
    stdout, output = cargo_tests((RMW_SERVICE_FILTER,), {**_os.environ, "ZENOH_RMW_SERVICE_RUNS": rows, "ZENOH_RMW_SERVICE_REFUSED": refused})
    passed = tests_passed(output)
    missing = [name for name in RMW_SERVICE_TESTS if name not in passed]
    if missing:
        fail(f"rmw-service: the exam's tests did not run and pass ({len(missing)} of {len(RMW_SERVICE_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_service(stdout)


def rmw_service_main(controls_only: bool) -> int:
    sample = "\n".join(f"test {name} ... ok" for name in RMW_SERVICE_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_SERVICE_TESTS):
        fail("control: a run with an rmw-service exam test missing was read as complete")
    exam = zenoh_rmw_service_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.ServiceExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-service: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-service: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-service: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-service: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-service judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_service())
    except exam.ServiceExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-service cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-service check: a client-role session served a ROS service call that a router forwarded, answered it with the attachment the caller matches on, and a session with no client role still refused the request")
    return 0


RMW_SERVICE_LINK_FILTER = "zenoh_link::service_tests::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_SERVICE_LINK_TESTS = tuple(f"zenoh_link::service_tests::{name}" for name in (
    "the_service_link_exam",
))


def exam_lines_service_link(output: str) -> list[str]:
    """The `[zenoh-exam] servicelink ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("servicelink ")]


def run_rmw_service_link() -> list[str]:
    # The captures reach the Rust test only through this variable, one run to a line: name, INIT_SYN, INIT_ACK, OPEN_ACK and
    # the REQUEST FRAME the router forwarded. The derived run is the service exam's third.
    rows = "\n".join(" ".join(run) for run in zenoh_rmw_service_exam.all_runs())
    stdout, output = cargo_tests((RMW_SERVICE_LINK_FILTER,), {**_os.environ, "ZENOH_RMW_SERVICE_RUNS": rows})
    passed = tests_passed(output)
    missing = [name for name in RMW_SERVICE_LINK_TESTS if name not in passed]
    if missing:
        fail(f"rmw-service-link: the exam's tests did not run and pass ({len(missing)} of {len(RMW_SERVICE_LINK_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_service_link(stdout)


def rmw_service_link_main(controls_only: bool) -> int:
    sample = "\n".join(f"test {name} ... ok" for name in RMW_SERVICE_LINK_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_SERVICE_LINK_TESTS):
        fail("control: a run with an rmw-service-link exam test missing was read as complete")
    exam = zenoh_rmw_service_link_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.ServiceLinkExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-service-link: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-service-link: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-service-link: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-service-link: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-service-link judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_service_link())
    except exam.ServiceLinkExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-service-link cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-service-link check: a client-role link declared a ROS service, held the call its router forwarded and queued the answer, and a link with no client role still refused it")
    return 0


RMW_DURABILITY_LINK_FILTER = "zenoh_link::durability_tests::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_DURABILITY_LINK_TESTS = tuple(f"zenoh_link::durability_tests::{name}" for name in (
    "the_durability_link_exam",
))


def exam_lines_durability_link(output: str) -> list[str]:
    """The `[zenoh-exam] durabilitylink ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("durabilitylink ")]


def run_rmw_durability_link() -> list[str]:
    # The capture reaches the Rust test only through this variable, one run to a line: name, INIT_ACK, OPEN_ACK and the two
    # REQUEST FRAMEs the router forwarded.
    exam = zenoh_rmw_durability_link_exam
    rows = " ".join((exam.NAME, exam.dx.data.INIT_ACK, exam.dx.data.OPEN_ACK, *exam.dx.data.REQUESTS))
    stdout, output = cargo_tests((RMW_DURABILITY_LINK_FILTER,), {**_os.environ, "ZENOH_RMW_DURABILITY_RUNS": rows})
    passed = tests_passed(output)
    missing = [name for name in RMW_DURABILITY_LINK_TESTS if name not in passed]
    if missing:
        fail(f"rmw-durability-link: the exam's tests did not run and pass ({len(missing)} of {len(RMW_DURABILITY_LINK_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_durability_link(stdout)


def rmw_durability_link_main(controls_only: bool) -> int:
    sample = "\n".join(f"test {name} ... ok" for name in RMW_DURABILITY_LINK_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_DURABILITY_LINK_TESTS):
        fail("control: a run with an rmw-durability-link exam test missing was read as complete")
    exam = zenoh_rmw_durability_link_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.DurabilityLinkExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-durability-link: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-durability-link: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-durability-link: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-durability-link: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-durability-link judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_durability_link())
    except exam.DurabilityLinkExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-durability-link cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-durability-link check: a client-role link declared the topic alias, queued the cached samples of a history query and its end, and a link with no client role still refused them")
    return 0


RMW_LINK_CALLER_FILTER = "zenoh_link::caller_tests::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_LINK_CALLER_TESTS = tuple(f"zenoh_link::caller_tests::{name}" for name in (
    "the_link_caller_exam",
))


def exam_lines_link_caller(output: str) -> list[str]:
    """The `[zenoh-exam] linkcaller ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("linkcaller ")]


def run_rmw_link_caller() -> list[str]:
    # The captures reach the Rust test only through these variables, one run to a line: name, INIT_SYN, INIT_ACK, OPEN_ACK, the
    # call the caller wrote and the reply FRAME the router forwarded. The batches the three refusals made on a reply get follow,
    # one to a line: label, class, hex.
    rows = "\n".join(" ".join(run) for run in zenoh_rmw_link_caller_exam.data.RUNS)
    refused = "\n".join(f"{label} {cls} {batch.hex()}" for label, cls, batch in zenoh_rmw_link_caller_exam.refused_replies())
    stdout, output = cargo_tests((RMW_LINK_CALLER_FILTER,), {**_os.environ, "ZENOH_RMW_CALLER_RUNS": rows, "ZENOH_RMW_LINK_CALLER_REFUSED": refused, "ZENOH_RMW_LINK_CALLER_SECOND": zenoh_rmw_link_caller_exam.second_reply().hex()})
    passed = tests_passed(output)
    missing = [name for name in RMW_LINK_CALLER_TESTS if name not in passed]
    if missing:
        fail(f"rmw-link-caller: the exam's tests did not run and pass ({len(missing)} of {len(RMW_LINK_CALLER_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_link_caller(stdout)


def rmw_link_caller_main(controls_only: bool) -> int:
    sample = "\n".join(f"test {name} ... ok" for name in RMW_LINK_CALLER_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_LINK_CALLER_TESTS):
        fail("control: a run with an rmw-link-caller exam test missing was read as complete")
    exam = zenoh_rmw_link_caller_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.LinkCallerExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-link-caller: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-link-caller: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-link-caller: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-link-caller: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-link-caller judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_link_caller())
    except exam.LinkCallerExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-link-caller cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-link-caller check: a client-role link called a ROS service through a router, the owner read the reply from the session, and a link with no client role still refused the call")
    return 0


RMW_ROUTER_LINK_FORWARD_FILTER = "zenoh_link::router_forward_tests::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_ROUTER_LINK_FORWARD_TESTS = tuple(f"zenoh_link::router_forward_tests::{name}" for name in (
    "the_router_link_forward_exam",
))


def exam_lines_router_link_forward(output: str) -> list[str]:
    """The `[zenoh-exam] linkforward ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("linkforward ")]


def run_rmw_router_link_forward() -> list[str]:
    # The captures reach the Rust test only through these variables. One run to a line: its name, the four handshake batches of the
    # server and of the caller, the number of declaration batches, of answers, of forwarded FRAMEs and of replies, then those batches
    # in that order, and last the calls the caller wrote.
    exam = zenoh_rmw_router_link_forward_exam
    rows = []
    for run in exam.runs():
        server, caller_side = run[1], run[2]
        declared = exam.session.declared(run)
        answers = server[4][declared:]
        fields = [
            run[0], *server[:4], *caller_side[:4], str(declared), str(len(answers)), str(len(server[5])), str(len(caller_side[5])),
            *server[4][:declared], *answers, *server[5], *caller_side[5], *caller_side[4],
        ]
        rows.append(" ".join(fields))
    refused = "\n".join(f"{label} {cls} {raw.hex() or '-'}" for label, cls, raw in exam.refused_inputs())
    stdout, output = cargo_tests((RMW_ROUTER_LINK_FORWARD_FILTER,), {**_os.environ, "ZENOH_RMW_LINKFWD_RUNS": "\n".join(rows), "ZENOH_RMW_LINKFWD_REFUSED": refused})
    passed = tests_passed(output)
    missing = [name for name in RMW_ROUTER_LINK_FORWARD_TESTS if name not in passed]
    if missing:
        fail(f"rmw-router-link-forward: the exam's tests did not run and pass ({len(missing)} of {len(RMW_ROUTER_LINK_FORWARD_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_router_link_forward(stdout)


def rmw_router_link_forward_main(controls_only: bool) -> int:
    sample = "\n".join(f"test {name} ... ok" for name in RMW_ROUTER_LINK_FORWARD_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_ROUTER_LINK_FORWARD_TESTS):
        fail("control: a run with an rmw-router-link-forward exam test missing was read as complete")
    exam = zenoh_rmw_router_link_forward_exam
    errors = (exam.RouterLinkForwardExamError, exam.session.RouterSessionExamError, exam.forward.RouterForwardExamError)
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except errors as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-router-link-forward: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-router-link-forward: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-router-link-forward: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-router-link-forward: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-router-link-forward judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_router_link_forward())
    except errors as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-router-link-forward cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-router-link-forward check: a link with the router role queued the batch the router wrote for each forwarded ROS service call and its reply in each of three ways a stream is fed, took the answer of a server, and refused the write in a link with no router role")
    return 0


RMW_ROUTER_PAIR_FILTER = "zenoh_rmw_router_pair_tests::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_ROUTER_PAIR_TESTS = tuple(f"zenoh_rmw_router_pair_tests::{name}" for name in (
    "the_router_pair_exam",
))


def exam_lines_router_pair(output: str) -> list[str]:
    """The `[zenoh-exam] pair ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("pair ")]


def run_rmw_router_pair() -> list[str]:
    # The captures reach the Rust test only through this variable, one run to a line. The router's own FRAMEs for a call and a reply
    # stay out of it: the core builds them, and the exam holds the expected bytes.
    exam = zenoh_rmw_router_pair_exam
    rows = []
    for run in exam.runs():
        server, caller_side = run[1], run[2]
        declared = exam.session.declared(run)
        answers = server[4][declared:]
        fields = [
            run[0], *server[:4], *caller_side[:4], str(declared), str(len(answers)), str(len(server[5])),
            *server[4][:declared], *answers, *caller_side[4],
        ]
        rows.append(" ".join(fields))
    stdout, output = cargo_tests((RMW_ROUTER_PAIR_FILTER,), {**_os.environ, "ZENOH_RMW_PAIR_RUNS": "\n".join(rows)})
    passed = tests_passed(output)
    missing = [name for name in RMW_ROUTER_PAIR_TESTS if name not in passed]
    if missing:
        fail(f"rmw-router-pair: the exam's tests did not run and pass ({len(missing)} of {len(RMW_ROUTER_PAIR_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_router_pair(stdout)


def rmw_router_pair_main(controls_only: bool) -> int:
    sample = "\n".join(f"test {name} ... ok" for name in RMW_ROUTER_PAIR_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_ROUTER_PAIR_TESTS):
        fail("control: a run with an rmw-router-pair exam test missing was read as complete")
    exam = zenoh_rmw_router_pair_exam
    errors = (exam.RouterPairExamError, exam.link.RouterLinkForwardExamError, exam.session.RouterSessionExamError, exam.forward.RouterForwardExamError)
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, _ = exam.judge(exam.good_lines())
    except errors as error:
        fail(str(error))
    if positive != exam.PINNED_CASES:
        fail(f"rmw-router-pair: an honest transcript is {positive} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-router-pair: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-router-pair: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-router-pair: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-router-pair judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, _ = exam.judge(run_rmw_router_pair())
    except errors as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-router-pair cases={cases} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-router-pair check: two router-role links and the router core moved each captured ROS service call from the caller to the server and the answer back, ended a call no complete queryable matched, and kept the answer while the caller's stream was stalled")
    return 0


RMW_SHARED_IO_FILTER = "zenoh_rmw_shared_io::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_SHARED_IO_TESTS = tuple(f"zenoh_rmw_shared_io::tests::{name}" for name in (
    "the_shared_io_exam",
))


def exam_lines_shared_io(output: str) -> list[str]:
    """The `[zenoh-exam] sharedio ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("sharedio ")]


def run_rmw_shared_io() -> list[str]:
    # The captures reach the Rust test only through this variable: the caller's first call and the server's first answer, each behind
    # the stream prefix, as two hex strings.
    exam = zenoh_rmw_shared_io_exam
    first, second = exam.stream_bytes()
    stdout, output = cargo_tests((RMW_SHARED_IO_FILTER,), {**_os.environ, "ZENOH_RMW_SHAREDIO_BYTES": f"{first.hex()} {second.hex()}"})
    passed = tests_passed(output)
    missing = [name for name in RMW_SHARED_IO_TESTS if name not in passed]
    if missing:
        fail(f"rmw-shared-io: the exam's tests did not run and pass ({len(missing)} of {len(RMW_SHARED_IO_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_shared_io(stdout)


def rmw_shared_io_main(controls_only: bool) -> int:
    sample = "\n".join(f"test {name} ... ok" for name in RMW_SHARED_IO_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_SHARED_IO_TESTS):
        fail("control: a run with an rmw-shared-io exam test missing was read as complete")
    exam = zenoh_rmw_shared_io_exam
    errors = (exam.SharedIoExamError, exam.link.RouterLinkForwardExamError, exam.session.RouterSessionExamError, exam.forward.RouterForwardExamError)
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, _ = exam.judge(exam.good_lines())
    except errors as error:
        fail(str(error))
    if positive != exam.PINNED_CASES:
        fail(f"rmw-shared-io: an honest transcript is {positive} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-shared-io: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-shared-io: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-shared-io: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-shared-io judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, _ = exam.judge(run_rmw_shared_io())
    except errors as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-shared-io cases={cases} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-shared-io check: two connections of one transport carried their own bytes through two wires, a reset and an end of stream stayed on their own connection, a held borrow ended the stream and did not panic, and a service reply reduced to what a stream needs")
    return 0


RMW_ROUTER_SESSION_FILTER = "zenoh_profile0::router_session_tests::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_ROUTER_SESSION_TESTS = tuple(f"zenoh_profile0::router_session_tests::{name}" for name in (
    "the_router_session_exam",
))


def exam_lines_router_session(output: str) -> list[str]:
    """The `[zenoh-exam] routersess ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("routersess ")]


def run_rmw_router_session() -> list[str]:
    # The captures reach the Rust test only through these variables. One run to a line: its name, the four handshake batches of the
    # server and of the caller, the number of declaration batches, of answers and of forwarded FRAMEs, then those batches, then the
    # FRAMEs the router wrote the caller.
    exam = zenoh_rmw_router_session_exam
    rows = []
    for run in exam.runs():
        server, caller_side = run[1], run[2]
        declared = exam.declared(run)
        answers = server[4][declared:]
        fields = [
            run[0], *server[:4], *caller_side[:4], str(declared), str(len(answers)), str(len(server[5])),
            *server[4][:declared], *answers, *server[5], *caller_side[5],
        ]
        rows.append(" ".join(fields))
    refused = "\n".join(f"{label} {cls} {raw.hex() or '-'}" for label, cls, raw in exam.refused_inputs())
    stdout, output = cargo_tests((RMW_ROUTER_SESSION_FILTER,), {**_os.environ, "ZENOH_RMW_ROUTERSESS_RUNS": "\n".join(rows), "ZENOH_RMW_ROUTERSESS_REFUSED": refused})
    passed = tests_passed(output)
    missing = [name for name in RMW_ROUTER_SESSION_TESTS if name not in passed]
    if missing:
        fail(f"rmw-router-session: the exam's tests did not run and pass ({len(missing)} of {len(RMW_ROUTER_SESSION_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_router_session(stdout)


def rmw_router_session_main(controls_only: bool) -> int:
    sample = "\n".join(f"test {name} ... ok" for name in RMW_ROUTER_SESSION_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_ROUTER_SESSION_TESTS):
        fail("control: a run with an rmw-router-session exam test missing was read as complete")
    exam = zenoh_rmw_router_session_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except (exam.RouterSessionExamError, exam.forward.RouterForwardExamError) as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-router-session: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-router-session: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-router-session: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-router-session: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-router-session judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_router_session())
    except (exam.RouterSessionExamError, exam.forward.RouterForwardExamError) as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-router-session cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-router-session check: a session with the router role wrote the FRAME the router wrote for each forwarded ROS service call and its reply, took the answer of a server it made no request to, and refused the write and the answer in every session with no router role")
    return 0


RMW_ROUTER_DECODER_FILTER = "zenoh_profile0::router_decoder_tests::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_ROUTER_DECODER_TESTS = tuple(f"zenoh_profile0::router_decoder_tests::{name}" for name in (
    "the_router_decoder_exam",
))


def exam_lines_router_decoder(output: str) -> list[str]:
    """The `[zenoh-exam] routerdec ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("routerdec ")]


def run_rmw_router_decoder() -> list[str]:
    # The captures reach the Rust test only through these variables. One run to a line: its name, how many declaration batches the
    # server wrote, then the server's INIT_SYN, INIT_ACK, OPEN_SYN, OPEN_ACK, declaration batches and the withdrawal of its queryable, then the caller's four
    # handshake batches and each call batch.
    exam = zenoh_rmw_router_decoder_exam
    rows = []
    for run in exam.runs():
        server, caller_side = run[1], run[2]
        fields = [run[0], str(exam.declared(run)), *server[:4], *server[4][: exam.declared(run)], exam.withdraw_batch(run).hex(), *caller_side[:4], *caller_side[4]]
        rows.append(" ".join(fields))
    refused = "\n".join(f"{label} {cls} {raw.hex() or '-'}" for label, cls, raw in exam.refused_inputs())
    stdout, output = cargo_tests((RMW_ROUTER_DECODER_FILTER,), {**_os.environ, "ZENOH_RMW_ROUTERDEC_RUNS": "\n".join(rows), "ZENOH_RMW_ROUTERDEC_REFUSED": refused})
    passed = tests_passed(output)
    missing = [name for name in RMW_ROUTER_DECODER_TESTS if name not in passed]
    if missing:
        fail(f"rmw-router-decoder: the exam's tests did not run and pass ({len(missing)} of {len(RMW_ROUTER_DECODER_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_router_decoder(stdout)


def rmw_router_decoder_main(controls_only: bool) -> int:
    sample = "\n".join(f"test {name} ... ok" for name in RMW_ROUTER_DECODER_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_ROUTER_DECODER_TESTS):
        fail("control: a run with an rmw-router-decoder exam test missing was read as complete")
    exam = zenoh_rmw_router_decoder_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except (exam.RouterDecoderExamError, exam.forward.RouterForwardExamError) as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-router-decoder: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-router-decoder: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-router-decoder: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-router-decoder: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-router-decoder judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_router_decoder())
    except (exam.RouterDecoderExamError, exam.forward.RouterForwardExamError) as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-router-decoder cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-router-decoder check: a session with the router role read the queryable a server declared complete and the ROS service call a caller made, held the bytes after the key, and refused both forms in every session with no router role")
    return 0


RMW_ROUTER_FORWARD_FILTER = "zenoh_rmw_router_tests::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_ROUTER_FORWARD_TESTS = tuple(f"zenoh_rmw_router_tests::{name}" for name in (
    "the_router_exam",
))


def exam_lines_router_forward(output: str) -> list[str]:
    """The `[zenoh-exam] routerfwd ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("routerfwd ")]


def run_rmw_router_forward() -> list[str]:
    # The captures reach the Rust test only through these variables. One run to a line: its name, the router's INIT_ACK to the server
    # and to the caller, the alias of the queryable, 1 when it was declared complete, then for each call the fields the test reads.
    exam = zenoh_rmw_router_forward_exam
    rows = []
    for run in exam.runs():
        alias, complete = exam.queryable_of(run)
        fields = [run[0], run[1][1], run[2][1], str(alias), "1" if complete else "0"]
        for number in range(len(run[2][4])):
            fields.append(exam.call_message(run, number).hex())
            if complete:
                response, final = exam.answer_messages(run, number)
                fields += [exam.forwarded_message(run, number).hex(), response.hex(), final.hex(), exam.reply_message(run, number).hex()]
            else:
                fields.append(exam.reply_message(run, number).hex())
        rows.append(" ".join(fields))
    refused = "\n".join(f"{label} {cls} {raw.hex()}" for label, cls, raw in exam.refused_inputs())
    stdout, output = cargo_tests((RMW_ROUTER_FORWARD_FILTER,), {**_os.environ, "ZENOH_RMW_ROUTER_RUNS": "\n".join(rows), "ZENOH_RMW_ROUTER_REFUSED": refused})
    passed = tests_passed(output)
    missing = [name for name in RMW_ROUTER_FORWARD_TESTS if name not in passed]
    if missing:
        fail(f"rmw-router-forward: the exam's tests did not run and pass ({len(missing)} of {len(RMW_ROUTER_FORWARD_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_router_forward(stdout)


def rmw_router_forward_main(controls_only: bool) -> int:
    sample = "\n".join(f"test {name} ... ok" for name in RMW_ROUTER_FORWARD_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_ROUTER_FORWARD_TESTS):
        fail("control: a run with an rmw-router-forward exam test missing was read as complete")
    exam = zenoh_rmw_router_forward_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.RouterForwardExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-router-forward: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-router-forward: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-router-forward: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-router-forward: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-router-forward judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_router_forward())
    except exam.RouterForwardExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-router-forward cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-router-forward check: a router core forwarded a ROS service call between two sessions as rmw_zenohd did, and answered a call that matched no complete queryable with a RESPONSE_FINAL alone")
    return 0


RMW_CALLER_FILTER = "zenoh_rmw_caller::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_CALLER_TESTS = tuple(f"zenoh_rmw_caller::{name}" for name in (
    "the_caller_exam",
))


def exam_lines_caller(output: str) -> list[str]:
    """The `[zenoh-exam] caller ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("caller ")]


def run_rmw_caller() -> list[str]:
    # The captures reach the Rust test only through this variable, one run to a line: name, INIT_SYN, INIT_ACK, OPEN_ACK, the
    # call the caller wrote and the reply FRAME the router forwarded. The batches the five refusals that are fed bytes get
    # follow, one to a line: label, class, hex.
    rows = "\n".join(" ".join(run) for run in zenoh_rmw_caller_exam.data.RUNS)
    refused = "\n".join(f"{label} {cls} {batch.hex()}" for label, cls, batch in zenoh_rmw_caller_exam.refused_batches())
    stdout, output = cargo_tests((RMW_CALLER_FILTER,), {**_os.environ, "ZENOH_RMW_CALLER_RUNS": rows, "ZENOH_RMW_CALLER_REFUSED": refused})
    passed = tests_passed(output)
    missing = [name for name in RMW_CALLER_TESTS if name not in passed]
    if missing:
        fail(f"rmw-caller: the exam's tests did not run and pass ({len(missing)} of {len(RMW_CALLER_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_caller(stdout)


def rmw_caller_main(controls_only: bool) -> int:
    sample = "\n".join(f"test {name} ... ok" for name in RMW_CALLER_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_CALLER_TESTS):
        fail("control: a run with an rmw-caller exam test missing was read as complete")
    exam = zenoh_rmw_caller_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.CallerExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-caller: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-caller: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-caller: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-caller: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-caller judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_caller())
    except exam.CallerExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-caller cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-caller check: a client-role session called a ROS service through a router, matched the reply to its call by id and sequence number, and a session with no client role still refused the reply")
    return 0


RMW_DURABILITY_FILTER = "zenoh_rmw_durability::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_DURABILITY_TESTS = tuple(f"zenoh_rmw_durability::{name}" for name in (
    "the_durability_exam",
))


def exam_lines_durability(output: str) -> list[str]:
    """The `[zenoh-exam] durability ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("durability ")]


def run_rmw_durability() -> list[str]:
    # The capture reaches the Rust test only through this variable, one run to a line: name, INIT_ACK, OPEN_ACK and the two
    # REQUEST FRAMEs the router forwarded. The batches the six refusals that are fed bytes get follow, one to a line:
    # label, class, hex.
    exam = zenoh_rmw_durability_exam
    rows = " ".join(("durable-1", exam.data.INIT_ACK, exam.data.OPEN_ACK, *exam.data.REQUESTS))
    refused = "\n".join(f"{label} {cls} {batch.hex()}" for label, cls, batch in exam.refused_batches())
    stdout, output = cargo_tests((RMW_DURABILITY_FILTER,), {**_os.environ, "ZENOH_RMW_DURABILITY_RUNS": rows, "ZENOH_RMW_DURABILITY_REFUSED": refused})
    passed = tests_passed(output)
    missing = [name for name in RMW_DURABILITY_TESTS if name not in passed]
    if missing:
        fail(f"rmw-durability: the exam's tests did not run and pass ({len(missing)} of {len(RMW_DURABILITY_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_durability(stdout)


def rmw_durability_main(controls_only: bool) -> int:
    sample = "\n".join(f"test {name} ... ok" for name in RMW_DURABILITY_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_DURABILITY_TESTS):
        fail("control: a run with an rmw-durability exam test missing was read as complete")
    exam = zenoh_rmw_durability_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.DurabilityExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-durability: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-durability: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-durability: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-durability: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-durability judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_durability())
    except exam.DurabilityExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-durability cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-durability check: a client-role session answered a late subscriber's history query with the cached samples, and a session with no client role still refused it")
    return 0


RMW_CLIENT_PUT_FILTER = "zenoh_link::put_tests::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_CLIENT_PUT_TESTS = tuple(f"zenoh_link::put_tests::{name}" for name in (
    "the_client_put_exam",
))


def exam_lines_client_put(output: str) -> list[str]:
    """The `[zenoh-exam] clientput ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("clientput ")]


def run_rmw_client_put() -> list[str]:
    # The router link exam runs first and is judged on this path: a Put path built on a link that no longer takes a
    # router's handshake proves nothing.
    try:
        zenoh_rmw_router_link_exam.judge(run_rmw_router_link())
    except zenoh_rmw_router_link_exam.RouterLinkExamError as error:
        fail(str(error))
    # The handshakes reach the Rust test only through this variable, one run to a line: name, INIT_SYN, INIT_ACK,
    # OPEN_ACK and the four forwarded FRAMEs.
    rows = ("\n".join(" ".join((name, syn, ack, open_ack, *forwarded)) for name, syn, ack, open_ack, forwarded in zenoh_rmw_router_data.RUNS))
    stdout, output = cargo_tests((RMW_CLIENT_PUT_FILTER,), {**_os.environ, "ZENOH_RMW_ROUTER_DATA_RUNS": rows})
    passed = tests_passed(output)
    missing = [name for name in RMW_CLIENT_PUT_TESTS if name not in passed]
    if missing:
        fail(f"rmw-client-put: the exam's tests did not run and pass ({len(missing)} of {len(RMW_CLIENT_PUT_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_client_put(stdout)


def rmw_client_put_main(controls_only: bool) -> int:
    try:
        zenoh_rmw_client_exam.all_controls()
        zenoh_rmw_router_link_exam.all_controls()
    except (zenoh_rmw_client_exam.ClientExamError, zenoh_rmw_router_link_exam.RouterLinkExamError) as error:
        fail(str(error))
    sample = "\n".join(f"test {name} ... ok" for name in RMW_CLIENT_PUT_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_CLIENT_PUT_TESTS):
        fail("control: a run with an rmw-client-put exam test missing was read as complete")
    exam = zenoh_rmw_client_put_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.ClientPutExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-client-put: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-client-put: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-client-put: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-client-put: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-client-put judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_client_put())
    except exam.ClientPutExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-client-put cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-client-put check: a client-role link wrote Puts on the chatter key with no declaration from its peer, and a link with no role still refused an undeclared key")
    return 0


LIVE_CRATE = ROOT / "verification" / "zenoh-live"
# The ROS environment is read from the operator's shell, never from a path this checker invents: the pinned packages are
# not in `flake.nix`, so the operator names them. A missing variable is a refusal, not a skipped run.
LIVE_ENVIRONMENT = ("SLIME_ROS_ENV", "SLIME_RMW_ZENOHD", "SLIME_ROS_TALKER", "SLIME_ROS_LISTENER")
LIVE_ROUTER_PORT = 7447
LIVE_SETTLE_S = 3
LIVE_PROGRAM_S = 60
LISTENER_LINE = re.compile(r"I heard: \[(Hello Slime \d+)\]")


RMW_GRAPH_PUT_FILTER = "zenoh_rmw_link::put_tests::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_GRAPH_PUT_TESTS = tuple(f"zenoh_rmw_link::put_tests::{name}" for name in (
    "the_graph_put_exam",
))


def exam_lines_graph_put(output: str) -> list[str]:
    """The `[zenoh-exam] graphput ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("graphput ")]


def run_rmw_graph_put() -> list[str]:
    # The router link exam runs first and is judged on this path: a Put path built on a link that no longer takes a
    # router's handshake proves nothing, and the plain Put exam is the reference this one is held to.
    try:
        zenoh_rmw_router_link_exam.judge(run_rmw_router_link())
    except zenoh_rmw_router_link_exam.RouterLinkExamError as error:
        fail(str(error))
    # The handshakes reach the Rust test only through this variable, one run to a line: name, INIT_SYN, INIT_ACK,
    # OPEN_ACK and the four forwarded FRAMEs.
    rows = ("\n".join(" ".join((name, syn, ack, open_ack, *forwarded)) for name, syn, ack, open_ack, forwarded in zenoh_rmw_router_data.RUNS))
    stdout, output = cargo_tests((RMW_GRAPH_PUT_FILTER,), {**_os.environ, "ZENOH_RMW_ROUTER_DATA_RUNS": rows})
    passed = tests_passed(output)
    missing = [name for name in RMW_GRAPH_PUT_TESTS if name not in passed]
    if missing:
        fail(f"rmw-graph-put: the exam's tests did not run and pass ({len(missing)} of {len(RMW_GRAPH_PUT_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_graph_put(stdout)


def rmw_graph_put_main(controls_only: bool) -> int:
    try:
        zenoh_rmw_client_exam.all_controls()
        zenoh_rmw_router_link_exam.all_controls()
    except (zenoh_rmw_client_exam.ClientExamError, zenoh_rmw_router_link_exam.RouterLinkExamError) as error:
        fail(str(error))
    sample = "\n".join(f"test {name} ... ok" for name in RMW_GRAPH_PUT_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_GRAPH_PUT_TESTS):
        fail("control: a run with an rmw-graph-put exam test missing was read as complete")
    exam = zenoh_rmw_graph_put_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.GraphPutExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-graph-put: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-graph-put: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-graph-put: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-graph-put: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-graph-put judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_graph_put())
    except exam.GraphPutExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-graph-put cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-graph-put check: a graph link with the client role wrote Puts on the chatter key with no declaration from its peer, and a graph link with no role still refused an undeclared key")
    return 0


RMW_GRAPH_INTEREST_FILTER = "zenoh_rmw_link::interest_tests::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_GRAPH_INTEREST_TESTS = tuple(f"zenoh_rmw_link::interest_tests::{name}" for name in (
    "the_graph_interest_exam",
))


def exam_lines_graph_interest(output: str) -> list[str]:
    """The `[zenoh-exam] graphinterest ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("graphinterest ")]


def run_rmw_graph_interest() -> list[str]:
    # The capture reaches the Rust test only through this variable, one run to a line: name, INIT_ACK, OPEN_ACK, the INTEREST
    # FRAME the client wrote and the FRAMEs the router answered with. The one batch the refusal that is fed bytes gets follows,
    # one to a line: label, class, hex.
    exam = zenoh_rmw_graph_interest_exam
    rows = " ".join((exam.NAME, exam.data.INIT_ACK, exam.data.OPEN_ACK, exam.data.INTEREST_FRAME, *exam.data.ANSWER))
    refused = "\n".join(f"{label} {cls} {batch.hex()}" for label, cls, batch in exam.refused_batches())
    stdout, output = cargo_tests((RMW_GRAPH_INTEREST_FILTER,), {**_os.environ, "ZENOH_RMW_GRAPH_INTEREST_RUNS": rows, "ZENOH_RMW_GRAPH_INTEREST_REFUSED": refused})
    passed = tests_passed(output)
    missing = [name for name in RMW_GRAPH_INTEREST_TESTS if name not in passed]
    if missing:
        fail(f"rmw-graph-interest: the exam's tests did not run and pass ({len(missing)} of {len(RMW_GRAPH_INTEREST_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_graph_interest(stdout)


def rmw_graph_interest_main(controls_only: bool) -> int:
    sample = "\n".join(f"test {name} ... ok" for name in RMW_GRAPH_INTEREST_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_GRAPH_INTEREST_TESTS):
        fail("control: a run with an rmw-graph-interest exam test missing was read as complete")
    exam = zenoh_rmw_graph_interest_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.GraphInterestExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-graph-interest: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-graph-interest: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-graph-interest: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-graph-interest: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-graph-interest judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_graph_interest())
    except exam.GraphInterestExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-graph-interest cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-graph-interest check: a graph link with the client role asked a router for the liveliness tokens, held the tokens and key aliases it answered with, and a graph session with no client role still refused them")
    return 0


RMW_LEB64_FILTER = "zenoh_profile0::leb64_tests::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_LEB64_TESTS = tuple(f"zenoh_profile0::leb64_tests::{name}" for name in (
    "the_leb64_exam",
))


def exam_lines_leb64(output: str) -> list[str]:
    """The `[zenoh-exam] leb64 ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("leb64 ")]


def run_rmw_leb64() -> list[str]:
    # The values and the forwarded batches reach the Rust test only through these variables, one to a line: label and value, or
    # label and batch in hex.
    exam = zenoh_rmw_leb64_exam
    writes = "\n".join(f"{label} {value}" for label, value, _raw in exam.data.WRITES)
    reads = "\n".join(f"{label} {batch.hex()}" for label, batch in exam.read_rows())
    stdout, output = cargo_tests((RMW_LEB64_FILTER,), {**_os.environ, "ZENOH_RMW_LEB64_WRITES": writes, "ZENOH_RMW_LEB64_READS": reads})
    passed = tests_passed(output)
    missing = [name for name in RMW_LEB64_TESTS if name not in passed]
    if missing:
        fail(f"rmw-leb64: the exam's tests did not run and pass ({len(missing)} of {len(RMW_LEB64_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_leb64(stdout)


def rmw_leb64_main(controls_only: bool) -> int:
    sample = "\n".join(f"test {name} ... ok" for name in RMW_LEB64_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_LEB64_TESTS):
        fail("control: a run with an rmw-leb64 exam test missing was read as complete")
    exam = zenoh_rmw_leb64_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.Leb64ExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-leb64: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-leb64: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-leb64: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-leb64: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-leb64 judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_leb64())
    except exam.Leb64ExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-leb64 cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-leb64 check: the readers and the writer of a Put's 64-bit time took the 9-byte form the real codec writes, up to 2^64 - 1, and still refused a padded form and the standard 10-byte form")
    return 0


RMW_GRAPH_MATCH_FILTER = "zenoh_rmw_graph::match_tests::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_GRAPH_MATCH_TESTS = tuple(f"zenoh_rmw_graph::match_tests::{name}" for name in (
    "the_graph_match_exam",
))


def exam_lines_graph_match(output: str) -> list[str]:
    """The `[zenoh-exam] graphmatch ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("graphmatch ")]


def run_rmw_graph_match() -> list[str]:
    # The operations reach the Rust test only through this variable, one to a line.
    stdout, output = cargo_tests((RMW_GRAPH_MATCH_FILTER,), {**_os.environ, "ZENOH_RMW_GRAPH_MATCH_OPS": zenoh_rmw_graph_match_exam.hand_off()})
    passed = tests_passed(output)
    missing = [name for name in RMW_GRAPH_MATCH_TESTS if name not in passed]
    if missing:
        fail(f"rmw-graph-match: the exam's tests did not run and pass ({len(missing)} of {len(RMW_GRAPH_MATCH_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_graph_match(stdout)


def rmw_graph_match_main(controls_only: bool) -> int:
    sample = "\n".join(f"test {name} ... ok" for name in RMW_GRAPH_MATCH_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_GRAPH_MATCH_TESTS):
        fail("control: a run with an rmw-graph-match exam test missing was read as complete")
    exam = zenoh_rmw_graph_match_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        cases, _ = exam.judge(exam.good_lines())
    except exam.GraphMatchExamError as error:
        fail(str(error))
    if cases != exam.PINNED_CASES:
        fail(f"rmw-graph-match: an honest transcript is {cases} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-graph-match: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-graph-match: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-graph-match: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-graph-match judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, _ = exam.judge(run_rmw_graph_match())
    except exam.GraphMatchExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-graph-match cases={cases} refusals=0 controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-graph-match check: the graph counted a publisher's subscriptions and a subscription's publishers by topic name and type, and no QoS excluded a pair")
    return 0


RMW_GRAPH_TOKEN_FILTER = "zenoh_rmw_link::token_tests::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_GRAPH_TOKEN_TESTS = tuple(f"zenoh_rmw_link::token_tests::{name}" for name in (
    "the_graph_token_exam",
))


def exam_lines_graph_token(output: str) -> list[str]:
    """The `[zenoh-exam] graphtoken ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("graphtoken ")]


def run_rmw_graph_token() -> list[str]:
    # The router link exam runs first and is judged on this path: a token path built on a link that no longer takes a
    # router's handshake proves nothing, and the plain token exam is the reference this one is held to.
    try:
        zenoh_rmw_router_link_exam.judge(run_rmw_router_link())
    except zenoh_rmw_router_link_exam.RouterLinkExamError as error:
        fail(str(error))
    # The handshakes reach the Rust test only through this variable, one run to a line: name, INIT_SYN, INIT_ACK,
    # OPEN_ACK and the four forwarded FRAMEs.
    rows = ("\n".join(" ".join((name, syn, ack, open_ack, *forwarded)) for name, syn, ack, open_ack, forwarded in zenoh_rmw_router_data.RUNS))
    stdout, output = cargo_tests((RMW_GRAPH_TOKEN_FILTER,), {**_os.environ, "ZENOH_RMW_ROUTER_DATA_RUNS": rows})
    passed = tests_passed(output)
    missing = [name for name in RMW_GRAPH_TOKEN_TESTS if name not in passed]
    if missing:
        fail(f"rmw-graph-token: the exam's tests did not run and pass ({len(missing)} of {len(RMW_GRAPH_TOKEN_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_graph_token(stdout)


def rmw_graph_token_main(controls_only: bool) -> int:
    try:
        zenoh_rmw_client_put_exam.all_controls()
        zenoh_rmw_router_link_exam.all_controls()
    except (zenoh_rmw_client_put_exam.ClientPutExamError, zenoh_rmw_router_link_exam.RouterLinkExamError) as error:
        fail(str(error))
    sample = "\n".join(f"test {name} ... ok" for name in RMW_GRAPH_TOKEN_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_GRAPH_TOKEN_TESTS):
        fail("control: a run with an rmw-graph-token exam test missing was read as complete")
    exam = zenoh_rmw_graph_token_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.GraphTokenExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-graph-token: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-graph-token: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-graph-token: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-graph-token: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-graph-token judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_graph_token())
    except exam.GraphTokenExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-graph-token cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-graph-token check: a graph link with the client role declared the node and publisher tokens of slime_node and withdrew one, with the bytes of the plain client-role link, and a graph link with no role still wrote none")
    return 0


def ros_library_path(ros: str) -> str:
    """The ROS prefix's lib directory first, then the operator's own LD_LIBRARY_PATH, which names where an apt install keeps libzenohc.so."""
    outer = _os.environ.get("LD_LIBRARY_PATH", "")
    return f"{ros}/lib:{outer}" if outer else f"{ros}/lib"


def live_environment() -> dict[str, str]:
    missing = [name for name in LIVE_ENVIRONMENT if not _os.environ.get(name)]
    if missing:
        fail(f"rmw-live: the operator's environment names no {', '.join(missing)}; a live run needs a router and two ROS nodes")
    ros = _os.environ["SLIME_ROS_ENV"]
    return {
        **_os.environ,
        "AMENT_PREFIX_PATH": ros,
        "LD_LIBRARY_PATH": ros_library_path(ros),
        "RMW_IMPLEMENTATION": "rmw_zenoh_cpp",
        "ROS_DOMAIN_ID": "0",
    }


def live_start(command: list[str], environment: dict[str, str], pids: list[int], stdout, stderr=subprocess.DEVNULL) -> subprocess.Popen:
    """Starts a process in its own session and records its PID, so every process this checker starts is killed by PID."""
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, env=environment, start_new_session=True)
    pids.append(process.pid)
    return process


def live_stop(pids: list[int]) -> None:
    for pid in pids:
        try:
            _os.killpg(pid, _signal.SIGKILL)
        except ProcessLookupError:
            pass
    pids.clear()


LIVE_PREFIX = "[zenoh-live] "


def live_program_lines(stdout: str) -> list[str]:
    """The lines the program printed, without their prefix. The program writes `live ...` lines and no other kind: the
    `ros` lines are the checker's, read from the listener, so a program line of any other kind is refused."""
    kept: list[str] = []
    for line in stdout.splitlines():
        if not line.startswith(LIVE_PREFIX):
            continue
        text = line.removeprefix(LIVE_PREFIX)
        if not text.startswith("live "):
            fail(f"rmw-live: the program printed a line that is not a `live` line: {text!r}")
        kept.append(text)
    return kept


def run_rmw_live() -> list[str]:
    environment = live_environment()
    host = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True)
    target = next(line.split(": ", 1)[1] for line in host.stdout.splitlines() if line.startswith("host: "))
    program = ["cargo", "run", "--release", "--target", target, "--manifest-path", str(LIVE_CRATE / "Cargo.toml"), "--"]
    lines: list[str] = []
    pids: list[int] = []
    try:
        # Inbound: a router and a talker, and the program subscribes. The program prints every line of this direction.
        live_start([environment["SLIME_RMW_ZENOHD"]], environment, pids, subprocess.DEVNULL)
        _time.sleep(LIVE_SETTLE_S)
        live_start([environment["SLIME_ROS_TALKER"]], environment, pids, subprocess.DEVNULL)
        _time.sleep(LIVE_SETTLE_S)
        inbound = subprocess.run([*program, "inbound"], cwd=ROOT, capture_output=True, text=True, env=environment, timeout=LIVE_PROGRAM_S)
        if inbound.returncode != 0:
            _sys.stderr.write((inbound.stdout + inbound.stderr)[-4000:])
            fail(f"rmw-live: the live program exited {inbound.returncode} in the inbound direction")
        lines += live_program_lines(inbound.stdout)
        live_stop(pids)
        # Outbound: a new router and a listener, and the program writes. The listener's output is read here, not by the
        # program. `demo_nodes_cpp` logs through rcutils, which writes to stderr, so the log takes both streams.
        listener_log = ROOT / "build" / "zenoh-live" / "listener.txt"
        listener_log.parent.mkdir(parents=True, exist_ok=True)
        live_start([environment["SLIME_RMW_ZENOHD"]], environment, pids, subprocess.DEVNULL)
        _time.sleep(LIVE_SETTLE_S)
        with listener_log.open("wb") as sink:
            live_start([environment["SLIME_ROS_LISTENER"]], environment, pids, sink, subprocess.STDOUT)
            _time.sleep(LIVE_SETTLE_S)
            outbound = subprocess.run([*program, "outbound"], cwd=ROOT, capture_output=True, text=True, env=environment, timeout=LIVE_PROGRAM_S)
            _time.sleep(LIVE_SETTLE_S)
        if outbound.returncode != 0:
            _sys.stderr.write((outbound.stdout + outbound.stderr)[-4000:])
            fail(f"rmw-live: the live program exited {outbound.returncode} in the outbound direction")
        lines += live_program_lines(outbound.stdout)
        # The ROS lines are the listener's own, in the order it printed them. They are placed before the close line.
        heard = [match.group(1) for line in listener_log.read_text(errors="replace").splitlines() if (match := LISTENER_LINE.search(line))]
        closed = [line for line in lines if line.startswith("live closed ")]
        lines = [line for line in lines if not line.startswith("live closed ")]
        lines += [f"ros listener I_heard:_[{text.replace(' ', '_')}]" for text in heard]
        lines += closed
    except subprocess.TimeoutExpired:
        fail(f"rmw-live: the live program did not finish in {LIVE_PROGRAM_S} s")
    finally:
        live_stop(pids)
    return lines


DISCOVER_ENVIRONMENT = ("SLIME_ROS_ENV", "SLIME_RMW_ZENOHD")
DISCOVER_TOKENS = 2


def discover_names(ros2: str, environment: dict[str, str], kind: str) -> str:
    """The names `ros2 <kind> list --no-daemon` printed. A daemon could keep a graph the router lost."""
    done = subprocess.run([ros2, kind, "list", "--no-daemon"], capture_output=True, text=True, env=environment, timeout=40)
    if done.returncode != 0:
        _sys.stderr.write((done.stdout + done.stderr)[-2000:])
        fail(f"rmw-discover: `ros2 {kind} list` exited {done.returncode}")
    # `ros2` can write a zenoh log line to stdout before its list. A ROS name starts with `/`, and a log line does not.
    return zenoh_rmw_discover_exam.names([line.strip() for line in done.stdout.splitlines() if line.strip().startswith("/")])


def discover_listings(ros2: str, environment: dict[str, str], when: str) -> list[str]:
    return [f"ros {kind}s {when} {discover_names(ros2, environment, kind)}" for kind in ("node", "topic")]


def run_rmw_discover() -> list[str]:
    missing = [name for name in DISCOVER_ENVIRONMENT if not _os.environ.get(name)]
    if missing:
        fail(f"rmw-discover: the operator's environment names no {', '.join(missing)}; a discover run needs a router and ros2")
    ros = _os.environ["SLIME_ROS_ENV"]
    target_dir = ROOT / "build" / "zenoh-live" / "target"
    environment = {**_os.environ, "AMENT_PREFIX_PATH": ros, "LD_LIBRARY_PATH": ros_library_path(ros), "RMW_IMPLEMENTATION": "rmw_zenoh_cpp", "ROS_DOMAIN_ID": "0"}
    host = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True)
    target = next(line.split(": ", 1)[1] for line in host.stdout.splitlines() if line.startswith("host: "))
    build = ["cargo", "build", "--release", "--target", target, "--manifest-path", str(LIVE_CRATE / "Cargo.toml")]
    if subprocess.run(build, cwd=ROOT, env={**_os.environ, "CARGO_TARGET_DIR": str(target_dir)}).returncode != 0:
        fail("rmw-discover: the live program did not build")
    program = target_dir / target / "release" / "zenoh-live"
    pids: list[int] = []
    lines: list[str] = []
    try:
        live_start([environment["SLIME_RMW_ZENOHD"]], environment, pids, subprocess.DEVNULL)
        _time.sleep(LIVE_SETTLE_S)
        # The program holds its session open until the checker writes a line to its stdin, so the first listings are
        # read while the tokens stand. The program's stdout is read here line by line and ends when the program exits.
        process = subprocess.Popen([str(program), "discover"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=environment, start_new_session=True)
        pids.append(process.pid)
        declared = 0
        deadline = _time.monotonic() + LIVE_PROGRAM_S
        pending = b""
        descriptor = process.stdout.fileno()
        # The pipe is read on its descriptor and split here. A buffered reader could hold a line `select` cannot see.
        while declared < DISCOVER_TOKENS:
            while b"\n" not in pending:
                if not select.select([descriptor], [], [], max(0.0, deadline - _time.monotonic()))[0]:
                    fail(f"rmw-discover: the live program declared {declared} of {DISCOVER_TOKENS} tokens in {LIVE_PROGRAM_S} s")
                chunk = _os.read(descriptor, 4096)
                if not chunk:
                    fail("rmw-discover: the live program ended before it declared both tokens")
                pending += chunk
            raw, pending = pending.split(b"\n", 1)
            line = raw.decode("utf-8", errors="replace")
            if line.startswith(LIVE_PREFIX):
                text = line.removeprefix(LIVE_PREFIX)
                if not text.startswith("live "):
                    fail(f"rmw-discover: the program printed a line that is not a `live` line: {text!r}")
                lines.append(text)
                declared += text.startswith("live token-declared ")
        _time.sleep(LIVE_SETTLE_S)
        lines += discover_listings(f"{ros}/bin/ros2", environment, "held")
        process.stdin.write(b"close\n")
        process.stdin.flush()
        rest, _ = process.communicate(timeout=LIVE_PROGRAM_S)
        lines += live_program_lines(pending.decode("utf-8", errors="replace") + rest.decode("utf-8", errors="replace"))
        if process.returncode != 0:
            fail(f"rmw-discover: the live program exited {process.returncode}")
        _time.sleep(LIVE_SETTLE_S)
        lines += discover_listings(f"{ros}/bin/ros2", environment, "closed")
    except subprocess.TimeoutExpired:
        fail("rmw-discover: a command did not finish in time")
    finally:
        live_stop(pids)
    return lines


def rmw_discover_main(controls_only: bool) -> int:
    exam = zenoh_rmw_discover_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
    except exam.DiscoverExamError as error:
        fail(str(error))
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-discover: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-discover: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-discover: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-discover judge: refused {refused_controls} corrupted transcripts")
        return 0
    try:
        cases, _ = exam.judge(run_rmw_discover())
    except exam.DiscoverExamError as error:
        fail(str(error))
    if cases != exam.PINNED_CASES:
        fail(f"rmw-discover: {cases} cases, the item fixes {exam.PINNED_CASES}")
    print(f"[zenoh-profile0] slice=rmw-discover cases={cases} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-discover check: ros2 listed the Slime node and its topic from the tokens a client-role link wrote, and lost them on close")
    return 0


PARITY_LIVE_TOKENS = 6
PARITY_LIVE_COMMANDS = (("topic", "/chatter"), ("topic", "/robot/chatter"), ("node", "/slime_node"), ("node", "/robot/other_node"))


def parity_live_command(ros2: str, environment: dict[str, str], arguments: list[str]) -> str:
    """The stdout of one `ros2` command."""
    # No daemon: one could keep a graph the router lost, and `ros2` starts one that outlives this checker.
    done = subprocess.run([ros2, *arguments, "--no-daemon"], capture_output=True, text=True, env=environment, timeout=40)
    if done.returncode != 0:
        _sys.stderr.write((done.stdout + done.stderr)[-2000:])
        fail(f"rmw-parity-live: `ros2 {' '.join(arguments)}` exited {done.returncode}")
    return done.stdout


def parity_live_listings(ros2: str, environment: dict[str, str], when: str) -> list[str]:
    exam = zenoh_rmw_parity_live_exam
    out = []
    for kind in ("node", "topic"):
        text = parity_live_command(ros2, environment, [kind, "list"])
        out.append(f"ros {kind}s {when} " + exam.names([line.strip() for line in text.splitlines() if line.strip().startswith("/")]))
    return out


def parity_live_details(ros2: str, environment: dict[str, str]) -> list[str]:
    exam = zenoh_rmw_parity_live_exam
    out = []
    for kind, name in PARITY_LIVE_COMMANDS:
        if kind == "topic":
            out.append(exam.read_topic_info(parity_live_command(ros2, environment, ["topic", "info", name, "-v"]), name))
        else:
            out.append(exam.read_node_info(parity_live_command(ros2, environment, ["node", "info", name]), name))
    return out


def run_rmw_parity_live() -> list[str]:
    missing = [name for name in DISCOVER_ENVIRONMENT if not _os.environ.get(name)]
    if missing:
        fail(f"rmw-parity-live: the operator's environment names no {', '.join(missing)}; a live run needs a router and ros2")
    ros = _os.environ["SLIME_ROS_ENV"]
    target_dir = ROOT / "build" / "zenoh-live" / "target"
    environment = {**_os.environ, "AMENT_PREFIX_PATH": ros, "LD_LIBRARY_PATH": ros_library_path(ros), "RMW_IMPLEMENTATION": "rmw_zenoh_cpp", "ROS_DOMAIN_ID": "0"}
    host = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True)
    target = next(line.split(": ", 1)[1] for line in host.stdout.splitlines() if line.startswith("host: "))
    build = ["cargo", "build", "--release", "--target", target, "--manifest-path", str(LIVE_CRATE / "Cargo.toml")]
    if subprocess.run(build, cwd=ROOT, env={**_os.environ, "CARGO_TARGET_DIR": str(target_dir)}).returncode != 0:
        fail("rmw-parity-live: the live program did not build")
    program = target_dir / target / "release" / "zenoh-live"
    ros2 = f"{ros}/bin/ros2"
    pids: list[int] = []
    lines: list[str] = []
    try:
        live_start([environment["SLIME_RMW_ZENOHD"]], environment, pids, subprocess.DEVNULL)
        _time.sleep(LIVE_SETTLE_S)
        process = subprocess.Popen([str(program), "entities"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=environment, start_new_session=True)
        pids.append(process.pid)
        declared = 0
        deadline = _time.monotonic() + LIVE_PROGRAM_S
        pending = b""
        descriptor = process.stdout.fileno()
        # The pipe is read on its descriptor and split here. A buffered reader could hold a line `select` cannot see.
        while declared < PARITY_LIVE_TOKENS:
            while b"\n" not in pending:
                if not select.select([descriptor], [], [], max(0.0, deadline - _time.monotonic()))[0]:
                    fail(f"rmw-parity-live: the live program declared {declared} of {PARITY_LIVE_TOKENS} tokens in {LIVE_PROGRAM_S} s")
                chunk = _os.read(descriptor, 4096)
                if not chunk:
                    fail("rmw-parity-live: the live program ended before it declared every token")
                pending += chunk
            raw, pending = pending.split(b"\n", 1)
            line = raw.decode("utf-8", errors="replace")
            if line.startswith(LIVE_PREFIX):
                text = line.removeprefix(LIVE_PREFIX)
                if not text.startswith("live "):
                    fail(f"rmw-parity-live: the program printed a line that is not a `live` line: {text!r}")
                lines.append(text)
                declared += text.startswith("live token-declared ")
        _time.sleep(LIVE_SETTLE_S)
        lines += parity_live_listings(ros2, environment, "held")
        lines += parity_live_details(ros2, environment)
        process.stdin.write(b"close\n")
        process.stdin.flush()
        rest, _ = process.communicate(timeout=LIVE_PROGRAM_S)
        lines += live_program_lines(pending.decode("utf-8", errors="replace") + rest.decode("utf-8", errors="replace"))
        if process.returncode != 0:
            fail(f"rmw-parity-live: the live program exited {process.returncode}")
        _time.sleep(LIVE_SETTLE_S)
        lines += parity_live_listings(ros2, environment, "closed")
    except subprocess.TimeoutExpired:
        fail("rmw-parity-live: a command did not finish in time")
    finally:
        live_stop(pids)
    return lines


def rmw_parity_live_main(controls_only: bool) -> int:
    exam = zenoh_rmw_parity_live_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
    except exam.ParityLiveExamError as error:
        fail(str(error))
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-parity-live: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-parity-live: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-parity-live: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-parity-live judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, _ = exam.judge(run_rmw_parity_live())
    except exam.ParityLiveExamError as error:
        fail(str(error))
    if cases != exam.PINNED_CASES:
        fail(f"rmw-parity-live: {cases} cases, the item fixes {exam.PINNED_CASES}")
    print(f"[zenoh-profile0] slice=rmw-parity-live cases={cases} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-parity-live check: ros2 listed two nodes, a subscription, a service server and client and a namespaced publisher from the tokens a client-role link wrote, and lost them on close")
    return 0


def rmw_live_main(controls_only: bool) -> int:
    exam = zenoh_rmw_live_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
    except exam.LiveExamError as error:
        fail(str(error))
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-live: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.MIN_CASES:
        fail(f"rmw-live: the item fixes at least {item_cases} cases, the checker pins {exam.MIN_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-live: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-live judge: refused {refused_controls} corrupted transcripts")
        return 0
    try:
        cases, _ = exam.judge(run_rmw_live())
    except exam.LiveExamError as error:
        fail(str(error))
    if cases < exam.MIN_CASES:
        fail(f"rmw-live: {cases} cases, the item fixes at least {exam.MIN_CASES}")
    print(f"[zenoh-profile0] slice=rmw-live cases={cases} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-live check: a client-role link exchanged samples with a ROS talker and a ROS listener through rmw_zenohd")
    return 0


RMW_TOKEN_FILTER = "zenoh_link::token_tests::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_TOKEN_TESTS = tuple(f"zenoh_link::token_tests::{name}" for name in (
    "the_client_token_exam",
))


def exam_lines_token(output: str) -> list[str]:
    """The `[zenoh-exam] clienttoken ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("clienttoken ")]


def run_rmw_token() -> list[str]:
    # The Put exam runs first and is judged on this path: a token path built on a link that no longer writes a Put
    # through a router's handshake proves nothing.
    try:
        zenoh_rmw_client_put_exam.judge(run_rmw_client_put())
    except zenoh_rmw_client_put_exam.ClientPutExamError as error:
        fail(str(error))
    rows = ("\n".join(" ".join((name, syn, ack, open_ack, *forwarded)) for name, syn, ack, open_ack, forwarded in zenoh_rmw_router_data.RUNS))
    stdout, output = cargo_tests((RMW_TOKEN_FILTER,), {**_os.environ, "ZENOH_RMW_ROUTER_DATA_RUNS": rows})
    passed = tests_passed(output)
    missing = [name for name in RMW_TOKEN_TESTS if name not in passed]
    if missing:
        fail(f"rmw-token: the exam's tests did not run and pass ({len(missing)} of {len(RMW_TOKEN_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_token(stdout)


def rmw_token_main(controls_only: bool) -> int:
    try:
        zenoh_rmw_client_put_exam.all_controls()
    except zenoh_rmw_client_put_exam.ClientPutExamError as error:
        fail(str(error))
    sample = "\n".join(f"test {name} ... ok" for name in RMW_TOKEN_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_TOKEN_TESTS):
        fail("control: a run with an rmw-token exam test missing was read as complete")
    exam = zenoh_rmw_token_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.TokenExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-token: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-token: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-token: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-token: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-token judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_token())
    except exam.TokenExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-token cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-token check: a client-role link declared the node and publisher tokens of a Slime node, withdrew one and closed, and a link with no role refused a token")
    return 0


RMW_ENTITY_FILTER = "zenoh_link::entity_tests::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_ENTITY_TESTS = tuple(f"zenoh_link::entity_tests::{name}" for name in (
    "the_client_entity_exam",
))


def exam_lines_entity(output: str) -> list[str]:
    """The `[zenoh-exam] cliententity ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("cliententity ")]


def run_rmw_entity() -> list[str]:
    try:
        zenoh_rmw_client_put_exam.judge(run_rmw_client_put())
    except zenoh_rmw_client_put_exam.ClientPutExamError as error:
        fail(str(error))
    rows = ("\n".join(" ".join((name, syn, ack, open_ack, *forwarded)) for name, syn, ack, open_ack, forwarded in zenoh_rmw_router_data.RUNS))
    stdout, output = cargo_tests((RMW_ENTITY_FILTER,), {**_os.environ, "ZENOH_RMW_ROUTER_DATA_RUNS": rows})
    passed = tests_passed(output)
    missing = [name for name in RMW_ENTITY_TESTS if name not in passed]
    if missing:
        fail(f"rmw-entity: the exam's tests did not run and pass ({len(missing)} of {len(RMW_ENTITY_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_entity(stdout)


def rmw_entity_main(controls_only: bool) -> int:
    try:
        zenoh_rmw_client_put_exam.all_controls()
    except zenoh_rmw_client_put_exam.ClientPutExamError as error:
        fail(str(error))
    sample = "\n".join(f"test {name} ... ok" for name in RMW_ENTITY_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_ENTITY_TESTS):
        fail("control: a run with an rmw-entity exam test missing was read as complete")
    exam = zenoh_rmw_entity_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.EntityExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-entity: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-entity: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-entity: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-entity: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-entity judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_entity())
    except exam.EntityExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-entity cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-entity check: a client-role link declared the node, publisher, subscription, service server and service client tokens of a Slime node, withdrew one and closed")
    return 0


RMW_NODES_FILTER = "zenoh_link::nodes_tests::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_NODES_TESTS = tuple(f"zenoh_link::nodes_tests::{name}" for name in (
    "the_client_nodes_exam",
))


def exam_lines_nodes(output: str) -> list[str]:
    """The `[zenoh-exam] clientnodes ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("clientnodes ")]


def run_rmw_nodes() -> list[str]:
    try:
        zenoh_rmw_client_put_exam.judge(run_rmw_client_put())
    except zenoh_rmw_client_put_exam.ClientPutExamError as error:
        fail(str(error))
    rows = ("\n".join(" ".join((name, syn, ack, open_ack, *forwarded)) for name, syn, ack, open_ack, forwarded in zenoh_rmw_router_data.RUNS))
    stdout, output = cargo_tests((RMW_NODES_FILTER,), {**_os.environ, "ZENOH_RMW_ROUTER_DATA_RUNS": rows})
    passed = tests_passed(output)
    missing = [name for name in RMW_NODES_TESTS if name not in passed]
    if missing:
        fail(f"rmw-nodes: the exam's tests did not run and pass ({len(missing)} of {len(RMW_NODES_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_nodes(stdout)


def rmw_nodes_main(controls_only: bool) -> int:
    try:
        zenoh_rmw_client_put_exam.all_controls()
    except zenoh_rmw_client_put_exam.ClientPutExamError as error:
        fail(str(error))
    sample = "\n".join(f"test {name} ... ok" for name in RMW_NODES_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_NODES_TESTS):
        fail("control: a run with an rmw-nodes exam test missing was read as complete")
    exam = zenoh_rmw_nodes_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.NodesExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-nodes: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-nodes: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-nodes: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-nodes: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-nodes judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_nodes())
    except exam.NodesExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-nodes cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-nodes check: a client-role link declared the tokens of two nodes, one in a namespace, withdrew one and closed")
    return 0


RMW_TOPICS_FILTER = "zenoh_link::topics_tests::"
# The exam's own Rust tests, by name: a filter that matches nothing passes silently.
RMW_TOPICS_TESTS = tuple(f"zenoh_link::topics_tests::{name}" for name in (
    "the_client_topics_exam",
))


def exam_lines_topics(output: str) -> list[str]:
    """The `[zenoh-exam] clienttopics ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("clienttopics ")]


def run_rmw_topics() -> list[str]:
    try:
        zenoh_rmw_client_put_exam.judge(run_rmw_client_put())
    except zenoh_rmw_client_put_exam.ClientPutExamError as error:
        fail(str(error))
    rows = ("\n".join(" ".join((name, syn, ack, open_ack, *forwarded)) for name, syn, ack, open_ack, forwarded in zenoh_rmw_router_data.RUNS))
    stdout, output = cargo_tests((RMW_TOPICS_FILTER,), {**_os.environ, "ZENOH_RMW_ROUTER_DATA_RUNS": rows})
    passed = tests_passed(output)
    missing = [name for name in RMW_TOPICS_TESTS if name not in passed]
    if missing:
        fail(f"rmw-topics: the exam's tests did not run and pass ({len(missing)} of {len(RMW_TOPICS_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_topics(stdout)


def rmw_topics_main(controls_only: bool) -> int:
    try:
        zenoh_rmw_client_put_exam.all_controls()
    except zenoh_rmw_client_put_exam.ClientPutExamError as error:
        fail(str(error))
    sample = "\n".join(f"test {name} ... ok" for name in RMW_TOPICS_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_TOPICS_TESTS):
        fail("control: a run with an rmw-topics exam test missing was read as complete")
    exam = zenoh_rmw_topics_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.TopicsExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-topics: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-topics: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-topics: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-topics: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-topics judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_topics())
    except exam.TopicsExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-topics cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-topics check: a client-role link wrote Puts on four topics of four types, each publisher numbering its own messages, and refused what it must")
    return 0


def rmw_data_link_main(controls_only: bool) -> int:
    try:
        zenoh_rmw_exam.all_controls()
        zenoh_rmw_graph_exam.all_controls()
        zenoh_rmw_link_exam.all_controls()
        zenoh_rmw_data_exam.all_controls()
    except (zenoh_rmw_exam.RmwError, zenoh_rmw_graph_exam.GraphExamError, zenoh_rmw_link_exam.LinkExamError, zenoh_rmw_data_exam.DataExamError) as error:
        fail(str(error))
    sample = "\n".join(f"test {name} ... ok" for name in RMW_DATA_LINK_TESTS[1:])
    if all(name in tests_passed(sample) for name in RMW_DATA_LINK_TESTS):
        fail("control: a run with an rmw-data-link exam test missing was read as complete")
    exam = zenoh_rmw_data_link_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.DataLinkExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"rmw-data-link: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-data-link: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"rmw-data-link: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"rmw-data-link: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 rmw-data-link judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_rmw_data_link())
    except exam.DataLinkExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=rmw-data-link cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 rmw-data-link check: the graph link delivered the samples of an rmw_zenoh talker and wrote the subscription and Puts a listener asked for")
    return 0


def rmw_component_main(controls_only: bool) -> int:
    """The crate that drives the graph link and its registration: declarations the files must hold. The controls run
    on synthetic file sets."""
    exam = zenoh_rmw_component_exam
    try:
        refusals = exam.component_controls()
        item_cases, item_controls = exam.item_pins()
        if refusals != exam.PINNED_CONTROLS:
            fail(f"rmw-component: {refusals} controls, the checker pins {exam.PINNED_CONTROLS}")
        if item_cases and item_cases != exam.PINNED_CASES:
            fail(f"rmw-component: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
        if item_controls and item_controls != exam.PINNED_CONTROLS:
            fail(f"rmw-component: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
        if controls_only:
            print(f"zenoh profile 0 rmw-component judge: refused {refusals} corrupted file sets")
            return 0
        cases = exam.check_component()
    except exam.ComponentExamError as error:
        fail(f"rmw-component: {error}")
    if cases != exam.PINNED_CASES:
        fail(f"rmw-component: {cases} facts held, the checker pins {exam.PINNED_CASES}")
    print(f"[zenoh-profile0] slice=rmw-component cases={cases} refusals={refusals} controls={refusals}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refusals)
    print("zenoh profile 0 rmw-component check: the crate, its registration and the library calls it stands on are in place")
    return 0


def rmw_peer_main(controls_only: bool) -> int:
    """The native peer crate and its registration: declarations the files must hold. The controls run on synthetic
    file sets."""
    exam = zenoh_rmw_peer_component_exam
    try:
        refusals = exam.component_controls()
        item_cases, item_controls = exam.item_pins()
        if refusals != exam.PINNED_CONTROLS:
            fail(f"rmw-peer: {refusals} controls, the checker pins {exam.PINNED_CONTROLS}")
        if item_cases and item_cases != exam.PINNED_CASES:
            fail(f"rmw-peer: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
        if item_controls and item_controls != exam.PINNED_CONTROLS:
            fail(f"rmw-peer: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
        if controls_only:
            print(f"zenoh profile 0 rmw-peer judge: refused {refusals} corrupted file sets")
            return 0
        cases = exam.check_component()
    except exam.PeerExamError as error:
        fail(f"rmw-peer: {error}")
    if cases != exam.PINNED_CASES:
        fail(f"rmw-peer: {cases} facts held, the checker pins {exam.PINNED_CASES}")
    print(f"[zenoh-profile0] slice=rmw-peer cases={cases} refusals={refusals} controls={refusals}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refusals)
    print("zenoh profile 0 rmw-peer check: the crate, its registration and the library calls it stands on are in place")
    return 0


ROUTER_PAIR_BOOT_CONTROLS = 85


def router_pair_boot_main(controls_only: bool) -> int:
    """The composition and the booted service call. The facts are read first. The arm then boots the image under QEMU and judges its
    marker chains and each component's lines, so a run that returns has seen a router pair node move one call from the calling client to
    the serving client and the caller read the sum of the two integers it sent."""
    exam = zenoh_router_pair_boot_exam
    try:
        refusals = exam.fact_controls() + exam.controls()
        if refusals != ROUTER_PAIR_BOOT_CONTROLS:
            fail(f"router-pair-boot: {refusals} controls, the checker pins {ROUTER_PAIR_BOOT_CONTROLS}")
        item_cases, item_controls = exam.item_pins()
        if item_controls and item_controls != ROUTER_PAIR_BOOT_CONTROLS:
            fail(f"router-pair-boot: the item requires {item_controls} controls, the checker pins {ROUTER_PAIR_BOOT_CONTROLS}")
        if controls_only:
            print(f"zenoh profile 0 router-pair-boot judge: refused {refusals} corrupted inputs")
            return 0
        cases = exam.check_facts()
    except exam.RouterPairBootError as error:
        fail(f"router-pair-boot: {error}")
    if item_cases and item_cases != cases + 1:
        fail(f"router-pair-boot: the item fixes {item_cases} cases, the facts and the arm give {cases + 1}")
    arm = subprocess.run(
        [_sys.executable, str(ROOT / "scripts" / "check" / "check-sel4-io-network-plane.py"), "--arm", "zenoh-router-pair-boot"],
        cwd=ROOT, capture_output=True, text=True, env={**_os.environ},
    )
    if arm.returncode != 0:
        _sys.stderr.write((arm.stdout + arm.stderr)[-4000:])
        fail(f"router-pair-boot: the zenoh-router-pair-boot arm exited {arm.returncode}")
    print(f"[zenoh-profile0] slice=router-pair-boot cases={cases + 1} refusals={refusals} controls={refusals}")
    devloop_observations.record(casesObserved=cases + 1, negativeControlsRefused=refusals)
    print("zenoh profile 0 router-pair-boot check: a router pair node moved one ROS service call from the calling client to the serving client and the caller read the sum")
    return 0


ROUTER_BOOT_CONTROLS = 67


def router_boot_main(controls_only: bool) -> int:
    """The composition and the booted exchange. The facts are read first. The arm then boots the image under QEMU and judges
    its marker chains and each component's lines, so a run that returns has seen a router-role link and a client-role link
    open one session, four samples cross it, and the client close it."""
    exam = zenoh_router_boot_exam
    try:
        refusals = exam.fact_controls() + exam.controls()
        if refusals != ROUTER_BOOT_CONTROLS:
            fail(f"router-boot: {refusals} controls, the checker pins {ROUTER_BOOT_CONTROLS}")
        item_cases, item_controls = exam.item_pins()
        if item_controls and item_controls != ROUTER_BOOT_CONTROLS:
            fail(f"router-boot: the item requires {item_controls} controls, the checker pins {ROUTER_BOOT_CONTROLS}")
        if controls_only:
            print(f"zenoh profile 0 router-boot judge: refused {refusals} corrupted inputs")
            return 0
        cases = exam.check_facts()
    except exam.RouterBootError as error:
        fail(f"router-boot: {error}")
    if item_cases and item_cases != cases + 1:
        fail(f"router-boot: the item fixes {item_cases} cases, the facts and the arm give {cases + 1}")
    arm = subprocess.run(
        [_sys.executable, str(ROOT / "scripts" / "check" / "check-sel4-io-network-plane.py"), "--arm", "zenoh-router-boot"],
        cwd=ROOT, capture_output=True, text=True, env={**_os.environ},
    )
    if arm.returncode != 0:
        _sys.stderr.write((arm.stdout + arm.stderr)[-4000:])
        fail(f"router-boot: the zenoh-router-boot arm exited {arm.returncode}")
    print(f"[zenoh-profile0] slice=router-boot cases={cases + 1} refusals={refusals} controls={refusals}")
    devloop_observations.record(casesObserved=cases + 1, negativeControlsRefused=refusals)
    print("zenoh profile 0 router-boot check: a router-role link and a client-role link opened one session, four samples crossed it and the client closed it")
    return 0


RMW_BOOTED_CONTROLS = 65


def rmw_booted_main(controls_only: bool) -> int:
    """The composition and the booted exchange. The facts are read first. The arm then boots the image under QEMU and
    judges its marker chains and each component's lines, so a run that returns has seen the node and the peer each
    publish and receive four samples and the session close."""
    exam = zenoh_rmw_arm
    try:
        refusals = exam.composition_controls() + exam.controls()
        if refusals != RMW_BOOTED_CONTROLS:
            fail(f"rmw-booted: {refusals} controls, the checker pins {RMW_BOOTED_CONTROLS}")
        item_cases, item_controls = exam.item_pins()
        if item_controls and item_controls != RMW_BOOTED_CONTROLS:
            fail(f"rmw-booted: the item requires {item_controls} controls, the checker pins {RMW_BOOTED_CONTROLS}")
        if controls_only:
            print(f"zenoh profile 0 rmw-booted judge: refused {refusals} corrupted inputs")
            return 0
        cases = exam.check_composition()
    except exam.ArmError as error:
        fail(f"rmw-booted: {error}")
    if item_cases and item_cases != cases + 1:
        fail(f"rmw-booted: the item fixes {item_cases} cases, the facts and the arm give {cases + 1}")
    arm = subprocess.run(
        [_sys.executable, str(ROOT / "scripts" / "check" / "check-sel4-io-network-plane.py"), "--arm", "zenoh-rmw"],
        cwd=ROOT, capture_output=True, text=True, env={**_os.environ},
    )
    if arm.returncode != 0:
        _sys.stderr.write((arm.stdout + arm.stderr)[-4000:])
        fail(f"rmw-booted: the zenoh-rmw arm exited {arm.returncode}")
    print(f"[zenoh-profile0] slice=rmw-booted cases={cases + 1} refusals={refusals} controls={refusals}")
    devloop_observations.record(casesObserved=cases + 1, negativeControlsRefused=refusals)
    print("zenoh profile 0 rmw-booted check: the node and its peer each published and received four samples and the session closed")
    return 0


def neighbour_controls(*, subscribers: bool) -> None:
    # A slice that runs a neighbour's tests and judges their transcript relies on that judge's
    # negative controls. They run here as a precondition and their refusals are not counted: they
    # belong to the neighbour's own gate.
    stock_controls()
    try:
        zenoh_links_exam.all_controls()
        if subscribers:
            zenoh_subscribers_exam.all_controls()
    except (zenoh_links_exam.LinksError, zenoh_exchange.ExchangeError, zenoh_subscribers_exam.SubscribersError) as error:
        fail(str(error))


SUBSCRIBERS_FILTER = "zenoh_subscribers::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
SUBSCRIBERS_TESTS = ("zenoh_subscribers::the_subscribers_exam",)
assert len(SUBSCRIBERS_TESTS) == 1


def run_subscribers() -> list[str]:
    # The session's subscriber limit is what the links exam and the stock-peer exam pin at one, four, nine
    # and 256, so both run and are judged here: lifting the own-side limit may not move any of them.
    # `run_links` judges the pinned corpus and the stock-peer exam itself and returns the links lines.
    stock_fixtures()
    STOCK_FIXTURES.parent.mkdir(parents=True, exist_ok=True)
    STOCK_FIXTURES.write_text(zenoh_stock_peer.fixture_zti())
    try:
        zenoh_links_exam.judge(run_links())
    except zenoh_links_exam.LinksError as error:
        fail(str(error))
    stdout, output = cargo_tests((SUBSCRIBERS_FILTER,), {**_os.environ})
    passed = tests_passed(output)
    missing = [name for name in SUBSCRIBERS_TESTS if name not in passed]
    if missing:
        fail(f"subscribers: the exam's tests did not run and pass ({len(missing)} of {len(SUBSCRIBERS_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines(stdout)


def subscribers_main(controls_only: bool) -> int:
    neighbour_controls(subscribers=False)
    if all(name in tests_passed("") for name in SUBSCRIBERS_TESTS):
        fail("control: a run with the subscribers exam test missing was read as complete")
    try:
        refused_controls = zenoh_subscribers_exam.all_controls()
        item_cases, item_controls = zenoh_subscribers_exam.item_pins()
        positive, refusals = zenoh_subscribers_exam.judge(zenoh_subscribers_exam.good_lines())
    except zenoh_subscribers_exam.SubscribersError as error:
        fail(str(error))
    if positive + refusals != zenoh_subscribers_exam.PINNED_CASES:
        fail(f"subscribers: an honest transcript is {positive + refusals} cases, the checker pins {zenoh_subscribers_exam.PINNED_CASES}")
    if refused_controls != zenoh_subscribers_exam.PINNED_CONTROLS:
        fail(f"subscribers: {refused_controls} controls, the checker pins {zenoh_subscribers_exam.PINNED_CONTROLS}")
    # While the item is an active work item, its stored body must say the same. A retired item has no
    # body here, so this comparison is skipped and the pins above are the whole guard.
    if item_cases and item_cases != zenoh_subscribers_exam.PINNED_CASES:
        fail(f"subscribers: the admitted item fixes {item_cases} cases, the checker pins {zenoh_subscribers_exam.PINNED_CASES}")
    if item_controls and item_controls != zenoh_subscribers_exam.PINNED_CONTROLS:
        fail(f"subscribers: the admitted item requires {item_controls} controls, the checker pins {zenoh_subscribers_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 subscribers judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = zenoh_subscribers_exam.judge(run_subscribers())
    except zenoh_subscribers_exam.SubscribersError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=subscribers cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 subscribers check: a session holds as many subscriptions of its own as it is declared with and refuses one more")
    return 0


LANES_FILTER = "zenoh_lanes::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
LANES_TESTS = ("zenoh_lanes::the_lanes_exam",)
assert len(LANES_TESTS) == 1


def run_lanes() -> list[str]:
    # The links exam and the stock-peer exam pin the refusals this item turns into accepted behaviour for a link with
    # two runs and keeps for a link with one, so both run and are judged here: a link with one run may not move any.
    stock_fixtures()
    STOCK_FIXTURES.parent.mkdir(parents=True, exist_ok=True)
    STOCK_FIXTURES.write_text(zenoh_stock_peer.fixture_zti())
    try:
        zenoh_links_exam.judge(run_links())
    except zenoh_links_exam.LinksError as error:
        fail(str(error))
    stdout, output = cargo_tests((LANES_FILTER,), {**_os.environ})
    passed = tests_passed(output)
    missing = [name for name in LANES_TESTS if name not in passed]
    if missing:
        fail(f"lanes: the exam's tests did not run and pass ({len(missing)} of {len(LANES_TESTS)}): {', '.join(missing[:4])}")
    return [line for line in exam_lines(stdout) if line.startswith("lanes ")]


def lanes_main(controls_only: bool) -> int:
    neighbour_controls(subscribers=False)
    if all(name in tests_passed("") for name in LANES_TESTS):
        fail("control: a run with the lanes exam test missing was read as complete")
    exam = zenoh_lanes_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        cases, refusals = exam.judge(exam.good_lines())
    except exam.LanesError as error:
        fail(str(error))
    table = exam.contract_cases()
    if cases + refusals + len(table) != exam.PINNED_CASES:
        fail(f"lanes: an honest run is {cases + refusals + len(table)} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"lanes: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"lanes: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"lanes: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 lanes judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_lanes())
        taken, refused_records = exam.judge_contract()
    except exam.LanesError as error:
        fail(str(error))
    total = cases + refusals + taken + refused_records
    if total != exam.PINNED_CASES:
        fail(f"lanes: the run observed {total} cases, the checker pins {exam.PINNED_CASES}")
    print(f"[zenoh-profile0] slice=lanes cases={total} refusals={refusals + refused_records} controls={refused_controls}")
    devloop_observations.record(casesObserved=total, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 lanes check: a link with several runs took the priorities and best-effort traffic of a stock peer and kept every refusal of a link with one")
    return 0


def link_limits_v3_main(controls_only: bool) -> int:
    exam = zenoh_link_v3_limits_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        cases = exam.judge_cases()
    except exam.LinkV3Error as error:
        fail(str(error))
    if cases != exam.PINNED_CASES:
        fail(f"link-limits-v3: the exam judges {cases} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"link-limits-v3: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"link-limits-v3: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"link-limits-v3: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 link-limits-v3 judge: refused {refused_controls} corrupted records")
        return 0
    # The generated constants are the implementation's, so the recipe fails until they land.
    try:
        exam.check_generated()
    except exam.LinkV3Error as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=link-limits-v3 cases={cases} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 link-limits-v3 check: the contract takes the records that declare local subscriptions and runs, refuses the ones it must, and its constants are the generated ones")
QOS_FILTER = "zenoh_qos::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
QOS_TESTS = ("zenoh_qos::the_qos_exam",)


def run_qos() -> list[str]:
    stdout, output = cargo_tests((QOS_FILTER,), {**_os.environ})
    missing = [name for name in QOS_TESTS if name not in tests_passed(output)]
    if missing:
        fail(f"qos: the exam's tests did not run and pass ({len(missing)} of {len(QOS_TESTS)}): {', '.join(missing)}")
    return exam_lines(stdout)


def qos_main(controls_only: bool) -> int:
    neighbour_controls(subscribers=False)
    try:
        refused_controls = zenoh_qos_exam.all_controls()
        positive, refusals = zenoh_qos_exam.judge(zenoh_qos_exam.good_lines())
    except zenoh_qos_exam.QosError as error:
        fail(str(error))
    if positive + refusals != zenoh_qos_exam.PINNED_CASES:
        fail(f"qos: an honest transcript is {positive + refusals} cases, the checker pins {zenoh_qos_exam.PINNED_CASES}")
    if refused_controls != zenoh_qos_exam.PINNED_CONTROLS:
        fail(f"qos: {refused_controls} controls, the checker pins {zenoh_qos_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 qos judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = zenoh_qos_exam.judge(run_qos())
    except zenoh_qos_exam.QosError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=qos cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 qos check: a PUSH carries its priority, congestion control and express as upstream writes them")
    return 0


LIVELINESS_FILTER = "zenoh_liveliness::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
LIVELINESS_TESTS = ("zenoh_liveliness::the_liveliness_exam",)
assert len(LIVELINESS_TESTS) == 1


def run_liveliness() -> list[str]:
    # Roles and tokens change what INIT may say and which declarations a frame may carry, so the stock-peer
    # exam and the links exam run beside this one and must still pass unchanged.
    stock_fixtures()
    STOCK_FIXTURES.parent.mkdir(parents=True, exist_ok=True)
    STOCK_FIXTURES.write_text(zenoh_stock_peer.fixture_zti())
    try:
        zenoh_links_exam.judge(run_links())
    except zenoh_links_exam.LinksError as error:
        fail(str(error))
    stdout, output = cargo_tests((LIVELINESS_FILTER,), {**_os.environ})
    passed = tests_passed(output)
    missing = [name for name in LIVELINESS_TESTS if name not in passed]
    if missing:
        fail(f"liveliness: the exam's tests did not run and pass ({len(missing)} of {len(LIVELINESS_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines(stdout)


def liveliness_main(controls_only: bool) -> int:
    neighbour_controls(subscribers=True)
    if all(name in tests_passed("") for name in LIVELINESS_TESTS):
        fail("control: a run with the liveliness exam test missing was read as complete")
    try:
        refused_controls = zenoh_liveliness_exam.all_controls()
        positive, refusals = zenoh_liveliness_exam.judge(zenoh_liveliness_exam.good_lines())
    except zenoh_liveliness_exam.LivelinessError as error:
        fail(str(error))
    if positive + refusals != zenoh_liveliness_exam.PINNED_CASES:
        fail(f"liveliness: an honest transcript is {positive + refusals} cases, the checker pins {zenoh_liveliness_exam.PINNED_CASES}")
    if refused_controls != zenoh_liveliness_exam.PINNED_CONTROLS:
        fail(f"liveliness: {refused_controls} controls, the checker pins {zenoh_liveliness_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 liveliness judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = zenoh_liveliness_exam.judge(run_liveliness())
    except zenoh_liveliness_exam.LivelinessError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=liveliness cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 liveliness check: a client-role session answers a token interest, and a listener admits a client only when configured to")


CONGESTION_FILTER = "zenoh_congestion::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
CONGESTION_TESTS = ("zenoh_congestion::the_congestion_exam",)


def run_congestion() -> list[str]:
    stdout, output = cargo_tests((CONGESTION_FILTER,), {**_os.environ})
    missing = [name for name in CONGESTION_TESTS if name not in tests_passed(output)]
    if missing:
        fail(f"congestion: the exam's tests did not run and pass ({len(missing)} of {len(CONGESTION_TESTS)}): {', '.join(missing)}")
    return exam_lines(stdout)


def congestion_main(controls_only: bool) -> int:
    neighbour_controls(subscribers=False)
    try:
        refused_controls = zenoh_congestion_exam.all_controls()
        positive, refusals = zenoh_congestion_exam.judge(zenoh_congestion_exam.good_lines())
    except zenoh_congestion_exam.CongestionError as error:
        fail(str(error))
    if positive + refusals != zenoh_congestion_exam.PINNED_CASES:
        fail(f"congestion: an honest transcript is {positive + refusals} cases, the checker pins {zenoh_congestion_exam.PINNED_CASES}")
    if refused_controls != zenoh_congestion_exam.PINNED_CONTROLS:
        fail(f"congestion: {refused_controls} controls, the checker pins {zenoh_congestion_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 congestion judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = zenoh_congestion_exam.judge(run_congestion())
    except zenoh_congestion_exam.CongestionError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=congestion cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 congestion check: a Drop publication is discarded and counted when the send slot is busy, and a Block one is refused as before")
    return 0


PRIORITIES_FILTER = "zenoh_priorities::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
PRIORITIES_TESTS = ("zenoh_priorities::the_priorities_exam",)


def run_priorities() -> list[str]:
    stdout, output = cargo_tests((PRIORITIES_FILTER,), {**_os.environ})
    missing = [name for name in PRIORITIES_TESTS if name not in tests_passed(output)]
    if missing:
        fail(f"priorities: the exam's tests did not run and pass ({len(missing)} of {len(PRIORITIES_TESTS)}): {', '.join(missing)}")
    return exam_lines(stdout)


def priorities_main(controls_only: bool) -> int:
    neighbour_controls(subscribers=False)
    try:
        refused_controls = zenoh_priorities_exam.all_controls()
        positive, refusals = zenoh_priorities_exam.judge(zenoh_priorities_exam.good_lines())
    except zenoh_priorities_exam.PrioritiesError as error:
        fail(str(error))
    if positive + refusals != zenoh_priorities_exam.PINNED_CASES:
        fail(f"priorities: an honest transcript is {positive + refusals} cases, the checker pins {zenoh_priorities_exam.PINNED_CASES}")
    if refused_controls != zenoh_priorities_exam.PINNED_CONTROLS:
        fail(f"priorities: {refused_controls} controls, the checker pins {zenoh_priorities_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 priorities judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = zenoh_priorities_exam.judge(run_priorities())
    except zenoh_priorities_exam.PrioritiesError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=priorities cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 priorities check: a link sends each publication on the lane of its priority and drains a queue highest priority first")
    return 0


BEST_EFFORT_FILTER = "zenoh_best_effort::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
BEST_EFFORT_TESTS = ("zenoh_best_effort::the_best_effort_exam",)


def run_best_effort() -> list[str]:
    stdout, output = cargo_tests((BEST_EFFORT_FILTER,), {**_os.environ})
    missing = [name for name in BEST_EFFORT_TESTS if name not in tests_passed(output)]
    if missing:
        fail(f"best-effort: the exam's tests did not run and pass ({len(missing)} of {len(BEST_EFFORT_TESTS)}): {', '.join(missing)}")
    return exam_lines(stdout)


def best_effort_main(controls_only: bool) -> int:
    neighbour_controls(subscribers=False)
    try:
        refused_controls = zenoh_best_effort_exam.all_controls()
        positive, refusals = zenoh_best_effort_exam.judge(zenoh_best_effort_exam.good_lines())
    except zenoh_best_effort_exam.BestEffortError as error:
        fail(str(error))
    if positive + refusals != zenoh_best_effort_exam.PINNED_CASES:
        fail(f"best-effort: an honest transcript is {positive + refusals} cases, the checker pins {zenoh_best_effort_exam.PINNED_CASES}")
    if refused_controls != zenoh_best_effort_exam.PINNED_CONTROLS:
        fail(f"best-effort: {refused_controls} controls, the checker pins {zenoh_best_effort_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 best-effort judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = zenoh_best_effort_exam.judge(run_best_effort())
    except zenoh_best_effort_exam.BestEffortError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=best-effort cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 best-effort check: a link sends a publication on the best-effort lane of its priority, and refuses it without lanes")
    return 0


SEND_WINDOW_FILTER = "zenoh_send_window::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
SEND_WINDOW_TESTS = ("zenoh_send_window::the_send_window_exam",)


def run_send_window() -> list[str]:
    stdout, output = cargo_tests((SEND_WINDOW_FILTER,), {**_os.environ})
    missing = [name for name in SEND_WINDOW_TESTS if name not in tests_passed(output)]
    if missing:
        fail(f"send-window: the exam's tests did not run and pass ({len(missing)} of {len(SEND_WINDOW_TESTS)}): {', '.join(missing)}")
    return exam_lines(stdout)


def send_window_main(controls_only: bool) -> int:
    neighbour_controls(subscribers=False)
    try:
        refused_controls = zenoh_send_window_exam.all_controls()
        positive, refusals = zenoh_send_window_exam.judge(zenoh_send_window_exam.good_lines())
    except zenoh_send_window_exam.SendWindowError as error:
        fail(str(error))
    if positive + refusals != zenoh_send_window_exam.PINNED_CASES:
        fail(f"send-window: an honest transcript is {positive + refusals} cases, the checker pins {zenoh_send_window_exam.PINNED_CASES}")
    if refused_controls != zenoh_send_window_exam.PINNED_CONTROLS:
        fail(f"send-window: {refused_controls} controls, the checker pins {zenoh_send_window_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 send-window judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = zenoh_send_window_exam.judge(run_send_window())
    except zenoh_send_window_exam.SendWindowError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=send-window cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 send-window check: a link holds up to W framed batches for send, and frees a slot when the stream took its last byte")
    return 0


WILDCARD_FILTER = "zenoh_wildcard::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
WILDCARD_TESTS = ("zenoh_wildcard::the_wildcard_exam",)
assert len(WILDCARD_TESTS) == 1


def run_wildcard_once(rows: str) -> list[str]:
    """One run of the exam's test on a file of rows the contract's decoder returned. The file is the test's only input."""
    (ROOT / "build").mkdir(exist_ok=True)
    scratch = _Path(tempfile.mkdtemp(prefix="zenoh-wildcard-", dir=ROOT / "build"))
    try:
        exam = scratch / "exam.txt"
        exam.write_text(rows, encoding="utf-8")
        stdout, output = cargo_tests((WILDCARD_FILTER,), {**_os.environ, "ZENOH_WILDCARD_EXAM": str(exam)})
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    passed = tests_passed(output)
    missing = [name for name in WILDCARD_TESTS if name not in passed]
    if missing:
        fail(f"wildcard: the exam's tests did not run and pass ({len(missing)} of {len(WILDCARD_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines(stdout)


def run_wildcard() -> tuple[list[str], list[str]]:
    # The decoder and the session change, so the pinned corpus, the stock-peer exam, the links exam and the
    # subscribers exam run and are judged here: opting in to wildcards may not move a pinned refusal.
    # `run_subscribers` runs and judges the first two and returns the subscribers lines.
    try:
        zenoh_subscribers_exam.judge(run_subscribers())
        honest, probe = zenoh_wildcard_exam.handoff_pair()
    except (zenoh_subscribers_exam.SubscribersError, zenoh_wildcard_exam.WildcardError) as error:
        fail(str(error))
    # The test runs twice. The second file replaces one row of every group, so a test that prints fixed lines
    # prints the first run's lines again and the judge refuses it.
    return run_wildcard_once(honest), run_wildcard_once(probe)


def wildcard_main(controls_only: bool) -> int:
    neighbour_controls(subscribers=True)
    if all(name in tests_passed("") for name in WILDCARD_TESTS):
        fail("control: a run with the wildcard exam test missing was read as complete")
    try:
        refused_controls = zenoh_wildcard_exam.all_controls()
        positive, refusals = zenoh_wildcard_exam.judge(zenoh_wildcard_exam.good_lines())
    except (zenoh_wildcard_exam.WildcardError, zenoh_wildcard_exam.zenoh_keyexpr.KeyexprError) as error:
        fail(str(error))
    if positive + refusals != zenoh_wildcard_exam.PINNED_CASES:
        fail(f"wildcard: an honest transcript is {positive + refusals} cases, the checker pins {zenoh_wildcard_exam.PINNED_CASES}")
    if refused_controls != zenoh_wildcard_exam.PINNED_CONTROLS:
        fail(f"wildcard: {refused_controls} controls, the checker pins {zenoh_wildcard_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 wildcard judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = zenoh_wildcard_exam.judge_pair(*run_wildcard())
    except zenoh_wildcard_exam.WildcardError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=wildcard cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 wildcard check: the session sent a Put to every key a peer's wildcard subscription includes and refused every other wildcard")
    return 0


def grants_main(controls_only: bool) -> int:
    try:
        refused_controls = zenoh_grants_exam.all_controls()
        item_cases, item_controls = zenoh_grants_exam.item_pins()
        cases = zenoh_grants_exam.judge_cases()
    except zenoh_grants_exam.GrantsError as error:
        fail(str(error))
    if cases != zenoh_grants_exam.PINNED_CASES:
        fail(f"grants: the exam judges {cases} cases, the checker pins {zenoh_grants_exam.PINNED_CASES}")
    if refused_controls != zenoh_grants_exam.PINNED_CONTROLS:
        fail(f"grants: {refused_controls} controls, the checker pins {zenoh_grants_exam.PINNED_CONTROLS}")
    # While the item is an active work item, its stored body must say the same. A retired item has no
    # body here, so this comparison is skipped and the pins above are the whole guard.
    if item_cases and item_cases != zenoh_grants_exam.PINNED_CASES:
        fail(f"grants: the admitted item fixes {item_cases} cases, the checker pins {zenoh_grants_exam.PINNED_CASES}")
    if item_controls and item_controls != zenoh_grants_exam.PINNED_CONTROLS:
        fail(f"grants: the admitted item requires {item_controls} controls, the checker pins {zenoh_grants_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 grants judge: refused {refused_controls} corrupted records")
        return 0
    # The generated constants are the implementation's, so the recipe fails until they land.
    try:
        zenoh_grants_exam.check_generated()
    except zenoh_grants_exam.GrantsError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=grants cases={cases} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 grants check: the contract accepts the declarations it must, refuses the ones it must, and its constants are the generated ones")
    return 0


def client_main(controls_only: bool) -> int:
    try:
        refused_controls = zenoh_client_exam.all_controls()
        item_cases, item_controls = zenoh_client_exam.item_pins()
        cases = len(zenoh_client_exam.facts())
    except zenoh_client_exam.ClientError as error:
        fail(str(error))
    if cases != zenoh_client_exam.PINNED_CASES:
        fail(f"client: the exam judges {cases} facts, the checker pins {zenoh_client_exam.PINNED_CASES}")
    if refused_controls != zenoh_client_exam.PINNED_CONTROLS:
        fail(f"client: {refused_controls} controls, the checker pins {zenoh_client_exam.PINNED_CONTROLS}")
    if item_cases and item_cases != zenoh_client_exam.PINNED_CASES:
        fail(f"client: the admitted item fixes {item_cases} cases, the checker pins {zenoh_client_exam.PINNED_CASES}")
    if item_controls and item_controls != zenoh_client_exam.PINNED_CONTROLS:
        fail(f"client: the admitted item requires {item_controls} controls, the checker pins {zenoh_client_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 client judge: refused {refused_controls} corrupted schemas and generated files")
        return 0
    # The generated constants are the implementation's, so the recipe fails until they land.
    try:
        zenoh_client_exam.check_generated()
    except zenoh_client_exam.ClientError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=client cases={cases} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 client check: the protocol fits IO0, names no key or holder, and its constants are the generated ones")
    return 0


def client_v2_main(controls_only: bool) -> int:
    exam = zenoh_client_v2_exam
    try:
        refused_controls = exam.all_controls()
        cases = len(exam.facts())
    except exam.ChunkError as error:
        fail(str(error))
    if cases != exam.PINNED_CASES:
        fail(f"client-v2: the exam judges {cases} facts, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"client-v2: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 client-v2 judge: refused {refused_controls} corrupted schemas and generated files")
        return 0
    # The generated constants are the implementation's, so the recipe fails until they land.
    try:
        exam.check_generated()
    except exam.ChunkError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=client-v2 cases={cases} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 client-v2 check: a sample of 8176 bytes moves in two chunks of the 4096-byte page, and the constants are the generated ones")
    return 0


CLIENT_WIRE_TEST = "every_record_encodes_to_the_layout_and_decodes_back"


def run_client_wire() -> list[str]:
    """The proto crate's test for the wire records, run alone: it needs no other crate and no neighbour exam."""
    host = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True)
    target = next(line.split(": ", 1)[1] for line in host.stdout.splitlines() if line.startswith("host: "))
    command = [
        "cargo", "test", "--target", target, "-p", "slime-proto", "--test", "zenoh_service_client_wire",
        "--", "--nocapture", "--test-threads=1",
    ]
    result = subprocess.run(command, cwd=ROOT / "components", capture_output=True, text=True, env={**_os.environ})
    output = result.stdout + result.stderr
    if result.returncode != 0:
        _sys.stderr.write(output[-4000:])
        fail(f"{' '.join(command)} exited {result.returncode}")
    if CLIENT_WIRE_TEST not in tests_passed(output):
        fail(f"client-wire: the exam's test did not run and pass: {CLIENT_WIRE_TEST}")
    return exam_lines(result.stdout)


def client_schema_precondition() -> None:
    """The wire records are rendered from the client schema, so the schema's judge and its pins hold first. Its
    refusals are not counted: they belong to the client gate, which pins them."""
    try:
        controls = zenoh_client_exam.all_controls()
        facts = len(zenoh_client_exam.facts())
    except zenoh_client_exam.ClientError as error:
        fail(str(error))
    if facts != zenoh_client_exam.PINNED_CASES or controls != zenoh_client_exam.PINNED_CONTROLS:
        fail(f"client schema: {facts} facts and {controls} controls, the checker pins {zenoh_client_exam.PINNED_CASES} and {zenoh_client_exam.PINNED_CONTROLS}")


def client_wire_main(controls_only: bool) -> int:
    if CLIENT_WIRE_TEST in tests_passed(""):
        fail("control: a run with the wire exam test missing was read as complete")
    client_schema_precondition()
    try:
        refused_controls = zenoh_client_wire_exam.all_controls()
        item_cases, item_controls = zenoh_client_wire_exam.item_pins()
        positive, refusals = zenoh_client_wire_exam.judge(zenoh_client_wire_exam.good_lines())
    except zenoh_client_wire_exam.WireError as error:
        fail(str(error))
    if positive + refusals != zenoh_client_wire_exam.PINNED_CASES:
        fail(f"client-wire: an honest transcript is {positive + refusals} cases, the checker pins {zenoh_client_wire_exam.PINNED_CASES}")
    if refused_controls != zenoh_client_wire_exam.PINNED_CONTROLS:
        fail(f"client-wire: {refused_controls} controls, the checker pins {zenoh_client_wire_exam.PINNED_CONTROLS}")
    if item_cases and item_cases != zenoh_client_wire_exam.PINNED_CASES:
        fail(f"client-wire: the admitted item fixes {item_cases} cases, the checker pins {zenoh_client_wire_exam.PINNED_CASES}")
    if item_controls and item_controls != zenoh_client_wire_exam.PINNED_CONTROLS:
        fail(f"client-wire: the admitted item requires {item_controls} controls, the checker pins {zenoh_client_wire_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 client-wire judge: refused {refused_controls} corrupted records")
        return 0
    # The generated file is the implementation's, so the recipe fails until it lands.
    try:
        zenoh_client_wire_exam.check_generated()
        # The test reaches the records through the crate, and the crate exports them. A test that includes the
        # generated file by path passes without the export, so both are read as text.
        zenoh_client_wire_exam.check_exports()
        positive, refusals = zenoh_client_wire_exam.judge(run_client_wire())
    except zenoh_client_wire_exam.WireError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=client-wire cases={positive + refusals} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=positive + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 client-wire check: every record encodes to the schema's layout, decodes back, and refuses a short buffer")
    return 0


CLIENT_V2_WIRE_TEST = "every_v2_record_encodes_to_the_layout_and_decodes_back"


def run_client_v2_wire() -> list[str]:
    """The proto crate's test for the v2 wire records, run alone."""
    host = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True)
    target = next(line.split(": ", 1)[1] for line in host.stdout.splitlines() if line.startswith("host: "))
    command = [
        "cargo", "test", "--target", target, "-p", "slime-proto", "--test", "zenoh_service_client_v2_wire",
        "--", "--nocapture", "--test-threads=1",
    ]
    result = subprocess.run(command, cwd=ROOT / "components", capture_output=True, text=True, env={**_os.environ})
    output = result.stdout + result.stderr
    if result.returncode != 0:
        _sys.stderr.write(output[-4000:])
        fail(f"{' '.join(command)} exited {result.returncode}")
    if CLIENT_V2_WIRE_TEST not in tests_passed(output):
        fail(f"client-v2-wire: the exam's test did not run and pass: {CLIENT_V2_WIRE_TEST}")
    return exam_lines(result.stdout)


def client_v2_wire_main(controls_only: bool) -> int:
    exam = zenoh_client_v2_wire_exam
    schema = zenoh_client_v2_exam
    if CLIENT_V2_WIRE_TEST in tests_passed(""):
        fail("control: a run with the v2 wire exam test missing was read as complete")
    try:
        schema_controls = schema.all_controls()
        schema_facts = len(schema.facts())
    except schema.ChunkError as error:
        fail(str(error))
    if schema_facts != schema.PINNED_CASES or schema_controls != schema.PINNED_CONTROLS:
        fail(f"client v2 schema: {schema_facts} facts and {schema_controls} controls, the checker pins {schema.PINNED_CASES} and {schema.PINNED_CONTROLS}")
    try:
        refused_controls = exam.all_controls()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.WireError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"client-v2-wire: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"client-v2-wire: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 client-v2-wire judge: refused {refused_controls} corrupted records")
        return 0
    # The generated file is the implementation's, so the recipe fails until it lands.
    try:
        exam.check_generated()
        exam.check_exports()
        positive, refusals = exam.judge(run_client_v2_wire())
    except exam.WireError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=client-v2-wire cases={positive + refusals} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=positive + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 client-v2-wire check: every v2 record encodes to the schema's layout, decodes back, and refuses a short buffer")
    return 0


CLIENT_IO_TEST = "zenoh_service_client::tests::the_client_exam"


def run_client_io() -> list[str]:
    """The proto crate's test of the client adapter, run alone: the adapter is compiled into it by path, against a
    stand-in runtime, so it needs no other crate and no neighbour exam."""
    host = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True)
    target = next(line.split(": ", 1)[1] for line in host.stdout.splitlines() if line.startswith("host: "))
    command = [
        "cargo", "test", "--target", target, "-p", "slime-proto", "--test", "zenoh_service_client",
        "--", "--nocapture", "--test-threads=1",
    ]
    result = subprocess.run(command, cwd=ROOT / "components", capture_output=True, text=True, env={**_os.environ})
    output = result.stdout + result.stderr
    if result.returncode != 0:
        _sys.stderr.write(output[-4000:])
        fail(f"{' '.join(command)} exited {result.returncode}")
    if CLIENT_IO_TEST not in tests_passed(output):
        fail(f"client-io: the exam's test did not run and pass: {CLIENT_IO_TEST}")
    return exam_lines(result.stdout)


def wire_precondition() -> None:
    """The adapter encodes and decodes with the generated wire records, so their judge and its pins hold first."""
    client_schema_precondition()
    try:
        controls = zenoh_client_wire_exam.all_controls()
        positive, refusals = zenoh_client_wire_exam.judge(zenoh_client_wire_exam.good_lines())
    except zenoh_client_wire_exam.WireError as error:
        fail(str(error))
    if positive + refusals != zenoh_client_wire_exam.PINNED_CASES or controls != zenoh_client_wire_exam.PINNED_CONTROLS:
        fail(f"client wire: {positive + refusals} cases and {controls} controls, the checker pins {zenoh_client_wire_exam.PINNED_CASES} and {zenoh_client_wire_exam.PINNED_CONTROLS}")


def client_io_main(controls_only: bool) -> int:
    if CLIENT_IO_TEST in tests_passed(""):
        fail("control: a run with the client exam test missing was read as complete")
    wire_precondition()
    try:
        refused_controls = zenoh_client_io_exam.all_controls()
        item_cases, item_controls = zenoh_client_io_exam.item_pins()
        positive, refusals = zenoh_client_io_exam.judge(zenoh_client_io_exam.good_lines())
    except (zenoh_client_io_exam.ClientIoError, zenoh_client_wire_exam.WireError) as error:
        fail(str(error))
    if positive + refusals != zenoh_client_io_exam.PINNED_CASES:
        fail(f"client-io: an honest transcript is {positive + refusals} cases, the checker pins {zenoh_client_io_exam.PINNED_CASES}")
    if refused_controls != zenoh_client_io_exam.PINNED_CONTROLS:
        fail(f"client-io: {refused_controls} controls, the checker pins {zenoh_client_io_exam.PINNED_CONTROLS}")
    if item_cases and item_cases != zenoh_client_io_exam.PINNED_CASES:
        fail(f"client-io: the admitted item fixes {item_cases} cases, the checker pins {zenoh_client_io_exam.PINNED_CASES}")
    if item_controls and item_controls != zenoh_client_io_exam.PINNED_CONTROLS:
        fail(f"client-io: the admitted item requires {item_controls} controls, the checker pins {zenoh_client_io_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 client-io judge: refused {refused_controls} corrupted records")
        return 0
    # The wire records the adapter is compiled against are the renderer's output, and their own test passes.
    try:
        # The adapter and its stand-in read the committed constants. A stale constant they share passes every
        # transcript, so the committed file is compared with its renderer first.
        zenoh_client_exam.check_generated()
        zenoh_client_wire_exam.check_generated()
        zenoh_client_wire_exam.check_exports()
        zenoh_client_wire_exam.judge(run_client_wire())
        # The adapter's test compiles it by path, which passes without the product crate's export, so the export
        # is checked as text.
        zenoh_client_io_exam.check_export()
        positive, refusals = zenoh_client_io_exam.judge(run_client_io())
    except (zenoh_client_io_exam.ClientIoError, zenoh_client_wire_exam.WireError, zenoh_client_exam.ClientError) as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=client-io cases={positive + refusals} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=positive + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 client-io check: the adapter bounds every request, checks every answer and returns every loan")
    return 0


CLIENT_V2_IO_TEST = "zenoh_service_client_v2::tests::the_client_exam"


def run_client_v2_io() -> list[str]:
    """The proto crate's test of the chunked client adapter, run alone: the adapter is compiled into it by path,
    against a stand-in runtime."""
    host = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True)
    target = next(line.split(": ", 1)[1] for line in host.stdout.splitlines() if line.startswith("host: "))
    command = [
        "cargo", "test", "--target", target, "-p", "slime-proto", "--test", "zenoh_service_client_v2",
        "--", "--nocapture", "--test-threads=1",
    ]
    result = subprocess.run(command, cwd=ROOT / "components", capture_output=True, text=True, env={**_os.environ})
    output = result.stdout + result.stderr
    if result.returncode != 0:
        _sys.stderr.write(output[-4000:])
        fail(f"{' '.join(command)} exited {result.returncode}")
    if CLIENT_V2_IO_TEST not in tests_passed(output):
        fail(f"client-v2-io: the exam's test did not run and pass: {CLIENT_V2_IO_TEST}")
    return exam_lines(result.stdout)


def client_v2_io_main(controls_only: bool) -> int:
    exam = zenoh_client_v2_io_exam
    schema = zenoh_client_v2_exam
    wire = zenoh_client_v2_wire_exam
    if CLIENT_V2_IO_TEST in tests_passed(""):
        fail("control: a run with the client v2 exam test missing was read as complete")
    try:
        schema_controls, schema_facts = schema.all_controls(), len(schema.facts())
        wire_controls = wire.all_controls()
        wire_positive, wire_refusals = wire.judge(wire.good_lines())
        exam.check_sizes()
    except (schema.ChunkError, wire.WireError, exam.ClientIoError) as error:
        fail(str(error))
    if schema_facts != schema.PINNED_CASES or schema_controls != schema.PINNED_CONTROLS:
        fail(f"client v2 schema: {schema_facts} facts and {schema_controls} controls, the checker pins {schema.PINNED_CASES} and {schema.PINNED_CONTROLS}")
    if wire_positive + wire_refusals != wire.PINNED_CASES or wire_controls != wire.PINNED_CONTROLS:
        fail(f"client v2 wire: {wire_positive + wire_refusals} cases and {wire_controls} controls, the checker pins {wire.PINNED_CASES} and {wire.PINNED_CONTROLS}")
    try:
        refused_controls = exam.all_controls()
        positive, refusals = exam.judge(exam.good_lines())
    except (exam.ClientIoError, wire.WireError) as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"client-v2-io: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"client-v2-io: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 client-v2-io judge: refused {refused_controls} corrupted records")
        return 0
    # The adapter and its stand-in read the committed constants and wire records. A stale one they share passes every
    # transcript, so each committed file is compared with its renderer first.
    try:
        schema.check_generated()
        wire.check_generated()
        wire.check_exports()
        wire.judge(run_client_v2_wire())
        exam.check_export()
        positive, refusals = exam.judge(run_client_v2_io())
    except (exam.ClientIoError, wire.WireError, schema.ChunkError) as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=client-v2-io cases={positive + refusals} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=positive + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 client-v2-io check: the adapter moves a sample in chunks, bounds every request, checks every answer and returns every loan")
    return 0


CLIENT_ABORT_TEST = "zenoh_service_client::tests::the_abort_exam"
ABORT_LINE = re.compile(r"\[zenoh-abort\] (.*)$")


def abort_run_is_scoped(output: str) -> bool:
    """Whether the run was of the abort test alone: it passed, and nothing else in the target ran. The markers on
    stdout are attributed to the test only when it is the only test that could have printed them."""
    results = re.findall(r"test result: (\w+)\. (\d+) passed; (\d+) failed", output)
    return tests_passed(output) == {CLIENT_ABORT_TEST} and results == [("ok", "1", "0")]


def run_client_abort() -> list[str]:
    """The proto crate's test of a failed attach, run alone with `--exact`: the adapter is compiled into it by path
    against the stand-in runtime. Another test in the target could print the same markers while this one prints
    nothing, so only this test runs and the run is checked to have run it alone. Its lines carry their own marker,
    so the adapter exam never reads them."""
    host = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True)
    target = next(line.split(": ", 1)[1] for line in host.stdout.splitlines() if line.startswith("host: "))
    command = [
        "cargo", "test", "--target", target, "-p", "slime-proto", "--test", "zenoh_service_client",
        "--", "--exact", CLIENT_ABORT_TEST, "--nocapture", "--test-threads=1",
    ]
    result = subprocess.run(command, cwd=ROOT / "components", capture_output=True, text=True, env={**_os.environ})
    output = result.stdout + result.stderr
    if result.returncode != 0:
        _sys.stderr.write(output[-4000:])
        fail(f"{' '.join(command)} exited {result.returncode}")
    if CLIENT_ABORT_TEST not in tests_passed(output):
        fail(f"client-abort: the exam's test did not run and pass: {CLIENT_ABORT_TEST}")
    if not abort_run_is_scoped(output):
        fail(f"client-abort: the run was not of {CLIENT_ABORT_TEST} alone, so its markers cannot be attributed to it")
    return [match.group(1).strip() for line in result.stdout.splitlines() if (match := ABORT_LINE.search(line))]


def client_abort_main(controls_only: bool) -> int:
    if CLIENT_ABORT_TEST in tests_passed(""):
        fail("control: a run with the abort exam test missing was read as complete")
    passed_alone = f"test {CLIENT_ABORT_TEST} ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored\n"
    two_tests = f"test {CLIENT_ABORT_TEST} ... ok\ntest zenoh_service_client::tests::the_client_exam ... ok\n\ntest result: ok. 2 passed; 0 failed; 0 ignored\n"
    other_test = "test zenoh_service_client::tests::the_client_exam ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored\n"
    if not abort_run_is_scoped(passed_alone):
        fail("control: a run of the abort test alone was read as not scoped")
    if abort_run_is_scoped(two_tests) or abort_run_is_scoped(other_test) or abort_run_is_scoped(""):
        fail("control: a run of more than the abort test, or of another test, was read as scoped")
    wire_precondition()
    try:
        io_controls = zenoh_client_io_exam.all_controls()
        refused_controls = zenoh_client_abort_exam.all_controls()
        item_cases, item_controls = zenoh_client_abort_exam.item_pins()
        positive, refusals = zenoh_client_abort_exam.judge(zenoh_client_abort_exam.good_lines())
    except (zenoh_client_abort_exam.AbortError, zenoh_client_io_exam.ClientIoError, zenoh_client_wire_exam.WireError) as error:
        fail(str(error))
    if io_controls != zenoh_client_io_exam.PINNED_CONTROLS:
        fail(f"client-abort: the adapter judge refuses {io_controls} controls, the checker pins {zenoh_client_io_exam.PINNED_CONTROLS}")
    if positive != zenoh_client_abort_exam.PINNED_CASES:
        fail(f"client-abort: an honest transcript is {positive} cases, the checker pins {zenoh_client_abort_exam.PINNED_CASES}")
    if refused_controls != zenoh_client_abort_exam.PINNED_CONTROLS:
        fail(f"client-abort: {refused_controls} controls, the checker pins {zenoh_client_abort_exam.PINNED_CONTROLS}")
    if item_cases and item_cases != zenoh_client_abort_exam.PINNED_CASES:
        fail(f"client-abort: the admitted item fixes {item_cases} cases, the checker pins {zenoh_client_abort_exam.PINNED_CASES}")
    if item_controls and item_controls != zenoh_client_abort_exam.PINNED_CONTROLS:
        fail(f"client-abort: the admitted item requires {item_controls} controls, the checker pins {zenoh_client_abort_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 client-abort judge: refused {refused_controls} corrupted records")
        return 0
    try:
        zenoh_client_exam.check_generated()
        zenoh_client_wire_exam.check_generated()
        zenoh_client_io_exam.check_export()
        positive, refusals = zenoh_client_abort_exam.judge(run_client_abort())
    except (zenoh_client_abort_exam.AbortError, zenoh_client_io_exam.ClientIoError, zenoh_client_wire_exam.WireError, zenoh_client_exam.ClientError) as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=client-abort cases={positive} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=positive, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 client-abort check: a failed attach returns the loans, reads the attach answer and ends the service session")
    return 0


def grants_reader_main(controls_only: bool) -> int:
    """The product side of the grants path. The exam's controls run on synthetic files and a synthetic transcript. The
    full run reads the real files and runs the two `slime-root` tests alone, so it fails until the reader lands."""
    exam = zenoh_grants_reader_exam
    try:
        positive, refusals = exam.controls()
        if positive != exam.PINNED_CASES:
            fail(f"grants-reader: {positive} honest checks, the checker pins {exam.PINNED_CASES}")
        if refusals != exam.PINNED_CONTROLS:
            fail(f"grants-reader: {refusals} refusals, the checker pins {exam.PINNED_CONTROLS}")
        if controls_only:
            print(f"zenoh profile 0 grants-reader judge: refused {refusals} corrupted inputs")
            return 0
        held = exam.check_facts(exam.read_file)
        ran = exam.judge_run(exam.run_reader_tests(), exam.source_total())
    except exam.ReaderExamError as error:
        fail(f"grants-reader: {error}")
    cases = held + (1 if ran == len(exam.TESTS) else 0)
    if cases != exam.PINNED_CASES:
        fail(f"grants-reader: {cases} cases, the checker pins {exam.PINNED_CASES}")
    print(f"[zenoh-profile0] slice=grants-reader cases={cases} refusals={refusals} controls={refusals}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refusals)
    print("zenoh profile 0 grants-reader check: the label, the schema fields, the root reader and the wrapper are in place and the reader's tests pass")
    return 0


SERVER_PINNED_CASES = 39
SERVER_PINNED_CONTROLS = 104


def server_run_is_scoped(output: str, test: str = zenoh_server_exam.TEST) -> bool:
    """Whether the run was of one library test alone: it passed, and it is the only result cargo printed. The package
    has an integration test as well, and a run that does not name the library prints a result for each binary."""
    results = re.findall(r"test result: (\w+)\. (\d+) passed; (\d+) failed", output)
    return tests_passed(output) == {test} and results == [("ok", "1", "0")]


def run_server() -> list[str]:
    """The component library's test of the server half, run alone with `--lib` and `--exact`. The server half is plain
    Rust with no runtime call, so the test drives it with the client protocol's bytes and prints what it answered."""
    host = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True)
    target = next(line.split(": ", 1)[1] for line in host.stdout.splitlines() if line.startswith("host: "))
    command = [
        "cargo", "test", "--target", target, "-p", "slime-components", "--no-default-features", "--lib",
        "--", "--exact", zenoh_server_exam.TEST, "--nocapture", "--test-threads=1",
    ]
    result = subprocess.run(command, cwd=ROOT / "components", capture_output=True, text=True, env={**_os.environ})
    output = result.stdout + result.stderr
    if result.returncode != 0:
        _sys.stderr.write(output[-4000:])
        fail(f"{' '.join(command)} exited {result.returncode}")
    if not server_run_is_scoped(output):
        fail(f"server: the run was not of {zenoh_server_exam.TEST} alone")
    return zenoh_server_exam.exam_lines(result.stdout)


def server_main(controls_only: bool) -> int:
    """The server half of the client protocol: its answers are the bytes the schema's layout gives, and no answer is one
    the client refuses. The exam raises at the first line that differs, so a run that returns has matched every line."""
    exam = zenoh_server_exam
    test = exam.TEST
    alone = f"test {test} ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored\n"
    library_and_integration = alone + "\ntest result: ok. 0 passed; 0 failed; 0 ignored\n"
    two_tests = f"test {test} ... ok\ntest other ... ok\n\ntest result: ok. 2 passed; 0 failed; 0 ignored\n"
    other = "test other ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored\n"
    if not server_run_is_scoped(alone):
        fail("control: a run of the server test alone was read as not scoped")
    for label, text in (("a run that printed a second result", library_and_integration), ("a run of two tests", two_tests), ("a run of another test", other), ("an empty run", "")):
        if server_run_is_scoped(text):
            fail(f"control: {label} was read as scoped")
    try:
        positive, refusals = exam.judge(exam.good_lines())
        refused_controls = exam.all_controls()
    except (exam.ServerExamError, zenoh_client_wire_exam.WireError) as error:
        fail(str(error))
    if positive + refusals != SERVER_PINNED_CASES:
        fail(f"server: an honest transcript is {positive + refusals} cases, the checker pins {SERVER_PINNED_CASES}")
    if refused_controls != SERVER_PINNED_CONTROLS:
        fail(f"server: {refused_controls} controls, the checker pins {SERVER_PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 server judge: refused {refused_controls} corrupted records")
        return 0
    try:
        positive, refusals = exam.judge(run_server())
    except (exam.ServerExamError, zenoh_client_wire_exam.WireError) as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=server cases={positive + refusals} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=positive + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 server check: the server answers each request with the bytes the schema gives and widens no grant")
    return 0


SERVER_V2_PINNED_CASES = 132
SERVER_V2_PINNED_CONTROLS = 324


def run_server_v2() -> list[str]:
    """The component library's test of the version 2 server half, run alone with `--lib` and `--exact`. The test drives a
    real core over a link that reassembles fragments, so the run needs no other crate and no neighbour exam."""
    exam = zenoh_server_v2_exam
    host = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True)
    target = next(line.split(": ", 1)[1] for line in host.stdout.splitlines() if line.startswith("host: "))
    command = [
        "cargo", "test", "--target", target, "-p", "slime-components", "--no-default-features", "--lib",
        "--", "--exact", exam.TEST, "--nocapture", "--test-threads=1",
    ]
    result = subprocess.run(command, cwd=ROOT / "components", capture_output=True, text=True, env={**_os.environ})
    output = result.stdout + result.stderr
    if result.returncode != 0:
        _sys.stderr.write(output[-4000:])
        fail(f"{' '.join(command)} exited {result.returncode}")
    if not server_run_is_scoped(output, exam.TEST):
        fail(f"server-v2: the run was not of {exam.TEST} alone")
    return exam.exam_lines(result.stdout)


def server_v2_main(controls_only: bool) -> int:
    exam = zenoh_server_v2_exam
    test = exam.TEST
    alone = f"test {test} ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored\n"
    two_tests = f"test {test} ... ok\ntest other ... ok\n\ntest result: ok. 2 passed; 0 failed; 0 ignored\n"
    if not server_run_is_scoped(alone, test):
        fail("control: a run of the server v2 test alone was read as not scoped")
    for label, text in (("a run of two tests", two_tests), ("an empty run", "")):
        if server_run_is_scoped(text, test):
            fail(f"control: {label} was read as scoped")
    try:
        exam.check_sizes()
        positive, refusals = exam.judge(exam.honest_run())
        refused_controls = exam.all_controls()
    except (exam.ServerV2ExamError, zenoh_client_wire_exam.WireError) as error:
        fail(str(error))
    if positive + refusals != SERVER_V2_PINNED_CASES:
        fail(f"server-v2: an honest transcript is {positive + refusals} cases, the checker pins {SERVER_V2_PINNED_CASES}")
    if refused_controls != SERVER_V2_PINNED_CONTROLS:
        fail(f"server-v2: {refused_controls} controls, the checker pins {SERVER_V2_PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 server-v2 judge: refused {refused_controls} corrupted records")
        return 0
    try:
        exam.check_export()
        positive, refusals = exam.judge(run_server_v2())
    except (exam.ServerV2ExamError, zenoh_client_wire_exam.WireError) as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=server-v2 cases={positive + refusals} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=positive + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 server-v2 check: the server serves a take and a publication in chunks, stages nothing a refused chunk leaves, and answers a holder of version 1 as version 1")
    return 0


LIMITS_HONOR_PINNED_CASES = 32
LIMITS_HONOR_PINNED_CONTROLS = 134


def run_limits_honor() -> list[str]:
    """The protocol crate's test of which declared limits a service honors, run alone with `--lib` and `--exact`. The rule is
    plain Rust in `slime-proto`, so the run needs no other crate."""
    exam = zenoh_limits_honor_exam
    host = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True)
    target = next(line.split(": ", 1)[1] for line in host.stdout.splitlines() if line.startswith("host: "))
    command = [
        "cargo", "test", "--target", target, "-p", "slime-proto", "--lib",
        "--", "--exact", exam.TEST, "--nocapture", "--test-threads=1",
    ]
    # The test builds every declaration from what it reads here, and prints the verdict of `honored_by` for each.
    environment = {**_os.environ, exam.ENV: exam.runs()}
    result = subprocess.run(command, cwd=ROOT / "components", capture_output=True, text=True, env=environment)
    output = result.stdout + result.stderr
    if result.returncode != 0:
        _sys.stderr.write(output[-4000:])
        fail(f"{' '.join(command)} exited {result.returncode}")
    if not server_run_is_scoped(output, exam.TEST):
        fail(f"limits-honor: the run was not of {exam.TEST} alone")
    return exam.exam_lines(result.stdout)


def limits_honor_main(controls_only: bool) -> int:
    exam = zenoh_limits_honor_exam
    test = exam.TEST
    alone = f"test {test} ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored\n"
    two_tests = f"test {test} ... ok\ntest other ... ok\n\ntest result: ok. 2 passed; 0 failed; 0 ignored\n"
    if not server_run_is_scoped(alone, test):
        fail("control: a run of the limits-honor test alone was read as not scoped")
    for label, text in (("a run of two tests", two_tests), ("an empty run", "")):
        if server_run_is_scoped(text, test):
            fail(f"control: {label} was read as scoped")
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        cases = exam.judge(exam.good_lines())
    except exam.HonorError as error:
        fail(str(error))
    if cases != LIMITS_HONOR_PINNED_CASES:
        fail(f"limits-honor: an honest transcript is {cases} cases, the checker pins {LIMITS_HONOR_PINNED_CASES}")
    if refused_controls != LIMITS_HONOR_PINNED_CONTROLS:
        fail(f"limits-honor: {refused_controls} controls, the checker pins {LIMITS_HONOR_PINNED_CONTROLS}")
    if item_cases and item_cases != LIMITS_HONOR_PINNED_CASES:
        fail(f"limits-honor: the item fixes {item_cases} cases, the checker pins {LIMITS_HONOR_PINNED_CASES}")
    if item_controls and item_controls != LIMITS_HONOR_PINNED_CONTROLS:
        fail(f"limits-honor: the item requires {item_controls} controls, the checker pins {LIMITS_HONOR_PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 limits-honor judge: refused {refused_controls} corrupted transcripts")
        return 0
    try:
        observed = exam.judge(run_limits_honor())
    except exam.HonorError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=limits-honor cases={observed} controls={refused_controls}")
    devloop_observations.record(casesObserved=observed, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 limits-honor check: a service honors a declared sample size at or below its ceiling and refuses one above it")
    return 0


GRADING_PINNED_CASES = 60
GRADING_PINNED_CONTROLS = 169


def run_grading() -> list[str]:
    """The component library's test of three cases the booted run does not show, run alone with `--lib` and `--exact`.
    It drives the server half over a link pair on the host and prints what each request answered and what it changed."""
    host = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True)
    target = next(line.split(": ", 1)[1] for line in host.stdout.splitlines() if line.startswith("host: "))
    command = [
        "cargo", "test", "--target", target, "-p", "slime-components", "--no-default-features", "--lib",
        "--", "--exact", zenoh_grading_exam.TEST, "--nocapture", "--test-threads=1",
    ]
    result = subprocess.run(command, cwd=ROOT / "components", capture_output=True, text=True, env={**_os.environ})
    output = result.stdout + result.stderr
    if result.returncode != 0:
        _sys.stderr.write(output[-4000:])
        fail(f"{' '.join(command)} exited {result.returncode}")
    if not server_run_is_scoped(output, zenoh_grading_exam.TEST):
        fail(f"grading: the run was not of {zenoh_grading_exam.TEST} alone")
    return zenoh_grading_exam.exam_lines(result.stdout)


def grading_main(controls_only: bool) -> int:
    """A second boot, a malformed request and a stalled link, judged on the host. The judge reuses the server exam's
    restatement of the client's rules, so that exam's controls on those rules run first. The exam raises at the first
    line that differs, so a run that returns has matched every line."""
    exam = zenoh_grading_exam
    test = exam.TEST
    alone = f"test {test} ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored\n"
    two_tests = f"test {test} ... ok\ntest other ... ok\n\ntest result: ok. 2 passed; 0 failed; 0 ignored\n"
    server_test = f"test {zenoh_server_exam.TEST} ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored\n"
    if not server_run_is_scoped(alone, test):
        fail("control: a run of the grading test alone was read as not scoped")
    for label, text in (("a run of two tests", two_tests), ("a run of the server exam", server_test), ("an empty run", "")):
        if server_run_is_scoped(text, test):
            fail(f"control: {label} was read as the grading run")
    try:
        zenoh_server_exam.acceptance_controls()
        positive, refusals = exam.judge(exam.good_lines())
        refused_controls = exam.all_controls()
    except (exam.GradingExamError, zenoh_server_exam.ServerExamError, zenoh_client_wire_exam.WireError) as error:
        fail(str(error))
    if positive + refusals != GRADING_PINNED_CASES:
        fail(f"grading: an honest transcript is {positive + refusals} cases, the checker pins {GRADING_PINNED_CASES}")
    if refused_controls != GRADING_PINNED_CONTROLS:
        fail(f"grading: {refused_controls} controls, the checker pins {GRADING_PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 grading judge: refused {refused_controls} corrupted records")
        return 0
    try:
        positive, refusals = exam.judge(run_grading())
    except (exam.GradingExamError, zenoh_server_exam.ServerExamError, zenoh_client_wire_exam.WireError) as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=grading cases={positive + refusals} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=positive + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 grading check: a second run repeats the first, a malformed request changes nothing and a stalled link is reported closed")
    return 0


LIMITS_PINNED_CASES = 36
LIMITS_PINNED_CONTROLS = 113


def limits_main(controls_only: bool) -> int:
    """The limits record, its encoder, the generated binding and the declarations the files must hold. The controls run on
    synthetic inputs first. The declarations are patterns: they show that code exists and not what it does."""
    exam = zenoh_limits_exam
    try:
        honest = exam.honest_cases()
        refusals = exam.all_controls()
        cases = honest + len(exam.FACTS) + len(exam.OPTIONAL_BOUNDS)
        if cases != LIMITS_PINNED_CASES:
            fail(f"limits: {cases} cases, the checker pins {LIMITS_PINNED_CASES}")
        if refusals != LIMITS_PINNED_CONTROLS:
            fail(f"limits: {refusals} controls, the checker pins {LIMITS_PINNED_CONTROLS}")
        if controls_only:
            print(f"zenoh profile 0 limits judge: refused {refusals} corrupted inputs")
            return 0
        facts_held = exam.check_facts()
        exam.check_generated()
    except (exam.LimitsExamError, exam.limits.LimitsError, zenoh_client_exam.ClientError) as error:
        fail(f"limits: {error}")
    print(f"[zenoh-profile0] slice=limits cases={honest + facts_held} refusals={refusals} controls={refusals}")
    devloop_observations.record(casesObserved=honest + facts_held, negativeControlsRefused=refusals)
    print("zenoh profile 0 limits check: the record, its encoder, the generated binding and the declarations agree")
    return 0


def service_component_main(controls_only: bool) -> int:
    """The component crate and its registration: declarations the files must hold. The controls run on synthetic files."""
    exam = zenoh_service_component_exam
    try:
        refusals = exam.component_controls()
        if controls_only:
            print(f"zenoh profile 0 service-component judge: refused {refusals} corrupted file sets")
            return 0
        cases = exam.check_component()
    except exam.ComponentExamError as error:
        fail(f"service-component: {error}")
    print(f"[zenoh-profile0] slice=service-component cases={cases} refusals={refusals} controls={refusals}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refusals)
    print("zenoh profile 0 service-component check: the crate, its registration and its library export are in place")
    return 0


SERVICE_BOOTED_CONTROLS = 70


def service_booted_main(controls_only: bool) -> int:
    """The composition and the booted exchange. The facts are read first. The arm then boots the image under QEMU and
    judges its marker chains, so a run that returns has seen the holders exchange through the service."""
    exam = zenoh_service_component_exam
    try:
        refusals = exam.composition_controls() + zenoh_service_arm.controls()
        if refusals != SERVICE_BOOTED_CONTROLS:
            fail(f"service-booted: {refusals} controls, the checker pins {SERVICE_BOOTED_CONTROLS}")
        if controls_only:
            print(f"zenoh profile 0 service-booted judge: refused {refusals} corrupted inputs")
            return 0
        cases = exam.check_composition()
    except (exam.ComponentExamError, zenoh_service_arm.ArmError) as error:
        fail(f"service-booted: {error}")
    arm = subprocess.run(
        [_sys.executable, str(ROOT / "scripts" / "check" / "check-sel4-io-network-plane.py"), "--arm", "zenoh-service"],
        cwd=ROOT, capture_output=True, text=True, env={**_os.environ},
    )
    if arm.returncode != 0:
        _sys.stderr.write((arm.stdout + arm.stderr)[-4000:])
        fail(f"service-booted: the zenoh-service arm exited {arm.returncode}")
    print(f"[zenoh-profile0] slice=service-booted cases={cases + 1} refusals={refusals} controls={refusals}")
    devloop_observations.record(casesObserved=cases + 1, negativeControlsRefused=refusals)
    print("zenoh profile 0 service-booted check: the holders exchanged through the service and an ungranted key was refused")
    return 0


SERVICE_PEER_CONTROLS = 36
PEER_LINE = re.compile(r"^\[(?:zenoh-service|zenoh-peer)\] ")


def service_peer_main(controls_only: bool) -> int:
    """A peer that subscribes receives each publication of the publisher holder once. The facts are read first. The
    arm then boots the image under QEMU, and the judge reads the lines of the service and of the peer."""
    exam = zenoh_service_peer_exam
    try:
        refusals = exam.fact_controls() + exam.controls()
        if refusals != SERVICE_PEER_CONTROLS:
            fail(f"service-peer: {refusals} controls, the checker pins {SERVICE_PEER_CONTROLS}")
        if controls_only:
            print(f"zenoh profile 0 service-peer judge: refused {refusals} corrupted inputs")
            return 0
        cases = exam.check_facts()
    except exam.PeerExamError as error:
        fail(f"service-peer: {error}")
    with tempfile.TemporaryDirectory() as scratch:
        transcript = _Path(scratch) / "transcript.txt"
        arm = subprocess.run(
            [_sys.executable, str(ROOT / "scripts" / "check" / "check-sel4-io-network-plane.py"), "--arm", "zenoh-service", "--transcript", str(transcript)],
            cwd=ROOT, capture_output=True, text=True, env={**_os.environ},
        )
        if arm.returncode != 0:
            _sys.stderr.write((arm.stdout + arm.stderr)[-4000:])
            fail(f"service-peer: the zenoh-service arm exited {arm.returncode}")
        lines = [line.strip() for line in transcript.read_text(encoding="utf-8").splitlines() if PEER_LINE.match(line.strip())]
    try:
        declared, received = exam.judge(lines)
    except exam.PeerExamError as error:
        fail(f"service-peer: {error}")
    print(f"[zenoh-profile0] slice=service-peer cases={cases + declared + received} refusals={refusals} controls={refusals}")
    devloop_observations.record(casesObserved=cases + declared + received, negativeControlsRefused=refusals)
    print("zenoh profile 0 service-peer check: the peer declared one subscriber and received each publication of alpha once")
    return 0


SERVICE_FOUR_CONTROLS = 68


def service_four_main(controls_only: bool) -> int:
    """The component and the composition for four holders and six rows. The facts are read first. The arm then boots
    the image under QEMU, and the judge reads the lines of the service and of the peer against the grants."""
    exam = zenoh_service_four_exam
    try:
        refusals = exam.fact_controls() + exam.controls()
        if refusals != SERVICE_FOUR_CONTROLS:
            fail(f"service-four: {refusals} controls, the checker pins {SERVICE_FOUR_CONTROLS}")
        if controls_only:
            print(f"zenoh profile 0 service-four judge: refused {refusals} corrupted inputs")
            return 0
        cases = exam.check_facts()
    except exam.FourExamError as error:
        fail(f"service-four: {error}")
    with tempfile.TemporaryDirectory() as scratch:
        transcript = _Path(scratch) / "transcript.txt"
        arm = subprocess.run(
            [_sys.executable, str(ROOT / "scripts" / "check" / "check-sel4-io-network-plane.py"), "--arm", "zenoh-service-four", "--transcript", str(transcript)],
            cwd=ROOT, capture_output=True, text=True, env={**_os.environ},
        )
        if arm.returncode != 0:
            _sys.stderr.write((arm.stdout + arm.stderr)[-4000:])
            fail(f"service-four: the zenoh-service-four arm exited {arm.returncode}")
        lines = [line.strip() for line in transcript.read_text(encoding="utf-8").splitlines() if PEER_LINE.match(line.strip())]
    try:
        published, denied, received = exam.judge(lines)
    except exam.FourExamError as error:
        fail(f"service-four: {error}")
    observed = cases + published + denied + received
    print(f"[zenoh-profile0] slice=service-four cases={observed} refusals={refusals} controls={refusals}")
    devloop_observations.record(casesObserved=observed, negativeControlsRefused=refusals)
    print("zenoh profile 0 service-four check: four holders exchanged through the service and the service refused the key beta lacks")
    return 0


SERVICE_CHUNKS_CONTROLS = 66
CHUNKS_LINE = re.compile(r"^\[(?:zenoh-service|zenoh-chunks-peer|alpha|beta)\] ")


CHUNKS_TARGET = "zenoh_service_chunks_check"


def service_chunks_main(controls_only: bool, save: _Path | None = None, replay: _Path | None = None) -> int:
    """The composition that moves one sample of 8176 bytes in two chunks. The facts are read first. The arm then boots the
    image under QEMU, and the judge reads the lines of the service, the peer and the two holders. `save` writes the transcript
    the judge reads into a new directory, and `replay` judges a saved one and boots nothing. A replay tests this judge and
    not the product, so it records no observation and does not read the files of the composition, which a planning branch
    does not carry."""
    exam = zenoh_service_chunks_exam
    try:
        refusals = exam.fact_controls() + exam.controls()
        if refusals != SERVICE_CHUNKS_CONTROLS:
            fail(f"service-chunks: {refusals} controls, the checker pins {SERVICE_CHUNKS_CONTROLS}")
        if controls_only:
            print(f"zenoh profile 0 service-chunks judge: refused {refusals} corrupted inputs")
            return 0
        cases = exam.check_facts() if replay is None else 0
    except exam.ChunksExamError as error:
        fail(f"service-chunks: {error}")
    if replay is not None:
        try:
            text = exam_replay.load(replay, CHUNKS_TARGET)["transcript.txt"].decode("utf-8")
        except (exam_replay.ReplayError, KeyError) as error:
            fail(f"service-chunks: {error}")
    else:
        with tempfile.TemporaryDirectory() as scratch:
            transcript = _Path(scratch) / "transcript.txt"
            arm = subprocess.run(
                [_sys.executable, str(ROOT / "scripts" / "check" / "check-sel4-io-network-plane.py"), "--arm", "zenoh-service-chunks", "--transcript", str(transcript)],
                cwd=ROOT, capture_output=True, text=True, env={**_os.environ},
            )
            if arm.returncode != 0:
                _sys.stderr.write((arm.stdout + arm.stderr)[-4000:])
                fail(f"service-chunks: the zenoh-service-chunks arm exited {arm.returncode}")
            text = transcript.read_text(encoding="utf-8")
        if save is not None:
            try:
                exam_replay.save(save, CHUNKS_TARGET, {"transcript.txt": text.encode("utf-8")})
            except exam_replay.ReplayError as error:
                fail(f"service-chunks: {error}")
    lines = [line.strip() for line in text.splitlines() if CHUNKS_LINE.match(line.strip())]
    try:
        moved, agreeing = exam.judge(lines)
    except exam.ChunksExamError as error:
        fail(f"service-chunks: {error}")
    observed = cases + moved + agreeing
    print(f"[zenoh-profile0] slice=service-chunks cases={observed} refusals={refusals} controls={refusals}")
    if replay is None:
        devloop_observations.record(casesObserved=observed, negativeControlsRefused=refusals)
    print("zenoh profile 0 service-chunks check: one sample of 8176 bytes moved in two chunks, and the publisher, the subscriber and the peer agree on its length and SHA-256")
    return 0


SERVICE_FAULT_CONTROLS = 66
FAULT_LINE = re.compile(r"^\[(?:zenoh-service|zenoh-peer|victim|zenoh-supervisor)\] ")


def service_fault_main(controls_only: bool) -> int:
    """The composition with a holder that faults. The facts are read first. The arm then boots the image under QEMU, and the
    judge reads the lines of the service, the peer, the victim and the supervisor."""
    exam = zenoh_service_fault_exam
    try:
        refusals = exam.fact_controls() + exam.controls()
        if refusals != SERVICE_FAULT_CONTROLS:
            fail(f"service-fault: {refusals} controls, the checker pins {SERVICE_FAULT_CONTROLS}")
        if controls_only:
            print(f"zenoh profile 0 service-fault judge: refused {refusals} corrupted inputs")
            return 0
        cases = exam.check_facts()
    except exam.FaultExamError as error:
        fail(f"service-fault: {error}")
    with tempfile.TemporaryDirectory() as scratch:
        transcript = _Path(scratch) / "transcript.txt"
        arm = subprocess.run(
            [_sys.executable, str(ROOT / "scripts" / "check" / "check-sel4-io-network-plane.py"), "--arm", "zenoh-service-fault", "--transcript", str(transcript)],
            cwd=ROOT, capture_output=True, text=True, env={**_os.environ},
        )
        if arm.returncode != 0:
            _sys.stderr.write((arm.stdout + arm.stderr)[-4000:])
            fail(f"service-fault: the zenoh-service-fault arm exited {arm.returncode}")
        lines = [line.strip() for line in transcript.read_text(encoding="utf-8").splitlines() if FAULT_LINE.match(line.strip())]
    try:
        published, denied, received = exam.judge(lines)
    except exam.FaultExamError as error:
        fail(f"service-fault: {error}")
    observed = cases + published + denied + received
    print(f"[zenoh-profile0] slice=service-fault cases={observed} refusals={refusals} controls={refusals}")
    devloop_observations.record(casesObserved=observed, negativeControlsRefused=refusals)
    print("zenoh profile 0 service-fault check: the service reclaimed a holder that faulted and served the others")
    return 0


SERVICE_HOSTILE_CONTROLS = 83
HOSTILE_LINE = re.compile(r"^\[(?:zenoh-service|zenoh-peer|mallory|zenoh-hostile-supervisor)\] ")


def service_hostile_main(controls_only: bool) -> int:
    """The composition with a holder that breaks the protocol. The facts are read first. The arm then boots the image under
    QEMU, and the judge reads the lines of the service, the peer, the hostile holder and the supervisor."""
    exam = zenoh_service_hostile_exam
    try:
        refusals = exam.fact_controls() + exam.controls()
        if refusals != SERVICE_HOSTILE_CONTROLS:
            fail(f"service-hostile: {refusals} controls, the checker pins {SERVICE_HOSTILE_CONTROLS}")
        if controls_only:
            print(f"zenoh profile 0 service-hostile judge: refused {refusals} corrupted inputs")
            return 0
        cases = exam.check_facts()
    except exam.HostileExamError as error:
        fail(f"service-hostile: {error}")
    with tempfile.TemporaryDirectory() as scratch:
        transcript = _Path(scratch) / "transcript.txt"
        arm = subprocess.run(
            [_sys.executable, str(ROOT / "scripts" / "check" / "check-sel4-io-network-plane.py"), "--arm", "zenoh-service-hostile", "--transcript", str(transcript)],
            cwd=ROOT, capture_output=True, text=True, env={**_os.environ},
        )
        if arm.returncode != 0:
            _sys.stderr.write((arm.stdout + arm.stderr)[-4000:])
            fail(f"service-hostile: the zenoh-service-hostile arm exited {arm.returncode}")
        lines = [line.strip() for line in transcript.read_text(encoding="utf-8").splitlines() if HOSTILE_LINE.match(line.strip())]
    try:
        published, denied, received = exam.judge(lines)
    except exam.HostileExamError as error:
        fail(f"service-hostile: {error}")
    observed = cases + published + denied + received
    print(f"[zenoh-profile0] slice=service-hostile cases={observed} refusals={refusals} controls={refusals}")
    devloop_observations.record(casesObserved=observed, negativeControlsRefused=refusals)
    print("zenoh profile 0 service-hostile check: a holder broke the protocol and the service answered it and served the others")
    return 0


SERVICE_STACK_BOOT_CONTROLS = 35


def stack_boot_main(controls_only: bool) -> int:
    """The stack the service measures on seL4. The facts are read first. The arm then boots the four-holder image under QEMU,
    and the judge reads the stack line the service prints after its last line."""
    exam = zenoh_stack_boot_exam
    try:
        refusals = exam.fact_controls() + exam.controls()
        if refusals != SERVICE_STACK_BOOT_CONTROLS:
            fail(f"stack-boot: {refusals} controls, the checker pins {SERVICE_STACK_BOOT_CONTROLS}")
        if controls_only:
            print(f"zenoh profile 0 stack-boot judge: refused {refusals} corrupted inputs")
            return 0
        cases = exam.check_facts()
    except exam.StackBootError as error:
        fail(f"stack-boot: {error}")
    with tempfile.TemporaryDirectory() as scratch:
        transcript = _Path(scratch) / "transcript.txt"
        arm = subprocess.run(
            [_sys.executable, str(ROOT / "scripts" / "check" / "check-sel4-io-network-plane.py"), "--arm", "zenoh-service-four", "--transcript", str(transcript)],
            cwd=ROOT, capture_output=True, text=True, env={**_os.environ},
        )
        if arm.returncode != 0:
            _sys.stderr.write((arm.stdout + arm.stderr)[-4000:])
            fail(f"stack-boot: the zenoh-service-four arm exited {arm.returncode}")
        lines = [line.strip() for line in transcript.read_text(encoding="utf-8").splitlines() if line.strip().startswith("[zenoh-service] ")]
    try:
        used, span, declared = exam.judge(lines)
    except exam.StackBootError as error:
        fail(f"stack-boot: {error}")
    print(f"[zenoh-profile0] slice=stack-boot used={used} span={span} declared={declared} cases={cases + 1} controls={refusals}")
    devloop_observations.record(casesObserved=cases + 1, negativeControlsRefused=refusals)
    print("zenoh profile 0 stack-boot check: the service ran four holders in less stack than it declares")
    return 0


SERVICE_STACK_COMPOSITIONS_CONTROLS = 22


def _boot_arm(arm_name: str, pattern: re.Pattern[str]) -> list[str]:
    """Boot one arm of the network plane checker and return the lines of the components the judge reads."""
    with tempfile.TemporaryDirectory() as scratch:
        transcript = _Path(scratch) / "transcript.txt"
        arm = subprocess.run(
            [_sys.executable, str(ROOT / "scripts" / "check" / "check-sel4-io-network-plane.py"), "--arm", arm_name, "--transcript", str(transcript)],
            cwd=ROOT, capture_output=True, text=True, env={**_os.environ},
        )
        if arm.returncode != 0:
            _sys.stderr.write((arm.stdout + arm.stderr)[-4000:])
            fail(f"stack-compositions: the {arm_name} arm exited {arm.returncode}")
        return [line.strip() for line in transcript.read_text(encoding="utf-8").splitlines() if pattern.match(line.strip())]


def stack_compositions_main(controls_only: bool) -> int:
    """The stack line in the compositions of the plain service and of the faulting holder. The controls run first. The two arms then
    boot under QEMU, and each transcript goes to the judge of its composition and to the judge of the stack line."""
    exam = zenoh_stack_compositions_exam
    try:
        refusals = exam.controls()
    except exam.StackCompositionsError as error:
        fail(f"stack-compositions: {error}")
    if refusals != SERVICE_STACK_COMPOSITIONS_CONTROLS:
        fail(f"stack-compositions: {refusals} controls, the checker pins {SERVICE_STACK_COMPOSITIONS_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 stack-compositions judge: refused {refusals} corrupted inputs")
        return 0
    plain = _boot_arm("zenoh-service", PEER_LINE)
    faulted = _boot_arm("zenoh-service-fault", FAULT_LINE)
    try:
        used_plain = exam.judge_plain(plain)
        used_fault = exam.judge_fault(faulted)
    except exam.StackCompositionsError as error:
        fail(f"stack-compositions: {error}")
    print(f"[zenoh-profile0] slice=stack-compositions plain={used_plain} fault={used_fault} controls={refusals}")
    devloop_observations.record(casesObserved=2, negativeControlsRefused=refusals)
    print("zenoh profile 0 stack-compositions check: the service ran in two more compositions in less stack than it declares")
    return 0


SERVICE_RECLAIM_RELEASE_CONTROLS = 38
ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*m")


def reclaim_release_main(controls_only: bool) -> int:
    """What the root and the service print when the faulting holder is reclaimed. The controls run first. The arm then boots the
    image under QEMU, and the judge reads the root's lines and the service's lines from the transcript."""
    exam = zenoh_reclaim_release_exam
    try:
        refusals = exam.controls()
    except exam.ReclaimError as error:
        fail(f"reclaim-release: {error}")
    if refusals != SERVICE_RECLAIM_RELEASE_CONTROLS:
        fail(f"reclaim-release: {refusals} controls, the checker pins {SERVICE_RECLAIM_RELEASE_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 reclaim-release judge: refused {refusals} corrupted inputs")
        return 0
    with tempfile.TemporaryDirectory() as scratch:
        transcript = _Path(scratch) / "transcript.txt"
        arm = subprocess.run(
            [_sys.executable, str(ROOT / "scripts" / "check" / "check-sel4-io-network-plane.py"), "--arm", "zenoh-service-fault", "--transcript", str(transcript)],
            cwd=ROOT, capture_output=True, text=True, env={**_os.environ},
        )
        if arm.returncode != 0:
            _sys.stderr.write((arm.stdout + arm.stderr)[-4000:])
            fail(f"reclaim-release: the zenoh-service-fault arm exited {arm.returncode}")
        lines = [ANSI_ESCAPE.sub("", line).strip() for line in transcript.read_text(encoding="utf-8").splitlines()]
    try:
        lent, reused = exam.judge(lines)
    except exam.ReclaimError as error:
        fail(f"reclaim-release: {error}")
    print(f"[zenoh-profile0] slice=reclaim-release lent={lent} reused={reused} controls={refusals}")
    devloop_observations.record(casesObserved=lent + reused, negativeControlsRefused=refusals)
    print("zenoh profile 0 reclaim-release check: the root reclaimed the faulted holder and the service reused its buffer slots")
    return 0


ROUTER_FILTER = "zenoh_profile0::router_role_tests::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
ROUTER_TESTS = tuple(f"zenoh_profile0::router_role_tests::{name}" for name in (
    "the_router_exam",
))


def exam_lines_router(output: str) -> list[str]:
    """The `[zenoh-exam] router ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("router ")]


def run_router() -> list[str]:
    # The captures reach the Rust test only through this variable, one run to a line: name, INIT_SYN, INIT_ACK, OPEN_ACK.
    environment = {**_os.environ, "ZENOH_RMW_ROUTER_RUNS": "\n".join(" ".join(run) for run in zenoh_rmw_router.RUNS)}
    stdout, output = cargo_tests((ROUTER_FILTER,), environment)
    passed = tests_passed(output)
    missing = [name for name in ROUTER_TESTS if name not in passed]
    if missing:
        fail(f"router: the exam's tests did not run and pass ({len(missing)} of {len(ROUTER_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_router(stdout)


def router_main(controls_only: bool) -> int:
    sample = "\n".join(f"test {name} ... ok" for name in ROUTER_TESTS[1:])
    if all(name in tests_passed(sample) for name in ROUTER_TESTS):
        fail("control: a run with a router exam test missing was read as complete")
    exam = zenoh_router_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.RouterExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"router: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"router: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"router: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"router: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 router judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_router())
    except exam.RouterExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=router cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 router check: a listener with the router role wrote the INIT_ACK and the OPEN_ACK of rmw_zenohd, and a listener with no router role still refused a client and a router")
    return 0


ROUTER_LINK_FILTER = "zenoh_link::router_role_tests::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
ROUTER_LINK_TESTS = tuple(f"zenoh_link::router_role_tests::{name}" for name in (
    "the_router_link_exam",
))


def exam_lines_router_link_role(output: str) -> list[str]:
    """The `[zenoh-exam] linkrouter ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("linkrouter ")]


def run_router_link() -> list[str]:
    # The session exam runs first and is judged on this path: a link with the router role built on a session that no longer
    # writes the router's bytes proves nothing.
    try:
        zenoh_router_exam.judge(run_router())
    except zenoh_router_exam.RouterExamError as error:
        fail(str(error))
    # The captures reach the Rust test only through this variable, one run to a line: name, INIT_SYN, INIT_ACK, OPEN_ACK.
    environment = {**_os.environ, "ZENOH_RMW_ROUTER_RUNS": "\n".join(" ".join(run) for run in zenoh_rmw_router.RUNS)}
    stdout, output = cargo_tests((ROUTER_LINK_FILTER,), environment)
    passed = tests_passed(output)
    missing = [name for name in ROUTER_LINK_TESTS if name not in passed]
    if missing:
        fail(f"router-link: the exam's tests did not run and pass ({len(missing)} of {len(ROUTER_LINK_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_router_link_role(stdout)


def router_link_main(controls_only: bool) -> int:
    try:
        zenoh_router_exam.all_controls()
    except zenoh_router_exam.RouterExamError as error:
        fail(str(error))
    sample = "\n".join(f"test {name} ... ok" for name in ROUTER_LINK_TESTS[1:])
    if all(name in tests_passed(sample) for name in ROUTER_LINK_TESTS):
        fail("control: a run with a router-link exam test missing was read as complete")
    exam = zenoh_router_link_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.RouterLinkExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"router-link: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"router-link: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"router-link: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"router-link: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 router-link judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_router_link())
    except exam.RouterLinkExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=router-link cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 router-link check: a listener link with the router role wrote the INIT_ACK and the OPEN_ACK of rmw_zenohd through a byte stream, and a link with no router role still refused a client")
    return 0


CLOSE_FULL_FILTER = "zenoh_link::close_full_tests::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
CLOSE_FULL_TESTS = tuple(f"zenoh_link::close_full_tests::{name}" for name in (
    "the_full_slot_close_exam",
))


def exam_lines_close_full(output: str) -> list[str]:
    """The `[zenoh-exam] closefull ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("closefull ")]


def run_close_full() -> list[str]:
    stdout, output = cargo_tests((CLOSE_FULL_FILTER,), dict(_os.environ))
    passed = tests_passed(output)
    missing = [name for name in CLOSE_FULL_TESTS if name not in passed]
    if missing:
        fail(f"close-full: the exam's tests did not run and pass ({len(missing)} of {len(CLOSE_FULL_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_close_full(stdout)


def close_full_main(controls_only: bool) -> int:
    sample = "\n".join(f"test {name} ... ok" for name in CLOSE_FULL_TESTS[1:])
    if all(name in tests_passed(sample) for name in CLOSE_FULL_TESTS):
        fail("control: a run with a close-full exam test missing was read as complete")
    exam = zenoh_close_full_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.CloseFullExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"close-full: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"close-full: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"close-full: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"close-full: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 close-full judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_close_full())
    except exam.CloseFullExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=close-full cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 close-full check: a plain link, a graph link and a link with the router role wrote its held batches and no CLOSE when its send window was full at the end, and its CLOSE when a slot was free")
    return 0


GRANTS_TABLE_TEST = "every_table_decodes_to_its_rows_or_is_refused"
TABLE_LINE = re.compile(r"\[zenoh-exam\] (grantstable .*)$")


def grants_table_run_is_scoped(output: str) -> bool:
    """Whether the run was of the table test alone: it passed and nothing else in the target ran."""
    results = re.findall(r"test result: (\w+)\. (\d+) passed; (\d+) failed", output)
    return tests_passed(output) == {GRANTS_TABLE_TEST} and results == [("ok", "1", "0")]


def run_grants_table(tables_text: str | None = None) -> list[str]:
    """The proto crate's test of the table decoder, run alone with `--exact`. The slice writes the tables from the
    Python encoder to a file and the test reads them, so the decoder never judges bytes the Rust wrote. Run twice, on
    the tables and on the tables with one replaced, it shows the test reads the file: a test that prints constants
    prints the same lines both times."""
    host = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True)
    target = next(line.split(": ", 1)[1] for line in host.stdout.splitlines() if line.startswith("host: "))
    (ROOT / "build").mkdir(exist_ok=True)
    scratch = _Path(tempfile.mkdtemp(prefix="zenoh-grants-table-", dir=ROOT / "build"))
    try:
        tables = scratch / "tables.txt"
        tables.write_text(zenoh_grants_table_exam.input_file_text() if tables_text is None else tables_text, encoding="utf-8")
        command = [
            "cargo", "test", "--target", target, "-p", "slime-proto", "--test", "zenoh_service_grants_table",
            "--", "--exact", GRANTS_TABLE_TEST, "--nocapture", "--test-threads=1",
        ]
        result = subprocess.run(command, cwd=ROOT / "components", capture_output=True, text=True, env={**_os.environ, "SLIME_GRANTS_TABLES": str(tables)})
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    output = result.stdout + result.stderr
    if result.returncode != 0:
        _sys.stderr.write(output[-4000:])
        fail(f"{' '.join(command)} exited {result.returncode}")
    if GRANTS_TABLE_TEST not in tests_passed(output):
        fail(f"grants-table: the exam's test did not run and pass: {GRANTS_TABLE_TEST}")
    if not grants_table_run_is_scoped(output):
        fail(f"grants-table: the run was not of {GRANTS_TABLE_TEST} alone, so its lines cannot be attributed to it")
    return [match.group(1).strip() for line in result.stdout.splitlines() if (match := TABLE_LINE.search(line))]


def grants_table_main(controls_only: bool) -> int:
    if GRANTS_TABLE_TEST in tests_passed(""):
        fail("control: a run with the grants table test missing was read as complete")
    alone = f"test {GRANTS_TABLE_TEST} ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored\n"
    two = f"test {GRANTS_TABLE_TEST} ... ok\ntest other ... ok\n\ntest result: ok. 2 passed; 0 failed; 0 ignored\n"
    other = "test other ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored\n"
    if not grants_table_run_is_scoped(alone):
        fail("control: a run of the grants table test alone was read as not scoped")
    if grants_table_run_is_scoped(two) or grants_table_run_is_scoped(other) or grants_table_run_is_scoped(""):
        fail("control: a run of more than the grants table test, or of another test, was read as scoped")
    try:
        zenoh_grants_table_exam.honest_cases()
        refused_controls = zenoh_grants_table_exam.all_controls()
        item_cases, item_controls = zenoh_grants_table_exam.item_pins()
        positive, refusals = zenoh_grants_table_exam.judge(zenoh_grants_table_exam.good_lines())
    except (zenoh_grants_table_exam.TableExamError, zenoh_client_exam.ClientError) as error:
        fail(str(error))
    if positive + refusals != zenoh_grants_table_exam.PINNED_CASES:
        fail(f"grants-table: an honest transcript is {positive + refusals} cases, the checker pins {zenoh_grants_table_exam.PINNED_CASES}")
    if refused_controls != zenoh_grants_table_exam.PINNED_CONTROLS:
        fail(f"grants-table: {refused_controls} controls, the checker pins {zenoh_grants_table_exam.PINNED_CONTROLS}")
    if item_cases and item_cases != zenoh_grants_table_exam.PINNED_CASES:
        fail(f"grants-table: the admitted item fixes {item_cases} cases, the checker pins {zenoh_grants_table_exam.PINNED_CASES}")
    if item_controls and item_controls != zenoh_grants_table_exam.PINNED_CONTROLS:
        fail(f"grants-table: the admitted item requires {item_controls} controls, the checker pins {zenoh_grants_table_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 grants-table judge: refused {refused_controls} corrupted records")
        return 0
    try:
        zenoh_grants_table_exam.check_generated()
        zenoh_grants_table_exam.check_exports()
        positive, refusals = zenoh_grants_table_exam.judge(run_grants_table())
        # The second run replaces one honest table. A test that read the file prints the probe table's line, and a test
        # that prints constants prints the first run's line again.
        zenoh_grants_table_exam.judge_probe(run_grants_table(zenoh_grants_table_exam.probe_file_text()))
    except (zenoh_grants_table_exam.TableExamError, zenoh_client_exam.ClientError) as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=grants-table cases={positive + refusals} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=positive + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 grants-table check: the encoder, the generated records and the Rust decoder agree on every table")
    return 0


SERVICE_FILTER = "zenoh_service::"
SERVICE_TESTS = ("zenoh_service::the_service_exam",)


def run_service() -> list[str]:
    # The service core stands on the session's subscriptions and on the subscription id an event carries, so
    # the session exam, the links exam and, through it, the stock corpus and the stock-peer exam all run and
    # are judged here: a change to the session that the core needs may not move any of them.
    try:
        zenoh_subscribers_exam.judge(run_subscribers())
    except zenoh_subscribers_exam.SubscribersError as error:
        fail(str(error))
    stdout, output = cargo_tests((SERVICE_FILTER,), {**_os.environ})
    passed = tests_passed(output)
    missing = [name for name in SERVICE_TESTS if name not in passed]
    if missing:
        fail(f"service: the exam's tests did not run and pass ({len(missing)} of {len(SERVICE_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines(stdout)


def service_main(controls_only: bool) -> int:
    neighbour_controls(subscribers=True)
    if all(name in tests_passed("") for name in SERVICE_TESTS):
        fail("control: a run with the service exam test missing was read as complete")
    try:
        refused_controls = zenoh_service_exam.all_controls()
        item_cases, item_controls = zenoh_service_exam.item_pins()
        positive, refusals = zenoh_service_exam.judge(zenoh_service_exam.good_lines())
    except (zenoh_service_exam.ServiceError, zenoh_grants_exam.GrantsError) as error:
        fail(str(error))
    if positive + refusals != zenoh_service_exam.PINNED_CASES:
        fail(f"service: an honest transcript is {positive + refusals} cases, the checker pins {zenoh_service_exam.PINNED_CASES}")
    if refused_controls != zenoh_service_exam.PINNED_CONTROLS:
        fail(f"service: {refused_controls} controls, the checker pins {zenoh_service_exam.PINNED_CONTROLS}")
    if item_cases and item_cases != zenoh_service_exam.PINNED_CASES:
        fail(f"service: the admitted item fixes {item_cases} cases, the checker pins {zenoh_service_exam.PINNED_CASES}")
    if item_controls and item_controls != zenoh_service_exam.PINNED_CONTROLS:
        fail(f"service: the admitted item requires {item_controls} controls, the checker pins {zenoh_service_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 service judge: refused {refused_controls} corrupted records")
        return 0
    try:
        positive, refusals = zenoh_service_exam.judge(run_service())
    except zenoh_service_exam.ServiceError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=service cases={positive} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=positive + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 service check: the core serves each holder what its grants allow, tells a slow one what it lost, and refuses what it cannot serve")
    return 0


SERVICE_RANGES_FILTER = "zenoh_service_ranges::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
SERVICE_RANGES_TESTS = ("zenoh_service_ranges::the_ranges_exam",)


def exam_lines_service_ranges(output: str) -> list[str]:
    """The `[zenoh-exam] serviceranges ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("serviceranges ")]


def run_service_ranges() -> list[str]:
    stdout, output = cargo_tests((SERVICE_RANGES_FILTER,), {**_os.environ})
    passed = tests_passed(output)
    missing = [name for name in SERVICE_RANGES_TESTS if name not in passed]
    if missing:
        fail(f"service-ranges: the exam's tests did not run and pass ({len(missing)} of {len(SERVICE_RANGES_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_service_ranges(stdout)


def service_ranges_main(controls_only: bool) -> int:
    if all(name in tests_passed("") for name in SERVICE_RANGES_TESTS):
        fail("control: a run with the service-ranges exam test missing was read as complete")
    exam = zenoh_service_ranges_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.RangesError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"service-ranges: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"service-ranges: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"service-ranges: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"service-ranges: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 service-ranges judge: refused {refused_controls} corrupted records")
        return 0
    try:
        positive, refusals = exam.judge(run_service_ranges())
    except exam.RangesError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=service-ranges cases={positive + refusals} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=positive + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 service-ranges check: the core stores each sample in a cell of the lent arena, keeps it intact across a full ring, and is the same size for a 12-byte cell and a 1024-byte cell")
    return 0


STORED_SUBSCRIPTION_FILTER = "zenoh_stored_subscription::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
STORED_SUBSCRIPTION_TESTS = ("zenoh_stored_subscription::the_stored_subscription_exam",)


def exam_lines_stored_subscription(output: str) -> list[str]:
    """The `[zenoh-exam] storedsub ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("storedsub ")]


def run_stored_subscription() -> list[str]:
    stdout, output = cargo_tests((STORED_SUBSCRIPTION_FILTER,), {**_os.environ})
    passed = tests_passed(output)
    missing = [name for name in STORED_SUBSCRIPTION_TESTS if name not in passed]
    if missing:
        fail(f"stored-subscription: the exam's tests did not run and pass ({len(missing)} of {len(STORED_SUBSCRIPTION_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_stored_subscription(stdout)


def stored_subscription_main(controls_only: bool) -> int:
    if all(name in tests_passed("") for name in STORED_SUBSCRIPTION_TESTS):
        fail("control: a run with the stored-subscription exam test missing was read as complete")
    exam = zenoh_stored_subscription_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.StoredError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"stored-subscription: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"stored-subscription: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"stored-subscription: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"stored-subscription: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 stored-subscription judge: refused {refused_controls} corrupted records")
        return 0
    try:
        positive, refusals = exam.judge(run_stored_subscription())
    except exam.StoredError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=stored-subscription cases={positive + refusals} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=positive + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 stored-subscription check: a Put joined from fragments, by its key or by an alias, names the subscription that matched, and a Put for an undeclared key stores nothing")
    return 0


SERVICE_RECEIVE_FILTER = "zenoh_service_receive::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
SERVICE_RECEIVE_TESTS = ("zenoh_service_receive::the_service_receive_exam",)


def exam_lines_service_receive(output: str) -> list[str]:
    """The `[zenoh-exam] servicereceive ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("servicereceive ")]


def run_service_receive() -> list[str]:
    stdout, output = cargo_tests((SERVICE_RECEIVE_FILTER,), {**_os.environ})
    passed = tests_passed(output)
    missing = [name for name in SERVICE_RECEIVE_TESTS if name not in passed]
    if missing:
        fail(f"service-receive: the exam's tests did not run and pass ({len(missing)} of {len(SERVICE_RECEIVE_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_service_receive(stdout)


def service_receive_main(controls_only: bool) -> int:
    if all(name in tests_passed("") for name in SERVICE_RECEIVE_TESTS):
        fail("control: a run with the service-receive exam test missing was read as complete")
    exam = zenoh_service_receive_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.ReceiveError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"service-receive: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"service-receive: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"service-receive: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"service-receive: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 service-receive judge: refused {refused_controls} corrupted records")
        return 0
    try:
        positive, refusals = exam.judge(run_service_receive())
    except exam.ReceiveError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=service-receive cases={positive + refusals} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=positive + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 service-receive check: the core over a heap-mode link copies each joined sample into the arena of every subscribed holder, routed by its subscription, and refuses a publication above the frame")
    return 0


SERVICE_SEND_FILTER = "zenoh_service_send::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
SERVICE_SEND_TESTS = ("zenoh_service_send::the_service_send_exam",)


def exam_lines_service_send(output: str) -> list[str]:
    """The `[zenoh-exam] servicesend ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("servicesend ")]


def run_service_send() -> list[str]:
    stdout, output = cargo_tests((SERVICE_SEND_FILTER,), {**_os.environ})
    passed = tests_passed(output)
    missing = [name for name in SERVICE_SEND_TESTS if name not in passed]
    if missing:
        fail(f"service-send: the exam's tests did not run and pass ({len(missing)} of {len(SERVICE_SEND_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_service_send(stdout)


def service_send_main(controls_only: bool) -> int:
    if all(name in tests_passed("") for name in SERVICE_SEND_TESTS):
        fail("control: a run with the service-send exam test missing was read as complete")
    exam = zenoh_service_send_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.SendError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"service-send: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"service-send: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"service-send: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"service-send: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 service-send judge: refused {refused_controls} corrupted records")
        return 0
    try:
        positive, refusals = exam.judge(run_service_send())
    except exam.SendError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=service-send cases={positive + refusals} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=positive + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 service-send check: the core sends a publication above the whole-frame size as fragments, one for each advance, keeps settle waiting until the last has left, and delivers the local copies after it")
    return 0


SERVICE_LINK_FILTER = "zenoh_service_link::"
SERVICE_LINK_TESTS = ("zenoh_service_link::the_service_link_exam",)


def run_service_link() -> list[str]:
    # The core over a link sits beside the session-based core and shares its type, so the session-based core's
    # exam runs and is judged here with the exams under it (`run_service` runs the subscribers exam, the links
    # exam and the stock-peer exam). A change that regresses the retained core fails this gate too.
    try:
        positive, refusals = zenoh_service_exam.judge(run_service())
    except zenoh_service_exam.ServiceError as error:
        fail(str(error))
    if positive + refusals != zenoh_service_exam.PINNED_CASES:
        fail(f"service-link: the retained service exam is {positive + refusals} cases, the checker pins {zenoh_service_exam.PINNED_CASES}")
    stdout, output = cargo_tests((SERVICE_LINK_FILTER,), {**_os.environ})
    passed = tests_passed(output)
    missing = [name for name in SERVICE_LINK_TESTS if name not in passed]
    if missing:
        fail(f"service-link: the exam's tests did not run and pass ({len(missing)} of {len(SERVICE_LINK_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines(stdout)


def service_link_main(controls_only: bool) -> int:
    neighbour_controls(subscribers=True)
    if all(name in tests_passed("") for name in SERVICE_LINK_TESTS):
        fail("control: a run with the service-link exam test missing was read as complete")
    if all(name in tests_passed("") for name in SERVICE_TESTS):
        fail("control: a run with the retained service exam test missing was read as complete")
    # The retained core's judge and its controls are a precondition, as the neighbours' are. Its refusals are
    # not counted: they belong to the service gate, which pins them.
    try:
        retained_controls = zenoh_service_exam.all_controls()
        retained_positive, retained_refusals = zenoh_service_exam.judge(zenoh_service_exam.good_lines())
    except (zenoh_service_exam.ServiceError, zenoh_grants_exam.GrantsError) as error:
        fail(str(error))
    if retained_positive + retained_refusals != zenoh_service_exam.PINNED_CASES or retained_controls != zenoh_service_exam.PINNED_CONTROLS:
        fail(f"service-link: the retained service exam is {retained_positive + retained_refusals} cases and {retained_controls} controls, the checker pins {zenoh_service_exam.PINNED_CASES} and {zenoh_service_exam.PINNED_CONTROLS}")
    try:
        refused_controls = zenoh_service_link_exam.all_controls()
        item_cases, item_controls = zenoh_service_link_exam.item_pins()
        positive, refusals = zenoh_service_link_exam.judge(zenoh_service_link_exam.good_lines())
    except (zenoh_service_link_exam.ServiceLinkError, zenoh_grants_exam.GrantsError) as error:
        fail(str(error))
    if positive + refusals != zenoh_service_link_exam.PINNED_CASES:
        fail(f"service-link: an honest transcript is {positive + refusals} cases, the checker pins {zenoh_service_link_exam.PINNED_CASES}")
    if refused_controls != zenoh_service_link_exam.PINNED_CONTROLS:
        fail(f"service-link: {refused_controls} controls, the checker pins {zenoh_service_link_exam.PINNED_CONTROLS}")
    if item_cases and item_cases != zenoh_service_link_exam.PINNED_CASES:
        fail(f"service-link: the admitted item fixes {item_cases} cases, the checker pins {zenoh_service_link_exam.PINNED_CASES}")
    if item_controls and item_controls != zenoh_service_link_exam.PINNED_CONTROLS:
        fail(f"service-link: the admitted item requires {item_controls} controls, the checker pins {zenoh_service_link_exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 service-link judge: refused {refused_controls} corrupted records")
        return 0
    try:
        positive, refusals = zenoh_service_link_exam.judge(run_service_link())
    except zenoh_service_link_exam.ServiceLinkError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=service-link cases={positive + refusals} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=positive + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 service-link check: the core queues through the link, delivers to its rings after the flush, and reports a frame the stream took and then lost")
    return 0


SERVICE_STACK_CASES = 12
SERVICE_STACK_CONTROLS = 163
SERVICE_STACK_FILTER = "zenoh_service_stack::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
SERVICE_STACK_TESTS = ("zenoh_service_stack::the_stack_exam",)
assert len(SERVICE_STACK_TESTS) == 1


def run_service_stack() -> list[str]:
    stdout, output = cargo_tests((SERVICE_STACK_FILTER,), {**_os.environ})
    passed = tests_passed(output)
    missing = [name for name in SERVICE_STACK_TESTS if name not in passed]
    if missing:
        fail(f"service-stack: the exam's tests did not run and pass ({len(missing)} of {len(SERVICE_STACK_TESTS)}): {', '.join(missing[:4])}")
    return [line for line in exam_lines(stdout) if line.startswith("stack ")]


def service_stack_main(controls_only: bool) -> int:
    if all(name in tests_passed("") for name in SERVICE_STACK_TESTS):
        fail("control: a run with the service-stack exam test missing was read as complete")
    # The stack exam reads the overheads and the stated record through the grants contract, so the contract's own
    # controls run here as a precondition. Their refusals belong to the grants gate and are not counted.
    try:
        zenoh_grants_exam.all_controls()
    except zenoh_grants_exam.GrantsError as error:
        fail(str(error))
    exam = zenoh_stack_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        cases = exam.judge(exam.good_lines()) + exam.contract_cases()
    except (exam.StackError, zenoh_grants_exam.GrantsError) as error:
        fail(str(error))
    if cases != SERVICE_STACK_CASES:
        fail(f"service-stack: an honest transcript is {cases} cases, the checker pins {SERVICE_STACK_CASES}")
    if refused_controls != SERVICE_STACK_CONTROLS:
        fail(f"service-stack: {refused_controls} controls, the checker pins {SERVICE_STACK_CONTROLS}")
    if item_cases and item_cases != SERVICE_STACK_CASES:
        fail(f"service-stack: the item fixes {item_cases} cases, the checker pins {SERVICE_STACK_CASES}")
    if item_controls and item_controls != SERVICE_STACK_CONTROLS:
        fail(f"service-stack: the item requires {item_controls} controls, the checker pins {SERVICE_STACK_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 service-stack judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases = exam.judge(run_service_stack()) + exam.contract_cases()
    except exam.StackError as error:
        fail(str(error))
    if cases != SERVICE_STACK_CASES:
        fail(f"service-stack: the run observed {cases} cases, the checker pins {SERVICE_STACK_CASES}")
    print(f"[zenoh-profile0] slice=service-stack cases={cases} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 service-stack check: the declared stack covers the measured need of the built size and the stated size")
    return 0


LINK_V3_READER_CASES = 14
LINK_V3_READER_CONTROLS = 82
LINK_V3_READER_FILTER = "zenoh_link_limits_v3::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
LINK_V3_READER_TESTS = ("zenoh_link_limits_v3::the_reader_exam",)
assert len(LINK_V3_READER_TESTS) == 1


def run_link_v3_reader() -> list[str]:
    stdout, output = cargo_tests((LINK_V3_READER_FILTER,), {**_os.environ})
    passed = tests_passed(output)
    missing = [name for name in LINK_V3_READER_TESTS if name not in passed]
    if missing:
        fail(f"link-v3-reader: the exam's tests did not run and pass ({len(missing)} of {len(LINK_V3_READER_TESTS)}): {', '.join(missing[:4])}")
    return [line[len("linkv3 "):] for line in exam_lines(stdout) if line.startswith("linkv3 ")]


def link_v3_reader_main(controls_only: bool) -> int:
    if all(name in tests_passed("") for name in LINK_V3_READER_TESTS):
        fail("control: a run with the link-v3-reader exam test missing was read as complete")
    exam = zenoh_link_v3_reader_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        honest = exam.judge(exam.good_lines())
    except exam.ReaderError as error:
        fail(f"link-v3-reader: {error}")
    if honest + len(exam.FACTS) + len(exam.ABSENT) != LINK_V3_READER_CASES:
        fail(f"link-v3-reader: an honest transcript and the facts are {honest + len(exam.FACTS) + len(exam.ABSENT)} cases, the checker pins {LINK_V3_READER_CASES}")
    if refused_controls != LINK_V3_READER_CONTROLS:
        fail(f"link-v3-reader: {refused_controls} controls, the checker pins {LINK_V3_READER_CONTROLS}")
    if item_cases and item_cases != LINK_V3_READER_CASES:
        fail(f"link-v3-reader: the item fixes {item_cases} cases, the checker pins {LINK_V3_READER_CASES}")
    if item_controls and item_controls != LINK_V3_READER_CONTROLS:
        fail(f"link-v3-reader: the item requires {item_controls} controls, the checker pins {LINK_V3_READER_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 link-v3-reader judge: refused {refused_controls} corrupted inputs")
        return 0
    try:
        cases = exam.check_facts() + exam.judge(run_link_v3_reader())
    except exam.ReaderError as error:
        fail(f"link-v3-reader: {error}")
    if cases != LINK_V3_READER_CASES:
        fail(f"link-v3-reader: the run observed {cases} cases, the checker pins {LINK_V3_READER_CASES}")
    print(f"[zenoh-profile0] slice=link-v3-reader cases={cases} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 link-v3-reader check: the service builds its session parameters from a configuration the version 3 contract accepts")
    return 0


def composition_main(controls_only: bool) -> int:
    contract = zenoh_exchange.demo()
    try:
        facts, refused = zenoh_exchange.composition_controls(contract)
    except zenoh_exchange.ExchangeError as error:
        fail(str(error))
    if controls_only:
        print(f"zenoh composition judge: {facts} authority facts on an honest composition, {refused} mutations refused")
        return 0
    if not COMPOSITION.is_file():
        fail(f"{COMPOSITION.relative_to(ROOT)} does not exist; the sel4-zenoh composition has not landed")
    try:
        verified = zenoh_exchange.check_composition_rows(*zenoh_exchange.composition_from_text(COMPOSITION.read_text()), contract)
    except zenoh_exchange.ExchangeError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=composition facts={verified} controls={refused}")
    devloop_observations.record(casesObserved=verified, negativeControlsRefused=refused)
    print("zenoh profile 0 composition check: the derived composition grants the nodes exactly the demo's authority")
    return 0


HOLDER_FAULT_TEST = zenoh_holder_fault_exam.TEST


def holder_fault_run_is_scoped(output: str) -> bool:
    """Whether the run was of the holder fault test alone: it passed, and it is the only result cargo printed."""
    results = re.findall(r"test result: (\w+)\. (\d+) passed; (\d+) failed", output)
    return tests_passed(output) == {HOLDER_FAULT_TEST} and results == [("ok", "1", "0")]


def run_holder_fault() -> list[str]:
    """The component library's test of the holder roster, run alone with `--lib` and `--exact`. The roster and the
    server half are plain Rust with no runtime call, so the test replays each scripted event and prints the states."""
    host = subprocess.run(["rustc", "-vV"], capture_output=True, text=True, check=True)
    target = next(line.split(": ", 1)[1] for line in host.stdout.splitlines() if line.startswith("host: "))
    command = [
        "cargo", "test", "--target", target, "-p", "slime-components", "--no-default-features", "--lib",
        "--", "--exact", HOLDER_FAULT_TEST, "--nocapture", "--test-threads=1",
    ]
    result = subprocess.run(command, cwd=ROOT / "components", capture_output=True, text=True, env={**_os.environ})
    output = result.stdout + result.stderr
    if result.returncode != 0:
        _sys.stderr.write(output[-4000:])
        fail(f"{' '.join(command)} exited {result.returncode}")
    if not holder_fault_run_is_scoped(output):
        fail(f"holder-fault: the run was not of {HOLDER_FAULT_TEST} alone")
    return zenoh_holder_fault_exam.exam_lines(result.stdout)


def holder_fault_main(controls_only: bool) -> int:
    """A holder that faults or never detaches: the roster reclaims it and the other holder is still served. The server
    half's own exam runs beside it, because the roster adds a call to the server half and no answer may change."""
    exam = zenoh_holder_fault_exam
    alone = f"test {HOLDER_FAULT_TEST} ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored\n"
    two_tests = f"test {HOLDER_FAULT_TEST} ... ok\ntest other ... ok\n\ntest result: ok. 2 passed; 0 failed; 0 ignored\n"
    if not holder_fault_run_is_scoped(alone):
        fail("control: a run of the holder fault test alone was read as not scoped")
    for label, text in (("a run of two tests", two_tests), ("an empty run", "")):
        if holder_fault_run_is_scoped(text):
            fail(f"control: {label} was read as scoped")
    try:
        server_controls = zenoh_server_exam.all_controls()
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive = exam.judge(exam.good_lines())
    except (exam.HolderFaultError, zenoh_server_exam.ServerExamError, zenoh_client_wire_exam.WireError) as error:
        fail(str(error))
    if server_controls != SERVER_PINNED_CONTROLS:
        fail(f"holder-fault: the server judge refuses {server_controls} controls, the checker pins {SERVER_PINNED_CONTROLS}")
    if positive + len(exam.FACTS) != exam.PINNED_CASES:
        fail(f"holder-fault: an honest transcript is {positive + len(exam.FACTS)} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"holder-fault: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"holder-fault: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"holder-fault: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 holder-fault judge: refused {refused_controls} corrupted records")
        return 0
    try:
        held = exam.check_facts()
        server_positive, server_refusals = zenoh_server_exam.judge(run_server())
        judged = exam.judge(run_holder_fault())
    except (exam.HolderFaultError, zenoh_server_exam.ServerExamError, zenoh_client_wire_exam.WireError) as error:
        fail(str(error))
    if server_positive + server_refusals != SERVER_PINNED_CASES:
        fail(f"holder-fault: the server exam is {server_positive + server_refusals} cases, the checker pins {SERVER_PINNED_CASES}")
    print(f"[zenoh-profile0] slice=holder-fault cases={judged + held} refusals={refused_controls} controls={refused_controls}")
    devloop_observations.record(casesObserved=judged + held, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 holder-fault check: a faulted holder and a holder that never detaches are reclaimed and the other holder is served")
    return 0


SERIAL_FRAME_CASES = 68
SERIAL_FRAME_CONTROLS = 239
SERIAL_FRAME_FILTER = "zenoh_serial::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
SERIAL_FRAME_TESTS = ("zenoh_serial::the_frame_exam",)
assert len(SERIAL_FRAME_TESTS) == 1


def run_serial_frame() -> list[str]:
    stdout, output = cargo_tests((SERIAL_FRAME_FILTER,), {**_os.environ})
    passed = tests_passed(output)
    missing = [name for name in SERIAL_FRAME_TESTS if name not in passed]
    if missing:
        fail(f"serial-frame: the exam's tests did not run and pass ({len(missing)} of {len(SERIAL_FRAME_TESTS)}): {', '.join(missing)}")
    return [line[len("zserial "):] for line in exam_lines(stdout) if line.startswith("zserial ")]


def serial_frame_main(controls_only: bool) -> int:
    """The Rust z-serial framer writes the frames `z-serial` 0.2.3 wrote, takes the wires its reader took and refuses the ones
    it refused. The reference reproduces every stock frame before it judges anything."""
    exam = zenoh_serial_frame_exam
    if all(name in tests_passed("") for name in SERIAL_FRAME_TESTS):
        fail("control: a run with the serial-frame exam test missing was read as complete")
    try:
        held = zserial_wire.self_test()
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        honest = exam.judge(exam.good_lines())
    except (exam.FrameError, zserial_wire.ZSerialError) as error:
        fail(f"serial-frame: {error}")
    if honest + len(exam.FACTS) != SERIAL_FRAME_CASES:
        fail(f"serial-frame: an honest transcript and the facts are {honest + len(exam.FACTS)} cases, the checker pins {SERIAL_FRAME_CASES}")
    if refused_controls != SERIAL_FRAME_CONTROLS:
        fail(f"serial-frame: {refused_controls} controls, the checker pins {SERIAL_FRAME_CONTROLS}")
    if item_cases and item_cases != SERIAL_FRAME_CASES:
        fail(f"serial-frame: the item fixes {item_cases} cases, the checker pins {SERIAL_FRAME_CASES}")
    if item_controls and item_controls != SERIAL_FRAME_CONTROLS:
        fail(f"serial-frame: the item requires {item_controls} controls, the checker pins {SERIAL_FRAME_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 serial-frame judge: reference holds {held} vectors, refused {refused_controls} corrupted inputs")
        return 0
    try:
        cases = exam.check_facts() + exam.judge(run_serial_frame())
    except (exam.FrameError, zserial_wire.ZSerialError) as error:
        fail(f"serial-frame: {error}")
    if cases != SERIAL_FRAME_CASES:
        fail(f"serial-frame: the run observed {cases} cases, the checker pins {SERIAL_FRAME_CASES}")
    print(f"[zenoh-profile0] slice=serial-frame cases={cases} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 serial-frame check: the Rust framer writes, reads and refuses what z-serial does")
    return 0


SERIAL_LINK_CASES = 50
SERIAL_LINK_CONTROLS = 250
SERIAL_LINK_FILTER = "zenoh_serial_link::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
SERIAL_LINK_TESTS = ("zenoh_serial_link::the_link_exam",)
assert len(SERIAL_LINK_TESTS) == 1


def run_serial_link() -> list[str]:
    stdout, output = cargo_tests((SERIAL_LINK_FILTER,), {**_os.environ})
    passed = tests_passed(output)
    missing = [name for name in SERIAL_LINK_TESTS if name not in passed]
    if missing:
        fail(f"serial-link: the exam's tests did not run and pass ({len(missing)} of {len(SERIAL_LINK_TESTS)}): {', '.join(missing)}")
    return [line[len("zlink "):] for line in exam_lines(stdout) if line.startswith("zlink ")]


def serial_link_main(controls_only: bool) -> int:
    """The serial adapter writes each batch as the frame z-serial writes, restores the length on each frame it reads, and
    ends the link on a device failure. The reference reproduces every stock frame before it judges anything."""
    exam = zenoh_serial_link_exam
    if all(name in tests_passed("") for name in SERIAL_LINK_TESTS):
        fail("control: a run with the serial-link exam test missing was read as complete")
    try:
        held = zserial_wire.self_test()
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        honest = exam.judge(exam.good_lines())
    except (exam.LinkError, zserial_wire.ZSerialError) as error:
        fail(f"serial-link: {error}")
    if honest + len(exam.FACTS) != SERIAL_LINK_CASES:
        fail(f"serial-link: an honest transcript and the facts are {honest + len(exam.FACTS)} cases, the checker pins {SERIAL_LINK_CASES}")
    if refused_controls != SERIAL_LINK_CONTROLS:
        fail(f"serial-link: {refused_controls} controls, the checker pins {SERIAL_LINK_CONTROLS}")
    if item_cases and item_cases != SERIAL_LINK_CASES:
        fail(f"serial-link: the item fixes {item_cases} cases, the checker pins {SERIAL_LINK_CASES}")
    if item_controls and item_controls != SERIAL_LINK_CONTROLS:
        fail(f"serial-link: the item requires {item_controls} controls, the checker pins {SERIAL_LINK_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 serial-link judge: reference holds {held} vectors, refused {refused_controls} corrupted inputs")
        return 0
    try:
        cases = exam.check_facts() + exam.judge(run_serial_link())
    except (exam.LinkError, zserial_wire.ZSerialError) as error:
        fail(f"serial-link: {error}")
    if cases != SERIAL_LINK_CASES:
        fail(f"serial-link: the run observed {cases} cases, the checker pins {SERIAL_LINK_CASES}")
    print(f"[zenoh-profile0] slice=serial-link cases={cases} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 serial-link check: the serial adapter frames each batch as z-serial does and ends the link on a device failure")
    return 0


SERIAL_DEVICE_CASES = 36
SERIAL_DEVICE_CONTROLS = 293
SERIAL_DEVICE_FILTER = "zenoh_serial_device::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
SERIAL_DEVICE_TESTS = ("zenoh_serial_device::the_device_exam",)
assert len(SERIAL_DEVICE_TESTS) == 1


def run_serial_device() -> list[str]:
    stdout, output = cargo_tests((SERIAL_DEVICE_FILTER,), {**_os.environ})
    passed = tests_passed(output)
    missing = [name for name in SERIAL_DEVICE_TESTS if name not in passed]
    if missing:
        fail(f"serial-device: the exam's tests did not run and pass ({len(missing)} of {len(SERIAL_DEVICE_TESTS)}): {', '.join(missing)}")
    return [line[len("zdev "):] for line in exam_lines(stdout) if line.startswith("zdev ")]


def serial_device_main(controls_only: bool) -> int:
    """The device binding turns each call of the serial adapter into one `serial-device` v2 request and each reply into the call's
    result. The expectation reads its numbers from the contract's own source and builds each request from its layout."""
    exam = zenoh_serial_device_exam
    if all(name in tests_passed("") for name in SERIAL_DEVICE_TESTS):
        fail("control: a run with the serial-device exam test missing was read as complete")
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        honest = exam.judge(exam.good_lines())
    except exam.DeviceError as error:
        fail(f"serial-device: {error}")
    if honest + len(exam.FACTS) != SERIAL_DEVICE_CASES:
        fail(f"serial-device: an honest transcript and the facts are {honest + len(exam.FACTS)} cases, the checker pins {SERIAL_DEVICE_CASES}")
    if refused_controls != SERIAL_DEVICE_CONTROLS:
        fail(f"serial-device: {refused_controls} controls, the checker pins {SERIAL_DEVICE_CONTROLS}")
    if item_cases and item_cases != SERIAL_DEVICE_CASES:
        fail(f"serial-device: the item fixes {item_cases} cases, the checker pins {SERIAL_DEVICE_CASES}")
    if item_controls and item_controls != SERIAL_DEVICE_CONTROLS:
        fail(f"serial-device: the item requires {item_controls} controls, the checker pins {SERIAL_DEVICE_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 serial-device judge: refused {refused_controls} corrupted inputs")
        return 0
    try:
        cases = exam.check_facts() + exam.judge(run_serial_device())
    except exam.DeviceError as error:
        fail(f"serial-device: {error}")
    if cases != SERIAL_DEVICE_CASES:
        fail(f"serial-device: the run observed {cases} cases, the checker pins {SERIAL_DEVICE_CASES}")
    print(f"[zenoh-profile0] slice=serial-device cases={cases} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 serial-device check: the binding sends one serial-device v2 request for each call and reads its reply as the call's result")
    return 0


SERIAL_ACCEPTOR_CASES = 5
SERIAL_ACCEPTOR_CONTROLS = 79


COUNTS_CASES = 18
COUNTS_CONTROLS = 12


def counts_main(controls_only: bool) -> int:
    """The counts of the Zenoh service come from the manifest: declarations of the builder, the knob list and `main.rs` read as
    facts, and the builder function run on synthetic manifests. The controls run first. The slice fails on the files as they
    were and passes once the builder exports both counts and `main.rs` reads them."""
    exam = zenoh_counts_exam
    try:
        refused_controls = exam.controls()
        item_cases, item_controls = exam.item_pins()
    except exam.CountsError as error:
        fail(f"counts: {error}")
    if exam.CASES != COUNTS_CASES:
        fail(f"counts: {exam.CASES} declarations, the checker pins {COUNTS_CASES}")
    if refused_controls != COUNTS_CONTROLS:
        fail(f"counts: {refused_controls} controls, the checker pins {COUNTS_CONTROLS}")
    if item_cases and item_cases != COUNTS_CASES:
        fail(f"counts: the item fixes {item_cases} cases, the checker pins {COUNTS_CASES}")
    if item_controls and item_controls != COUNTS_CONTROLS:
        fail(f"counts: the item requires {item_controls} controls, the checker pins {COUNTS_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 counts judge: refused {refused_controls} corrupted file sets")
        return 0
    try:
        cases = exam.check_all()
    except exam.CountsError as error:
        fail(f"counts: {error}")
    print(f"[zenoh-profile0] slice=counts cases={cases} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 counts check: the builder derives the holder and row counts from the manifest and main.rs reads them")
    return 0


HEAP_WIRING_CASES = 20
HEAP_WIRING_CONTROLS = 20


def heap_wiring_main(controls_only: bool) -> int:
    """The declarations of the wired service: files read as facts. The controls run first, on synthetic file sets. The slice
    fails on the service as it was, and passes only once the service holds the heap link, the statics and the version 2 server."""
    exam = zenoh_heap_wiring_exam
    try:
        refused_controls = exam.controls()
        item_cases, item_controls = exam.item_pins()
    except exam.HeapWiringError as error:
        fail(f"heap-wiring: {error}")
    if exam.CASES != HEAP_WIRING_CASES:
        fail(f"heap-wiring: {exam.CASES} declarations, the checker pins {HEAP_WIRING_CASES}")
    if refused_controls != HEAP_WIRING_CONTROLS:
        fail(f"heap-wiring: {refused_controls} controls, the checker pins {HEAP_WIRING_CONTROLS}")
    if item_cases and item_cases != HEAP_WIRING_CASES:
        fail(f"heap-wiring: the item fixes {item_cases} cases, the checker pins {HEAP_WIRING_CASES}")
    if item_controls and item_controls != HEAP_WIRING_CONTROLS:
        fail(f"heap-wiring: the item requires {item_controls} controls, the checker pins {HEAP_WIRING_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 heap-wiring judge: refused {refused_controls} corrupted file sets")
        return 0
    try:
        cases = exam.check_facts()
    except exam.HeapWiringError as error:
        fail(f"heap-wiring: {error}")
    print(f"[zenoh-profile0] slice=heap-wiring cases={cases} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 heap-wiring check: the service holds the heap link, the static arena, heap and stages, and the version 2 server")
    return 0


LEASE_START_CASES = 3
LEASE_START_CONTROLS = 3


def lease_start_main(controls_only: bool) -> int:
    """The service opens its link at the time its clock reads. Declarations only: the booted gates show the session."""
    exam = zenoh_lease_start_exam
    try:
        refused_controls = exam.controls()
        cases = 0 if controls_only else exam.check_facts()
    except exam.LeaseStartError as error:
        fail(f"lease-start: {error}")
    if refused_controls != LEASE_START_CONTROLS:
        fail(f"lease-start: {refused_controls} controls, the checker pins {LEASE_START_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 lease-start judge: refused {refused_controls} corrupted file sets")
        return 0
    if cases != LEASE_START_CASES:
        fail(f"lease-start: the run held {cases} declarations, the checker pins {LEASE_START_CASES}")
    print(f"[zenoh-profile0] slice=lease-start cases={cases} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 lease-start check: the service opens its link at the time its clock reads")
    return 0


def serial_acceptor_main(controls_only: bool) -> int:
    """The host acceptor of the serial link plane answers a connector over z-serial frames. It runs on the host, so the controls and
    the honest runs are the whole slice. The gate of the booted plane reads the same module."""
    exam = zenoh_serial_acceptor
    try:
        held = zserial_wire.self_test()
        refused_controls = exam.controls()
        cases = exam.honest_cases()
    except (exam.AcceptorError, zserial_wire.ZSerialError) as error:
        fail(f"serial-acceptor: {error}")
    if refused_controls != SERIAL_ACCEPTOR_CONTROLS:
        fail(f"serial-acceptor: {refused_controls} controls, the checker pins {SERIAL_ACCEPTOR_CONTROLS}")
    if cases != SERIAL_ACCEPTOR_CASES:
        fail(f"serial-acceptor: the run judged {cases} cases, the checker pins {SERIAL_ACCEPTOR_CASES}")
    if controls_only:
        print(f"zenoh profile 0 serial-acceptor judge: reference holds {held} vectors, refused {refused_controls} corrupted inputs")
        return 0
    print(f"[zenoh-profile0] slice=serial-acceptor cases={cases} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 serial-acceptor check: the host acceptor opens and closes a session with a connector that writes z-serial frames")
    return 0


def tls_dependency_main(controls_only: bool) -> int:
    """The TLS stack builds for the bare-metal target, passes `cargo deny` under the policy as it stands, and reaches only the
    component library's optional feature. Every command runs once and the judge reads what it printed."""
    exam = zenoh_tls_dependency_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
    except exam.TlsError as error:
        fail(f"tls-dependency: {error}")
    if refused_controls != exam.CONTROLS:
        fail(f"tls-dependency: {refused_controls} controls, the checker pins {exam.CONTROLS}")
    if item_cases and item_cases != exam.CASES:
        fail(f"tls-dependency: the item fixes {item_cases} cases, the checker pins {exam.CASES}")
    if item_controls and item_controls != exam.CONTROLS:
        fail(f"tls-dependency: the item requires {item_controls} controls, the checker pins {exam.CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 tls-dependency judge: refused {refused_controls} corrupted inputs")
        return 0
    try:
        cases = exam.judge(exam.observe())
    except exam.TlsError as error:
        fail(f"tls-dependency: {error}")
    if cases != exam.CASES:
        fail(f"tls-dependency: the run observed {cases} cases, the checker pins {exam.CASES}")
    print(f"[zenoh-profile0] slice=tls-dependency cases={cases} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 tls-dependency check: a TLS stack builds no_std, passes cargo deny and reaches only the optional feature")
    return 0


def lost_holder_main(controls_only: bool) -> int:
    """The service keeps reading the control endpoint of a holder that settled, so the holder gets its denial. The judge
    reads `holders.rs` for the two lines that stop the read. The server half already answers a settled holder, and the
    holder-fault slice grades that answer."""
    exam = zenoh_lost_holder_exam
    try:
        refused_controls = exam.controls()
        item_cases, item_controls = exam.item_pins()
    except exam.LostHolderError as error:
        fail(str(error))
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"lost-holder: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"lost-holder: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"lost-holder: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 lost-holder judge: refused {refused_controls} corrupted files")
        return 0
    try:
        held = exam.check_files()
    except exam.LostHolderError as error:
        fail(f"lost-holder: {error}")
    print(f"[zenoh-profile0] slice=lost-holder cases={held} refusals={refused_controls} controls={refused_controls}")
    devloop_observations.record(casesObserved=held, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 lost-holder check: the service keeps reading the control endpoint of a holder that settled")
    return 0


SCOUTING_FILTER = "zenoh_scouting::tests::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
SCOUTING_TESTS = tuple(f"zenoh_scouting::tests::{name}" for name in (
    "the_scouting_exam",
))


def exam_lines_scouting(output: str) -> list[str]:
    """The `[zenoh-exam] scouting ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("scouting ")]


def run_scouting() -> list[str]:
    # The captures reach the Rust test only through this variable, one row to a line: the kind, then its fields.
    environment = {**_os.environ, "ZENOH_SCOUTING_CAPTURES": zenoh_scouting_exam.rows()}
    stdout, output = cargo_tests((SCOUTING_FILTER,), environment)
    passed = tests_passed(output)
    missing = [name for name in SCOUTING_TESTS if name not in passed]
    if missing:
        fail(f"scouting: the exam's tests did not run and pass ({len(missing)} of {len(SCOUTING_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_scouting(stdout)


def scouting_main(controls_only: bool) -> int:
    sample = "\n".join(f"test {name} ... ok" for name in SCOUTING_TESTS[1:])
    if all(name in tests_passed(sample) for name in SCOUTING_TESTS):
        fail("control: a run with a scouting exam test missing was read as complete")
    exam = zenoh_scouting_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.ScoutingExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"scouting: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"scouting: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"scouting: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"scouting: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 scouting judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_scouting())
    except exam.ScoutingExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=scouting cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 scouting check: the codec read and wrote the SCOUT and HELLO bytes of a stock eclipse-zenoh peer, and refused what the item names")
    return 0


LINKSTATE_FILTER = "zenoh_linkstate::tests::"
# The exam's own Rust test, by name: a filter that matches nothing passes silently.
LINKSTATE_TESTS = tuple(f"zenoh_linkstate::tests::{name}" for name in (
    "the_linkstate_exam",
))


def exam_lines_linkstate(output: str) -> list[str]:
    """The `[zenoh-exam] linkstate ...` lines of a run, with the marker removed."""
    return [line for line in exam_lines(output) if line.startswith("linkstate ")]


def run_linkstate() -> list[str]:
    # The captures reach the Rust test only through this variable, one row to a line: the kind, then its fields.
    environment = {**_os.environ, "ZENOH_LINKSTATE_CAPTURES": zenoh_linkstate_exam.rows()}
    stdout, output = cargo_tests((LINKSTATE_FILTER,), environment)
    passed = tests_passed(output)
    missing = [name for name in LINKSTATE_TESTS if name not in passed]
    if missing:
        fail(f"linkstate: the exam's tests did not run and pass ({len(missing)} of {len(LINKSTATE_TESTS)}): {', '.join(missing[:4])}")
    return exam_lines_linkstate(stdout)


def linkstate_main(controls_only: bool) -> int:
    sample = "\n".join(f"test {name} ... ok" for name in LINKSTATE_TESTS[1:])
    if all(name in tests_passed(sample) for name in LINKSTATE_TESTS):
        fail("control: a run with a linkstate exam test missing was read as complete")
    exam = zenoh_linkstate_exam
    try:
        refused_controls = exam.all_controls()
        item_cases, item_controls = exam.item_pins()
        positive, refusals = exam.judge(exam.good_lines())
    except exam.LinkstateExamError as error:
        fail(str(error))
    if positive + refusals != exam.PINNED_CASES:
        fail(f"linkstate: an honest transcript is {positive + refusals} cases, the checker pins {exam.PINNED_CASES}")
    if refused_controls != exam.PINNED_CONTROLS:
        fail(f"linkstate: {refused_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if item_cases and item_cases != exam.PINNED_CASES:
        fail(f"linkstate: the item fixes {item_cases} cases, the checker pins {exam.PINNED_CASES}")
    if item_controls and item_controls != exam.PINNED_CONTROLS:
        fail(f"linkstate: the item requires {item_controls} controls, the checker pins {exam.PINNED_CONTROLS}")
    if controls_only:
        print(f"zenoh profile 0 linkstate judge: refused {refused_controls} corrupted records")
        return 0
    try:
        cases, refusals = exam.judge(run_linkstate())
    except exam.LinkstateExamError as error:
        fail(str(error))
    print(f"[zenoh-profile0] slice=linkstate cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases + refusals, negativeControlsRefused=refused_controls)
    print("zenoh profile 0 linkstate check: the codec read and wrote the link-state bodies of stock eclipse-zenoh peers and routers, and refused what the item names")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--slice", choices=(*JUDGES, "composition", "xcheck", "stock", "links", "undeclare", "wildcard", "liveliness", "queries", "tokens", "rmw", "rmw-graph", "rmw-link", "rmw-data", "rmw-data-link", "rmw-client", "rmw-router-link", "rmw-graph-client", "limits-honor", "counts", "heap-wiring", "rmw-service", "rmw-service-link", "rmw-caller", "rmw-durability", "rmw-durability-link", "rmw-link-caller", "rmw-router-forward", "rmw-router-decoder", "rmw-router-session", "rmw-router-link-forward", "rmw-router-pair", "rmw-shared-io", "rmw-client-put", "rmw-graph-put", "rmw-graph-token", "rmw-graph-interest", "rmw-graph-match", "rmw-leb64", "rmw-token", "rmw-entity", "rmw-nodes", "rmw-topics", "rmw-live", "rmw-discover", "rmw-parity-live", "rmw-component", "rmw-peer", "rmw-booted", "router-boot", "router-pair-boot", "subscribers", "qos", "congestion", "priorities", "best-effort", "send-window", "lanes", "link-limits-v3", "grants", "client", "client-v2", "client-v2-io", "client-v2-wire", "client-wire", "client-io", "client-abort", "grants-table", "grants-reader", "server", "server-v2", "grading", "limits", "service-component", "service-booted", "service-peer", "service-four", "service-chunks", "service-fault", "service-hostile", "router", "router-link", "close-full", "scouting", "linkstate", "stack-boot", "stack-compositions", "reclaim-release", "service", "service-link", "service-ranges", "service-receive", "service-send", "stored-subscription", "holder-fault", "service-stack", "link-v3-reader", "lost-holder", "tls-dependency", "serial-frame", "serial-link", "serial-device", "serial-acceptor", "lease-start"), required=True)
    parser.add_argument("--controls-only", action="store_true")
    parser.add_argument("--save", type=_Path, help="with --slice service-chunks: save the transcript the judge reads into this new directory")
    parser.add_argument("--replay", type=_Path, help="with --slice service-chunks: judge a saved transcript; builds and boots nothing")
    arguments = parser.parse_args()
    if (arguments.save is not None or arguments.replay is not None) and arguments.slice != "service-chunks":
        parser.error("--save and --replay apply to --slice service-chunks alone")
    if arguments.save is not None and arguments.replay is not None:
        parser.error("--save and --replay exclude each other")
    if arguments.slice == "composition":
        return composition_main(arguments.controls_only)
    if arguments.slice == "xcheck":
        return xcheck_main(arguments.controls_only)
    if arguments.slice == "stock":
        return stock_main(arguments.controls_only)
    if arguments.slice == "links":
        return links_main(arguments.controls_only)
    if arguments.slice == "undeclare":
        return undeclare_main(arguments.controls_only)
    if arguments.slice == "rmw":
        return rmw_main(arguments.controls_only)
    if arguments.slice == "rmw-booted":
        return rmw_booted_main(arguments.controls_only)
    if arguments.slice == "router-boot":
        return router_boot_main(arguments.controls_only)
    if arguments.slice == "router-pair-boot":
        return router_pair_boot_main(arguments.controls_only)
    if arguments.slice == "rmw-peer":
        return rmw_peer_main(arguments.controls_only)
    if arguments.slice == "rmw-component":
        return rmw_component_main(arguments.controls_only)
    if arguments.slice == "rmw-data-link":
        return rmw_data_link_main(arguments.controls_only)
    if arguments.slice == "rmw-client":
        return rmw_client_main(arguments.controls_only)
    if arguments.slice == "rmw-router-link":
        return rmw_router_link_main(arguments.controls_only)
    if arguments.slice == "rmw-graph-client":
        return rmw_graph_client_main(arguments.controls_only)
    if arguments.slice == "rmw-service":
        return rmw_service_main(arguments.controls_only)
    if arguments.slice == "rmw-service-link":
        return rmw_service_link_main(arguments.controls_only)
    if arguments.slice == "rmw-router-link-forward":
        return rmw_router_link_forward_main(arguments.controls_only)
    if arguments.slice == "rmw-router-pair":
        return rmw_router_pair_main(arguments.controls_only)
    if arguments.slice == "rmw-shared-io":
        return rmw_shared_io_main(arguments.controls_only)
    if arguments.slice == "rmw-router-session":
        return rmw_router_session_main(arguments.controls_only)
    if arguments.slice == "rmw-router-decoder":
        return rmw_router_decoder_main(arguments.controls_only)
    if arguments.slice == "rmw-router-forward":
        return rmw_router_forward_main(arguments.controls_only)
    if arguments.slice == "rmw-link-caller":
        return rmw_link_caller_main(arguments.controls_only)
    if arguments.slice == "rmw-caller":
        return rmw_caller_main(arguments.controls_only)
    if arguments.slice == "rmw-durability":
        return rmw_durability_main(arguments.controls_only)
    if arguments.slice == "rmw-durability-link":
        return rmw_durability_link_main(arguments.controls_only)
    if arguments.slice == "rmw-graph-token":
        return rmw_graph_token_main(arguments.controls_only)
    if arguments.slice == "rmw-graph-match":
        return rmw_graph_match_main(arguments.controls_only)
    if arguments.slice == "rmw-graph-interest":
        return rmw_graph_interest_main(arguments.controls_only)
    if arguments.slice == "rmw-leb64":
        return rmw_leb64_main(arguments.controls_only)
    if arguments.slice == "rmw-graph-put":
        return rmw_graph_put_main(arguments.controls_only)
    if arguments.slice == "rmw-client-put":
        return rmw_client_put_main(arguments.controls_only)
    if arguments.slice == "rmw-token":
        return rmw_token_main(arguments.controls_only)
    if arguments.slice == "rmw-entity":
        return rmw_entity_main(arguments.controls_only)
    if arguments.slice == "rmw-nodes":
        return rmw_nodes_main(arguments.controls_only)
    if arguments.slice == "rmw-topics":
        return rmw_topics_main(arguments.controls_only)
    if arguments.slice == "rmw-live":
        return rmw_live_main(arguments.controls_only)
    if arguments.slice == "rmw-discover":
        return rmw_discover_main(arguments.controls_only)
    if arguments.slice == "rmw-parity-live":
        return rmw_parity_live_main(arguments.controls_only)
    if arguments.slice == "rmw-data":
        return rmw_data_main(arguments.controls_only)
    if arguments.slice == "rmw-graph":
        return rmw_graph_main(arguments.controls_only)
    if arguments.slice == "rmw-link":
        return rmw_link_main(arguments.controls_only)
    if arguments.slice == "queries":
        return queries_main(arguments.controls_only)
    if arguments.slice == "tokens":
        return tokens_main(arguments.controls_only)
    if arguments.slice == "subscribers":
        return subscribers_main(arguments.controls_only)
    if arguments.slice == "wildcard":
        return wildcard_main(arguments.controls_only)
    if arguments.slice == "liveliness":
        return liveliness_main(arguments.controls_only)
    if arguments.slice == "lanes":
        return lanes_main(arguments.controls_only)
    if arguments.slice == "link-limits-v3":
        return link_limits_v3_main(arguments.controls_only)
    if arguments.slice == "qos":
        return qos_main(arguments.controls_only)
    if arguments.slice == "congestion":
        return congestion_main(arguments.controls_only)
    if arguments.slice == "best-effort":
        return best_effort_main(arguments.controls_only)
    if arguments.slice == "send-window":
        return send_window_main(arguments.controls_only)
    if arguments.slice == "priorities":
        return priorities_main(arguments.controls_only)
    if arguments.slice == "grants":
        return grants_main(arguments.controls_only)
    if arguments.slice == "client":
        return client_main(arguments.controls_only)
    if arguments.slice == "client-v2-io":
        return client_v2_io_main(arguments.controls_only)
    if arguments.slice == "client-v2-wire":
        return client_v2_wire_main(arguments.controls_only)
    if arguments.slice == "client-v2":
        return client_v2_main(arguments.controls_only)
    if arguments.slice == "client-wire":
        return client_wire_main(arguments.controls_only)
    if arguments.slice == "client-io":
        return client_io_main(arguments.controls_only)
    if arguments.slice == "client-abort":
        return client_abort_main(arguments.controls_only)
    if arguments.slice == "grants-table":
        return grants_table_main(arguments.controls_only)
    if arguments.slice == "grants-reader":
        return grants_reader_main(arguments.controls_only)
    if arguments.slice == "server":
        return server_main(arguments.controls_only)
    if arguments.slice == "grading":
        return grading_main(arguments.controls_only)
    if arguments.slice == "limits":
        return limits_main(arguments.controls_only)
    if arguments.slice == "service-component":
        return service_component_main(arguments.controls_only)
    if arguments.slice == "service-booted":
        return service_booted_main(arguments.controls_only)
    if arguments.slice == "service-fault":
        return service_fault_main(arguments.controls_only)
    if arguments.slice == "service-hostile":
        return service_hostile_main(arguments.controls_only)
    if arguments.slice == "router":
        return router_main(arguments.controls_only)
    if arguments.slice == "router-link":
        return router_link_main(arguments.controls_only)
    if arguments.slice == "close-full":
        return close_full_main(arguments.controls_only)
    if arguments.slice == "scouting":
        return scouting_main(arguments.controls_only)
    if arguments.slice == "linkstate":
        return linkstate_main(arguments.controls_only)
    if arguments.slice == "stack-boot":
        return stack_boot_main(arguments.controls_only)
    if arguments.slice == "stack-compositions":
        return stack_compositions_main(arguments.controls_only)
    if arguments.slice == "reclaim-release":
        return reclaim_release_main(arguments.controls_only)
    if arguments.slice == "service-four":
        return service_four_main(arguments.controls_only)
    if arguments.slice == "service-peer":
        return service_peer_main(arguments.controls_only)
    if arguments.slice == "service":
        return service_main(arguments.controls_only)
    if arguments.slice == "service-link":
        return service_link_main(arguments.controls_only)
    if arguments.slice == "service-ranges":
        return service_ranges_main(arguments.controls_only)
    if arguments.slice == "service-send":
        return service_send_main(arguments.controls_only)
    if arguments.slice == "server-v2":
        return server_v2_main(arguments.controls_only)
    if arguments.slice == "service-chunks":
        return service_chunks_main(arguments.controls_only, arguments.save, arguments.replay)
    if arguments.slice == "limits-honor":
        return limits_honor_main(arguments.controls_only)
    if arguments.slice == "service-receive":
        return service_receive_main(arguments.controls_only)
    if arguments.slice == "stored-subscription":
        return stored_subscription_main(arguments.controls_only)
    if arguments.slice == "link-v3-reader":
        return link_v3_reader_main(arguments.controls_only)
    if arguments.slice == "service-stack":
        return service_stack_main(arguments.controls_only)
    if arguments.slice == "holder-fault":
        return holder_fault_main(arguments.controls_only)
    if arguments.slice == "lost-holder":
        return lost_holder_main(arguments.controls_only)
    if arguments.slice == "tls-dependency":
        return tls_dependency_main(arguments.controls_only)
    if arguments.slice == "serial-frame":
        return serial_frame_main(arguments.controls_only)
    if arguments.slice == "serial-link":
        return serial_link_main(arguments.controls_only)
    if arguments.slice == "counts":
        return counts_main(arguments.controls_only)
    if arguments.slice == "heap-wiring":
        return heap_wiring_main(arguments.controls_only)
    if arguments.slice == "lease-start":
        return lease_start_main(arguments.controls_only)
    if arguments.slice == "serial-acceptor":
        return serial_acceptor_main(arguments.controls_only)
    if arguments.slice == "serial-device":
        return serial_device_main(arguments.controls_only)
    refused_controls = controls(arguments.slice)
    if arguments.controls_only:
        print(f"zenoh profile 0 {arguments.slice} judge: refused {refused_controls} corrupted transcripts")
        return 0
    cases, refusals = JUDGES[arguments.slice](run_tests(arguments.slice))
    print(f"[zenoh-profile0] slice={arguments.slice} cases={cases} refusals={refusals} controls={refused_controls}")
    devloop_observations.record(casesObserved=cases, negativeControlsRefused=refusals)
    print(f"zenoh profile 0 {arguments.slice} check: every case matched independent bytes and every refusal was observed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
