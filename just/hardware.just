[group('hardware')]
rpi5_ros2_demo_contract_v2_check:
    python3 scripts/check/check-rpi5-ros2-demo-contract-v2.py

# Zenoh Profile 0 encoder: every batch the upstream eclipse-zenoh 1.0.0 encoder
# produced in the decoder corpus, reproduced byte for byte, with each encoder
# refusal observed. Fails until the encoder lands.
[group('hardware')]
zenoh_encoder_check:
    python3 scripts/check/check-zenoh-profile0.py --slice encoder

# Zenoh Profile 0 session machine: handshake, declaration, delivery, teardown and
# lease expiry as pure state transitions, with each refusal observed. Fails until
# the session machine lands.
[group('hardware')]
zenoh_session_check:
    python3 scripts/check/check-zenoh-profile0.py --slice session

# Classic-CDR codec for slime_demo_msgs/msg/Counter against the frozen demo
# contract's four sample byte strings, with each malformed input refused. Fails
# until the codec lands.
[group('hardware')]
zenoh_cdr_check:
    python3 scripts/check/check-zenoh-profile0.py --slice cdr

# Transport runtime over a scripted byte link: split and coalesced batches,
# backpressure, peer close and restart, with each refusal observed. Fails until
# the runtime lands.
[group('hardware')]
zenoh_transport_check:
    python3 scripts/check/check-zenoh-profile0.py --slice transport

# The derived sel4-zenoh composition grants the two nodes exactly the demo's
# authority and nothing more, judged against 15 mutations. Fails until the
# composition lands.
[group('hardware')]
zenoh_composition_check:
    python3 scripts/check/check-zenoh-profile0.py --slice composition

# The codec and session against the real eclipse-zenoh 1.0.0 crates: the corpus as
# upstream's encoder produces it, a 6000-case sweep in both directions, one full
# session and the Zenoh ID edge cases, each counted and judged here. Needs the
# crates from a registry, so it is explicit and not in CI. Fails until the harness
# lands.
[group('hardware')]
zenoh_xcheck_check:
    python3 scripts/check/check-zenoh-profile0.py --slice xcheck

# The Profile 0 session against batches a stock eclipse-zenoh 1.0.0 peer put on a TCP
# link, replayed from scripts/lib/zenoh_stock_peer.py: its connect, subscribe, publish,
# keep-alive and close, and the things a bounded profile must still refuse. The live peer
# is an explicit local experiment; nothing here needs a registry. Fails until the session
# accepts a stock peer.
[group('hardware')]
zenoh_stock_check:
    python3 scripts/check/check-zenoh-profile0.py --slice stock

# A Zenoh Profile 0 link declared by a named configuration, in a fixed mode with no heap or a
# heap mode where the component supplies the storage a fragmented message is reassembled into.
# Judged against the fragments a stock eclipse-zenoh 1.0.0 peer wrote, reproduced byte for byte by
# scripts/lib/zenoh_fragment.py, and against contracts/zenoh-link-limits/v1. The live peer is an
# explicit local experiment; nothing here needs a registry. Fails until the link takes fragments.
[group('hardware')]
zenoh_links_check:
    python3 scripts/check/check-zenoh-profile0.py --slice links

# A stock Zenoh peer ending its subscription: an UndeclareSubscriber that names the subscriber by id
# alone, inside a DECLARE carrying the network QoS extension. The eight batches the peer sent are
# replayed into a connector session and the host reference reproduces the undeclaration byte for
# byte (scripts/lib/zenoh_undeclare_exam.py, contracts/zenoh-stock-undeclare/v1). Nothing here needs
# a registry. Fails until the session takes the bare undeclaration.
[group('hardware')]
zenoh_undeclare_check:
    python3 scripts/check/check-zenoh-profile0.py --slice undeclare

# An rmw_zenoh peer's session: the key-expression aliases, queryables and liveliness tokens a ROS 2
# Kilted node declares before it publishes, and the INIT extensions it sends. The 60 batches three
# nodes sent are replayed into a listener session (scripts/lib/zenoh_rmw_peer.py), the host reference
# writes each frame again byte for byte (scripts/lib/zenoh_rmw_wire.py), and eleven variants are refused by
# name and class (scripts/lib/zenoh_rmw_exam.py, contracts/zenoh-rmw-session/v1). The stock corpus, the
# stock-peer exam and the undeclare exam run beside it. Nothing here needs a registry or a ROS install.
# Fails until the session takes the graph.
[group('hardware')]
zenoh_rmw_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw

# The graph an rmw_zenoh peer's liveliness tokens declare: each `@ros2_lv` token parsed into a node,
# publisher, subscription, service server or client, its QoS substring and mangled names read, the live
# entities held in a bounded graph and dropped when withdrawn. The expected transcript is built from
# scripts/lib/zenoh_rmw_graph.py, written from rmw_zenoh's source, and the 26 tokens three captured
# sessions declare are replayed into it (scripts/lib/zenoh_rmw_graph_exam.py,
# contracts/zenoh-rmw-graph/v1). The session exam runs beside it. Nothing here needs a registry or a ROS
# install. Fails until the session holds a graph.
[group('hardware')]
zenoh_rmw_graph_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-graph

# A Profile 0 graph session that holds one subscription of its own. The two captured data sessions of an
# rmw_zenoh_cpp peer are replayed into it: a talker's 11 samples are delivered, 28 other pushes are dropped,
# the peer's INTEREST is answered with a DeclareFinal, and the 8 Puts a listener's subscription asks for are
# written to the byte. The expected transcript is built by scripts/lib/zenoh_rmw_data_exam.py from the captured bytes in
# scripts/lib/zenoh_rmw_data_peer.py. The session and graph exams run beside it. Nothing here needs a
# registry or a ROS install. Fails until the data session exists.
[group('hardware')]
zenoh_rmw_data_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-data

# Judges the Profile 0 client role, which a connector takes to open a session with a router. A client writes the INIT_SYN
# with whatami 2, takes an INIT_ACK of whatami 0 and finishes the handshake with an OPEN_SYN that echoes the router's cookie.
# The Rust tests drive that connector with two handshakes that rmw_zenohd wrote, captured by scripts/lib/zenoh_rmw_router.py,
# and a connector with no client role, which still writes the peer form and refuses both. The expectation is
# scripts/lib/zenoh_rmw_client_exam.py. Nothing here needs a registry or a ROS install.
[group('hardware')]
zenoh_rmw_client_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-client

# Judges the Profile 0 router role, which a listener takes to answer an INIT_SYN as a router. The listener holds the ZID, the
# cookie, the lease and the initial sequence number of the router that wrote two captured handshakes. It must write the INIT_ACK
# and the OPEN_ACK of that router byte for byte. It answers the INIT_SYN of a peer and of a client as a router. A listener with no
# router role still writes the peer form and refuses a client and a router. A client-role connector opens with it. The Rust test
# prints one line for each thing it did. The expectation is scripts/lib/zenoh_router_exam.py. Nothing here
# needs a registry or a ROS install. The recipe is in no aggregate. It fails until the router role lands.
[group('hardware')]
zenoh_router_check:
    python3 scripts/check/check-zenoh-profile0.py --slice router

# Judges a Profile 0 listener link with the router role. The link wraps the session of `zenoh_router_check` in a byte stream with
# a 2-byte length prefix. A link that holds the ZID, the cookie, the lease and the initial sequence number of a captured router
# must write the INIT_ACK and the OPEN_ACK of that router byte for byte behind that prefix. It is fed through a scripted stream
# whole, one byte at a time, and with both batches at once. A link with no router role refuses a client and then writes one CLOSE. The Rust
# test prints one line for each thing it did. The expectation is scripts/lib/zenoh_router_link_exam.py. Nothing here needs a
# registry or a ROS install. The recipe is in no aggregate. It fails until the router role lands on the link.
[group('hardware')]
zenoh_router_link_check:
    python3 scripts/check/check-zenoh-profile0.py --slice router-link

# Judges what a Profile 0 link writes when it ends with its send window full. A plain link with a window of 1 and of 2, a graph link and a
# link with the router role end by a stream refusal, a send that stalls past the retry limit and a lease that runs out, with 0 to W slots
# holding a batch the stream has not taken. A link with a free slot writes its held batches and then a CLOSE. A link with every slot full
# writes its held batches and no CLOSE, and the peer finds out by its own lease. The exam pins that, and asks for no CLOSE. The Rust test
# prints one line for each scenario. The expectation is scripts/lib/zenoh_close_full_exam.py. Nothing here needs a registry or a ROS
# install. The recipe is in no aggregate.
[group('hardware')]
zenoh_close_full_check:
    python3 scripts/check/check-zenoh-profile0.py --slice close-full

# Judges a pure codec for the link-state body of a Zenoh OAM message, which stock eclipse-zenoh 1.0.0 peers and routers gossip with
# after the handshake. A body lists records: a node id, a sequence number, a ZID, a role, locators and the ids of linked nodes.
# scripts/lib/zenoh_linkstate_capture.py holds 21 bodies from four runs of stock nodes on loopback. The Rust test is fed those
# bodies, 26 hostile bodies, 12 encoder inputs and 3 widest bodies as rows. The codec must read and write the stock bytes and refuse
# the hostile bodies and the encoder inputs by class. It opens no socket, keeps no routing table and sends nothing. The Rust test prints
# one line for each thing it did. The expectation is scripts/lib/zenoh_linkstate_exam.py. Nothing here needs a registry or a ROS
# install. The recipe is in no aggregate. It fails until the codec lands.
[group('hardware')]
zenoh_linkstate_check:
    python3 scripts/check/check-zenoh-profile0.py --slice linkstate

# Judges a pure codec for the SCOUT and HELLO datagrams of Zenoh scouting. A stock eclipse-zenoh 1.0.0 peer, in peer mode with multicast
# scouting on and gossip off on loopback, wrote 2 SCOUTs and 3 HELLOs and answered or ignored 19 datagrams, which
# scripts/lib/zenoh_scouting_capture.py holds. The Rust test is fed those bytes, 13 hostile HELLOs, 2 widest messages and 4 encoder inputs as rows. The codec must read and write those bytes, refuse what the stock peer was lax about,
# and refuse the 13 HELLOs and the 4 encoder inputs by class. It opens no socket and joins no group. The Rust test prints one line for
# each thing it did. The expectation is scripts/lib/zenoh_scouting_exam.py. Nothing here needs a registry or a ROS install. The
# recipe is in no aggregate. It fails until the codec lands.
[group('hardware')]
zenoh_scouting_check:
    python3 scripts/check/check-zenoh-profile0.py --slice scouting

# Judges a Profile 0 link with the client role that subscribes through a router. rmw_zenoh_cpp stamps every Put it publishes,
# and the link takes that timestamp while the plain decoder still refuses it without the role. The Rust tests drive the link with two runs
# of rmw_zenohd, captured by scripts/lib/zenoh_rmw_router_data.py, three ways: each batch whole, one byte at a time and all
# at once. The link writes the client INIT_SYN, the OPEN_SYN and the subscription, and delivers the four samples the router
# forwarded. The expectation is scripts/lib/zenoh_rmw_router_link_exam.py. Nothing here needs a registry or a ROS install.
[group('hardware')]
zenoh_rmw_router_link_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-router-link

# Judges a Profile 0 graph link with the client role. The graph session reads a handshake through a decoder that takes a peer's
# INIT_ACK and no other, so a graph link cannot open a session with a router. The Rust tests drive the link with the two runs of
# rmw_zenohd that scripts/lib/zenoh_rmw_router_data.py captures, three ways: each batch whole, one byte at a time and all at
# once. The link writes the same client INIT_SYN, OPEN_SYN and subscription the plain client-role link writes, and delivers the
# four samples the router forwarded. The expectation is scripts/lib/zenoh_rmw_graph_client_exam.py. Nothing here needs a registry
# or a ROS install. The recipe fails until the graph link takes the client role.
[group('hardware')]
zenoh_rmw_graph_client_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-graph-client

# Judges a Profile 0 session with the client role that serves a ROS service. A ROS service call is a Zenoh query: the caller
# sends a REQUEST with a mandatory target, a timeout, a query body and a 33-byte attachment, and the server answers with a
# RESPONSE whose put carries that attachment. The Rust test drives the session with two runs of rmw_zenohd that
# scripts/lib/zenoh_rmw_service_data.py captures while a stock add_two_ints_client called a service a host script declared.
# The session declares the queryable with the info extension a router needs, takes the REQUEST and answers it. A session with
# no client role still refuses the request. The expectation is scripts/lib/zenoh_rmw_service_exam.py. Nothing here needs a
# registry or a ROS install. The recipe fails until the session serves the call.
[group('hardware')]
zenoh_rmw_service_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-service

# Judges a Profile 0 session with the client role that calls a ROS service. A ROS service call over rmw_zenoh_cpp is a Zenoh
# query: the caller writes a REQUEST with a target, a timeout, a body and a 33-byte attachment, and the server answers with a
# RESPONSE whose put carries the attachment, then a RESPONSE_FINAL. The Rust test drives the session with three runs of
# rmw_zenohd that scripts/lib/zenoh_rmw_service_client_data.py captures while a host script called the service of a stock
# add_two_ints_server. The session writes the call, takes the reply and matches it to the call by id and sequence number. A
# session with no client role still refuses the reply. The expectation is scripts/lib/zenoh_rmw_caller_exam.py. Nothing here
# needs a registry or a ROS install. The recipe fails until the session calls the service.
[group('hardware')]
zenoh_rmw_caller_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-caller

# Judges a Profile 0 link with the client role that serves a ROS service call. The session serves a call, and the link
# ignores query events, so no owner of a link could serve one. The Rust test drives the link through the handshake of the
# runs that scripts/lib/zenoh_rmw_service_data.py captures from rmw_zenohd, over a scripted byte stream: the link queues the
# declaration of the service and the tokens, the owner reads the call from the session after a pump, and the link queues the
# answer. A link with no client role refuses the answer. The expectation is scripts/lib/zenoh_rmw_service_link_exam.py.
# Nothing here needs a registry or a ROS install. The recipe fails until the link serves the call.
[group('hardware')]
zenoh_rmw_service_link_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-service-link

# Judges a Profile 0 link with the client role that calls a ROS service. The session calls a service and a link serves one, and no
# link makes a call, so no owner of a link could call one. The Rust test drives the link through the handshake of the three
# runs that scripts/lib/zenoh_rmw_service_client_data.py captures from rmw_zenohd while a host script called a stock
# add_two_ints_server, over a scripted byte stream: the link queues the two tokens and the call, and the owner reads the reply
# from the session after a pump, with no notice raised. A link with no client role refuses the call. The expectation is
# scripts/lib/zenoh_rmw_link_caller_exam.py. Nothing here needs a registry or a ROS install. The recipe fails until the link
# makes the call.
[group('hardware')]
zenoh_rmw_link_caller_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-link-caller

# Judges the router core that forwards a ROS service call between two sessions. rmw_zenohd numbers each call itself, writes the
# server the call under that id with the key replaced by the alias the server declared, and writes the caller the reply under the
# caller's own id. It forwards only to a queryable declared complete, and answers any other call with a RESPONSE_FINAL alone. The
# Rust test feeds the core the bytes that scripts/lib/zenoh_rmw_router_forward_data.py captured from rmw_zenohd, with a host
# script as the server and another as the caller, and the core must write the bytes the router wrote. The expectation is
# scripts/lib/zenoh_rmw_router_forward_exam.py. Nothing here needs a registry or a ROS install. The recipe fails until the core
# forwards the call.
[group('hardware')]
zenoh_rmw_router_forward_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-router-forward

# Judges what a Profile 0 session with the router role reads of a ROS service. rmw_zenohd forwards a call only to a queryable
# declared complete, with the info extension 21 01, and a call is a REQUEST with a mandatory target. A session with the router
# role reads both and holds the key alias, the complete flag and the bytes of the call after its key, and a session with no
# router role refuses both as it did. The Rust test feeds two sessions the handshake and the frames that
# scripts/lib/zenoh_rmw_router_forward_data.py captured from rmw_zenohd, and the expectation is
# scripts/lib/zenoh_rmw_router_decoder_exam.py. Nothing here needs a registry or a ROS install. The recipe fails until the session
# reads the call.
[group('hardware')]
zenoh_rmw_router_decoder_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-router-decoder

# Judges what a Profile 0 session with the router role writes and reads when it forwards a ROS service call. The router core builds
# the REQUEST for a server and the reply for a caller as message bytes, and rmw_zenohd wrote each inside a FRAME at that side's own
# sequence number. The session writes the FRAME from the message, and takes the answer of a server it made no request to. The Rust
# test opens a router-role listener for the server and one for the caller of each run that scripts/lib/zenoh_rmw_router_forward_data.py
# captured, and the expectation is scripts/lib/zenoh_rmw_router_session_exam.py. Nothing here needs a registry or a ROS install. The
# recipe fails until the session writes the FRAME.
[group('hardware')]
zenoh_rmw_router_session_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-router-session

# Judges what a Profile 0 link with the router role queues when it forwards a ROS service call. The session writes the FRAME of a
# forwarded call and its reply (zenoh_rmw_router_session_check), and a link carries it over a byte stream: a 2-byte length prefix in
# front of each batch, one batch at a time, read whole, a byte at a time or coalesced. The Rust test opens a router-role link for the
# server and one for the caller of each run that scripts/lib/zenoh_rmw_router_forward_data.py captured, over a scripted stream, and the
# expectation is scripts/lib/zenoh_rmw_router_link_forward_exam.py. Nothing here needs a registry or a ROS install. The recipe fails
# until the link carries the write.
[group('hardware')]
zenoh_rmw_router_link_forward_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-router-link-forward

# Judges the shared transport: two connections of one network service transport, each driven by its own stream. NetworkIo takes
# &mut self for every operation, so two links that each held it would not compile. The Rust test drives a scripted transport through
# two wires, and the expectation is scripts/lib/zenoh_rmw_shared_io_exam.py. The adapter for NetworkIo itself needs the
# component-runtime feature and a service, so no host test reaches it. Nothing here needs a registry or a ROS install. The recipe
# fails until the wrapper exists.
[group('hardware')]
zenoh_rmw_shared_io_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-shared-io

# Judges the router pair: two Profile 0 links with the router role and the router core, which move a ROS service call from a caller to
# a server and the answer back. The links carry the sessions (zenoh_rmw_router_link_forward_check) and the core builds the messages
# (zenoh_rmw_router_forward_check). The Rust test opens a link for the server and one for the caller of each run that
# scripts/lib/zenoh_rmw_router_forward_data.py captured, over scripted streams, and the expectation is
# scripts/lib/zenoh_rmw_router_pair_exam.py. Nothing here needs a registry or a ROS install. The recipe fails until the pair joins them.
[group('hardware')]
zenoh_rmw_router_pair_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-router-pair

# Judges a Profile 0 link with the client role that answers a late subscriber's history query. The session answers one, and the
# link ignores query events and has no call that declares the topic alias, queues a cached sample or ends a request. The Rust
# test drives the link through the handshake and the two REQUEST frames of scripts/lib/zenoh_rmw_durability_data.py, over a
# scripted byte stream: the link queues the declarations, the owner reads each query from the session after a pump, and the link
# queues one RESPONSE for each cached sample the owner passes, then the end. A link with no client role refuses the sample. The
# expectation is scripts/lib/zenoh_rmw_durability_link_exam.py. Nothing here needs a registry or a ROS install. The recipe fails
# until the link answers the query.
[group('hardware')]
zenoh_rmw_durability_link_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-durability-link

# Judges a Profile 0 session with the client role that answers a late subscriber's history query. A ROS publisher with
# transient_local durability keeps its last samples, and rmw_zenoh_cpp serves them as a Zenoh query on <topic>/@adv/**: the
# REQUEST carries the target 1, a timeout of the largest 64-bit value and the parameters _max=3;_anyke, and the publisher
# answers with one RESPONSE for each cached sample, then a RESPONSE_FINAL. The Rust test drives the session with the capture
# in scripts/lib/zenoh_rmw_durability_data.py, taken while a stock subscriber started after a stock publisher. A session
# with no client role still refuses the query. The expectation is scripts/lib/zenoh_rmw_durability_exam.py. Nothing here
# needs a registry or a ROS install. The recipe fails until the session answers the query.
[group('hardware')]
zenoh_rmw_durability_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-durability

# Judges the Put path of a Profile 0 link with the client role. A router declares no subscription to a client, and a link
# with no role refuses a Put on a key its peer did not declare. A link with the role writes a Put on a valid key with no
# such declaration. The Rust tests drive the link through the handshakes of two runs of rmw_zenohd, captured by
# scripts/lib/zenoh_rmw_router_data.py, three ways, and publish four Puts. The bytes equal what scripts/lib/zenoh_wire.py
# writes. The expectation is scripts/lib/zenoh_rmw_client_put_exam.py. No router runs here. Nothing needs a registry or a
# ROS install.
[group('hardware')]
zenoh_rmw_client_put_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-client-put

# Judges the Put path of a Profile 0 graph link with the client role. A router declares no subscriber to a client, and a graph
# session refused a Put on a key its peer did not declare, so a graph link that opened with a router could subscribe and never
# publish. A graph link with the role writes a Put on a valid key with no such declaration, and a graph link with no role still
# refuses one. The Rust tests drive the link through the handshakes of two runs of rmw_zenohd, captured by
# scripts/lib/zenoh_rmw_router_data.py, three ways, and publish four Puts. The bytes equal what the plain client-role link
# writes. The expectation is scripts/lib/zenoh_rmw_graph_put_exam.py. No router runs here. Nothing needs a registry or a ROS
# install.
[group('hardware')]
zenoh_rmw_graph_put_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-graph-put

# Judges the INTEREST a Profile 0 graph link with the client role writes. A router tells a client which liveliness tokens exist
# only if the client asks, and a stock client asks for @ros2_lv/<domain>/** first. The graph link wrote no INTEREST, and a graph
# session takes only a DeclareFinal after an interest id, so a link that wrote one would close on the router's answer. The Rust
# tests drive the link through the capture in scripts/lib/zenoh_rmw_graph_interest_data.py, which rmw_zenohd wrote to a client of
# the same shape while a stock talker held its tokens: the link writes the INTEREST, and the session holds the tokens and key
# aliases the router answers with. A graph session with no client role still refuses them. The expectation is
# scripts/lib/zenoh_rmw_graph_interest_exam.py. Nothing here needs a registry or a ROS install. The recipe fails until the link
# asks for the tokens.
[group('hardware')]
zenoh_rmw_graph_interest_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-graph-interest

# Judges how a Profile 0 codec reads and writes the 64-bit time of a Put. The real zenoh-codec 1.0.0 writes it in at most 9 bytes,
# and its ninth byte carries 8 bits. The codec read the standard 10-byte form, so it read no 9-byte time of 2^63 and above, and
# it wrote the 10-byte form for 2^63 and above. The Rust tests write a reply stamped with each of nine values and read a forwarded
# Put stamped with each, through the client decoder and the graph decoder. The bytes are those the real codec wrote, held in
# scripts/lib/zenoh_rmw_leb64_data.py. A padded form and the 10-byte form stay refused. The expectation is
# scripts/lib/zenoh_rmw_leb64_exam.py. No router runs here. Nothing needs a registry or a ROS install.
[group('hardware')]
zenoh_rmw_leb64_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-leb64

# Judges which subscriptions a publisher matches, and which publishers a subscription matches, in the rmw graph. rmw_zenoh_cpp 0.6.10
# counts the entities of the other kind on one topic name and one type name whose QoS `rmw_qos_profile_check_compatible` does not
# report as an error, and rmw_zenoh's own check reports no error: a transient-local publisher against a volatile subscription is a
# warning and every other pair is OK. A pair matches whatever its QoS, and the type hash is not compared. The Rust test performs
# each operation the checker hands over, and the expectation is scripts/lib/zenoh_rmw_graph_match_exam.py, written from the two
# upstream files and not from the Rust. Nothing here needs a registry or a ROS install. The recipe fails until the graph counts
# a match.
[group('hardware')]
zenoh_rmw_graph_match_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-graph-match

# Judges the liveliness tokens a Profile 0 graph link with the client role writes. A graph link that opened with a router could
# subscribe and receive, and it wrote no token, so ros2 did not list its node. A graph link with the role declares the node
# token and the publisher token of slime_node, withdraws the publisher token and closes, and a graph link with no role still
# writes none. The Rust tests drive the link through the handshakes of two runs of rmw_zenohd, captured by
# scripts/lib/zenoh_rmw_router_data.py, three ways. The bytes equal what the plain client-role link writes. The expectation
# is scripts/lib/zenoh_rmw_graph_token_exam.py. No router runs here. Nothing needs a registry or a ROS install.
[group('hardware')]
zenoh_rmw_graph_token_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-graph-token

# Judges the liveliness tokens a Profile 0 link with the client role writes. ros2 builds `ros2 node list` and `ros2 topic list`
# from tokens under @ros2_lv, so a node that writes none is invisible to them. A link with the role declares the node token and
# the publisher token of a node, withdraws one and closes. The Rust tests drive the link through the handshakes of two runs of
# rmw_zenohd, captured by scripts/lib/zenoh_rmw_router_data.py, three ways. The key is built by scripts/lib/zenoh_rmw_graph.py
# and the bytes by scripts/lib/zenoh_rmw_wire.py. The expectation is scripts/lib/zenoh_rmw_token_exam.py. No router runs here.
# Nothing needs a registry or a ROS install.
[group('hardware')]
zenoh_rmw_token_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-token

# Judges a live exchange between a client-role Slime link and two ROS nodes through rmw_zenohd. The checker starts the
# router and a ROS node for each direction and runs the host program in verification/zenoh-live against them. A ROS talker
# publishes on the chatter key and the link delivers its samples, then a ROS listener subscribes and the link writes 6 Puts.
# The checker reads the listener's log, stdout and stderr together. The expectation is scripts/lib/zenoh_rmw_live_exam.py. The operator names the
# router and the nodes in SLIME_ROS_ENV, SLIME_RMW_ZENOHD, SLIME_ROS_TALKER and SLIME_ROS_LISTENER, because the pinned ROS
# packages are not in flake.nix. CI does not run it. It is an operator target in specs/targets.toml, and an operator signs
# its record.
[group('hardware')]
zenoh_rmw_live_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-live

# A client-role Profile 0 link declares the node token and the publisher token of `slime_node` through a live rmw_zenohd,
# and `ros2 node list` and `ros2 topic list` show them while the session is open and not after it closes. The checker
# starts the router, runs the host program in verification/zenoh-live with `discover`, and runs `ros2` itself. The
# expectation is scripts/lib/zenoh_rmw_discover_exam.py. The operator names the router and the ROS install in
# SLIME_ROS_ENV and SLIME_RMW_ZENOHD, because the pinned ROS packages are not in flake.nix. CI does not run it. It is to be an
# operator target in specs/targets.toml, and an operator signs its record.
[group('hardware')]
zenoh_rmw_discover_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-discover

# A client-role Profile 0 link declares the liveliness tokens of five entities of one node: the node, a publisher, a
# subscription, a service server and a service client. It withdraws the subscription token and closes. The frames equal
# what scripts/lib/zenoh_rmw_graph.py and scripts/lib/zenoh_rmw_wire.py build, and the held tokens are read from the link.
# No router runs here. The expectation is scripts/lib/zenoh_rmw_entity_exam.py. Nothing needs a registry or a ROS install.
[group('hardware')]
zenoh_rmw_entity_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-entity

# A client-role Profile 0 link declares the liveliness tokens of two nodes: slime_node and a publisher in it, then other_node
# with node id 1 in the namespace /robot and a publisher in it. It withdraws one token and closes. The frames equal what
# scripts/lib/zenoh_rmw_graph.py and scripts/lib/zenoh_rmw_wire.py build, and the held tokens are read from the link.
# No router runs here. The expectation is scripts/lib/zenoh_rmw_nodes_exam.py. Nothing needs a registry or a ROS install.
[group('hardware')]
zenoh_rmw_nodes_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-nodes

# A client-role Profile 0 link writes three rounds of Puts on four topics of four std_msgs types: /counter (Int32),
# /ratio (Float64), /flag (Bool) and /robot/chatter (String). Each topic's publisher numbers its own messages from 1. The
# frames equal what scripts/lib/zenoh_wire.py writes, with each type's hash from the std_msgs package. No router runs here.
# The expectation is scripts/lib/zenoh_rmw_topics_exam.py. Nothing needs a registry or a ROS install.
[group('hardware')]
zenoh_rmw_topics_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-topics

# A client-role Profile 0 link declares six tokens through a live rmw_zenohd: a node, a subscription, a service server and a
# service client in it, a second node with node id 1 in the namespace /robot, and a publisher in that node. `ros2` shows each
# while the session is open and none after it closes. The checker starts the router, runs the host program in
# verification/zenoh-live with `entities`, and runs ros2 itself. The expectation is scripts/lib/zenoh_rmw_parity_live_exam.py.
# The operator names the router and the ROS install in SLIME_ROS_ENV and SLIME_RMW_ZENOHD, because the pinned ROS packages are
# not in flake.nix. CI does not run it. It is an operator target in specs/targets.toml, and an operator signs its record.
[group('hardware')]
zenoh_rmw_parity_live_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-parity-live

# A Profile 0 graph link that declares its owner's subscription, writes its owner's Puts and holds the samples
# it receives in a bounded queue. The two captured data sessions of an rmw_zenoh_cpp peer are written to it
# whole, one byte at a time and all at once. A talker's 11 samples reach the queue in order and 28 other pushes
# are counted. The bytes the link writes equal what scripts/lib/zenoh_wire.py writes: the subscriber frame, the
# answer to the peer's INTEREST and 8 Puts. A queue of 4 slots keeps the newest samples. The expected transcript
# is built by scripts/lib/zenoh_rmw_data_link_exam.py. The link, data, graph and session exams run beside it.
# Nothing here needs a registry or a ROS install.
[group('hardware')]
zenoh_rmw_data_link_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-data-link

# Judges that the rmw_zenoh node component exists and is registered. The judge requires the crate and its
# manifest, the release profile, the lockfile entry and the component spec, and the calls that run a graph link
# over the network service, declare the one subscription, write Puts and drain the samples. It requires the
# library calls those stand on. The expectation is scripts/lib/zenoh_rmw_component_exam.py. Nothing here needs a
# registry.
[group('hardware')]
zenoh_rmw_component_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-component

# Judges that the rmw_zenoh native peer component exists and is registered. The peer is a plain Profile 0 connector
# that dials the node component, learns its subscription on the chatter key and publishes Puts on it. The judge
# requires the crate and its manifest, the release profile, the lockfile entry and the component spec, the calls
# that build a plain link as a connector, dial the node, publish and read samples, and the library calls those
# stand on. The expectation is scripts/lib/zenoh_rmw_peer_component_exam.py. Nothing here needs a registry.
[group('hardware')]
zenoh_rmw_peer_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-peer

# A Profile 0 graph link: one graph session over a byte stream, with the tokens it receives held in a
# bounded graph. The three captured sessions of an rmw_zenoh_cpp peer are written to it whole, one byte at
# a time and all at once, and the bytes the listener writes are judged to the byte: an INIT_ACK of 512
# bytes, an OPEN_ACK, a keep-alive after a quarter lease, a CLOSE on expiry. A refused token is counted and
# the link stays open; a stream fault ends it. The expected transcript is built by
# scripts/lib/zenoh_rmw_link_exam.py from the captured bytes. The session and graph exams run beside it.
# Nothing here needs a registry or a ROS install.
[group('hardware')]
zenoh_rmw_link_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-link

# A Zenoh Profile 0 session carrying queries: the sessions a stock eclipse-zenoh 1.0.0 queryable peer and
# a stock peer that asks sent, replayed into sessions of ours, with the host reference reproducing each
# queryable declaration, request, response and final response byte for byte
# (scripts/lib/zenoh_queries_exam.py, contracts/zenoh-stock-queries/v1), and fifteen variants refused by
# name and class. Nothing here needs a registry. Fails until the session takes queries.
[group('hardware')]
zenoh_queries_check:
    python3 scripts/check/check-zenoh-profile0.py --slice queries

# A Zenoh Profile 0 session that takes a peer's token declaration and token undeclaration: six frames decoded
# to the values they were built from, three scenarios of the session's token table by id, and eight variants
# refused by name and class (scripts/lib/zenoh_tokens_exam.py). Two of the frames carry bytes the eclipse-zenoh
# 1.0.0 encoder wrote. INTEREST is judged by zenoh_liveliness_check. Nothing here needs a registry. Fails until
# the session takes tokens.
[group('hardware')]
zenoh_tokens_check:
    python3 scripts/check/check-zenoh-profile0.py --slice tokens

# Judges a Zenoh Profile 0 session that holds several subscriptions of its own. The session refused
# a second one as subscriber-limit, whatever its parameters said. Params.local now says how many it
# holds. The links exam and the stock-peer exam run beside it, because both pin the subscriber limit.
# The expectation is scripts/lib/zenoh_subscribers_exam.py. Nothing here needs a registry. The recipe
# fails until the session takes the parameter.
[group('hardware')]
zenoh_subscribers_check:
    python3 scripts/check/check-zenoh-profile0.py --slice subscribers

# Judges a Zenoh Profile 0 link that holds several reassembly runs and takes the traffic of a stock peer's
# priorities. The host reference writes the INIT with the QoS extension, the FRAME and FRAGMENT headers of priorities
# 0, 2, 5 and 7, both reliabilities and two sequence numbers, and the exam requires each to equal what eclipse-zenoh 1.0.0 wrote. A
# transcript of 23 scenarios and 20 refusals is built from the reference and the Rust test must print it line for
# line. The limits contract v2 takes 7 records and refuses 15. The links and stock-peer exams run beside it. The
# expectation is scripts/lib/zenoh_lanes_exam.py. Nothing here needs a registry. Fails until the lanes land.
[group('hardware')]
zenoh_lanes_check:
    python3 scripts/check/check-zenoh-profile0.py --slice lanes

# Judges contracts/zenoh-link-limits/v3, which declares a link's local subscriptions beside its reassembly runs.
# The decoder of the contract takes the records it must take and refuses the ones it must refuse, and each bound is
# held on both sides. Each check is removed in turn and the weakened contract must take the record the check refuses.
# The stack and heap at one local subscription must equal the lanes exam's version 2 arithmetic. The exam renders the
# schema's constants as Rust and requires components/proto/src/zenoh_link_v3_limits.rs to equal that text byte for
# byte, and its dependency runs the generator with --check. The expectation is scripts/lib/zenoh_link_v3_limits_exam.py.
# Nothing here needs a registry. The recipe fails until that file lands.
[group('hardware')]
zenoh_link_limits_v3_check: (zenoh_link_v3_limits_gen "--check")
    python3 scripts/check/check-zenoh-profile0.py --slice link-limits-v3

# Judges the QoS a Zenoh PUSH carries: priority, congestion control and express. The encoder writes the
# network QoS extension as eclipse-zenoh 1.0.0 does (priority in bits 0 to 2, Block in bit 3, express in
# bit 4, no extension at the PUSH default) and the decoder keeps the value. The host reference
# scripts/lib/zenoh_wire.py reproduces every frame byte for byte; the expectation is
# scripts/lib/zenoh_qos_exam.py. Nothing here needs a registry. The recipe fails until the Rust tests land.
[group('hardware')]
zenoh_qos_check:
    python3 scripts/check/check-zenoh-profile0.py --slice qos

# Judges congestion control on a Zenoh publication. With the link's send slot busy, a Drop publication is
# discarded and counted and spends no sequence number, and a Block publication is refused as SendBusy, as it
# is today. The host reference scripts/lib/zenoh_wire.py reproduces both frames byte for byte; the expectation
# is scripts/lib/zenoh_congestion_exam.py. Nothing here needs a registry. The recipe fails until the Rust
# tests land.
[group('hardware')]
zenoh_congestion_check:
    python3 scripts/check/check-zenoh-profile0.py --slice congestion

# Judges the answer a client-role Zenoh Profile 0 session gives a router's INTEREST for tokens: a
# DECLARE_TOKEN for each token it holds whose key the INTEREST selects, each carrying the interest id, then a
# DeclareFinal. It also judges a listener that takes a Client INIT_SYN only when configured to. The host
# reference reproduces 23 batches the upstream eclipse-zenoh 1.0.0 encoder wrote before it judges the session's
# frames (scripts/lib/zenoh_liveliness_exam.py, zenoh_wire.py). The links and stock-peer exams run beside it.
# Nothing here needs a registry. The recipe fails until the session answers an INTEREST.
[group('hardware')]
zenoh_liveliness_check:
    python3 scripts/check/check-zenoh-profile0.py --slice liveliness

# Judges sending by priority. When both INITs offered the QoS unit extension, a publication goes in a FRAME of
# the lane of its priority, with the transport QoS extension and a sequence counter of its own, and a link
# without lanes keeps one counter. A bounded queue for each priority drains the lowest priority number first and
# first in first out within it. The host references scripts/lib/zenoh_lanes_exam.py and zenoh_wire.py reproduce
# every frame byte for byte; the expectation is scripts/lib/zenoh_priorities_exam.py. Nothing here needs a
# registry. The recipe fails until the Rust tests land.
[group('hardware')]
zenoh_priorities_check:
    python3 scripts/check/check-zenoh-profile0.py --slice priorities

# Judges sending on a best-effort lane. When both INITs offered the QoS unit extension, Link::publish_best_effort
# writes a FRAME of lane (priority, best-effort): the header of the reliable lane with its flag clear, and a
# sequence counter of its own apart from the reliable lane of the same priority. A link without lanes refuses it,
# and a busy slot follows the congestion control of the publication. The host references
# scripts/lib/zenoh_lanes_exam.py and zenoh_wire.py reproduce every frame byte for byte; the expectation is
# scripts/lib/zenoh_best_effort_exam.py. Nothing here needs a registry. The recipe fails until the Rust tests land.
[group('hardware')]
zenoh_best_effort_check:
    python3 scripts/check/check-zenoh-profile0.py --slice best-effort

# Judges the send window. A link holds up to W framed batches for send, where W is a const generic of the link type that
# defaults to 1, the one send slot of today. A frame occupies a slot from the moment the link frames it until the stream
# has taken its last byte, and frames leave in the order they were framed. With the window full, publish_qos discards a
# Drop publication and counts it and refuses a Block one, and publish, drain and close keep returning send-busy. The
# window counts back-pressure from the stream and reads no peer message as credit. The frames are the bytes a scripted
# stream took, and scripts/lib/zenoh_wire.py is the host reference; the expectation is
# scripts/lib/zenoh_send_window_exam.py. Nothing here needs a registry. The recipe fails until the Rust test lands.
[group('hardware')]
zenoh_send_window_check:
    python3 scripts/check/check-zenoh-profile0.py --slice send-window

# Judges a Zenoh Profile 0 session whose parameters admit wildcard subscriptions from the peer: `*` and
# `**` chunks in a canonical expression, and nothing else. A Put goes to every key the expression
# includes, decided by the host reference scripts/lib/zenoh_keyexpr.py, which a regular expression
# cross-checks. A session built with the default parameters still refuses every wildcard, and the stock
# corpus, the stock-peer exam, the links exam and the subscribers exam run beside it. The expectation is
# scripts/lib/zenoh_wildcard_exam.py. Nothing here needs a registry. The recipe fails until the session
# takes the parameter.
[group('hardware')]
zenoh_wildcard_check:
    python3 scripts/check/check-zenoh-profile0.py --slice wildcard

# Judges what the Zenoh service may do for each holder. The decoder of
# contracts/zenoh-service-grants/v1 takes the declarations it must take and refuses the ones it must
# refuse. Each limit is held on both sides of its bound. Each check is removed in turn, and the
# weakened contract must then take the record that the check refuses. The expectation is
# scripts/lib/zenoh_grants_exam.py. The exam renders the schema's constants as Rust and requires
# components/proto/src/zenoh_service_grants.rs to equal that text. Nothing here needs a registry.
# The recipe fails until that file lands.
[group('hardware')]
zenoh_grants_check:
    python3 scripts/check/check-zenoh-profile0.py --slice grants

# Judges the Zenoh service core, which serves one session to local holders by their grants. The
# judge reads what the Rust tests print. The expectation is scripts/lib/zenoh_service_exam.py. The
# subscribers, links and stock-peer exams run beside it. Nothing here needs a registry. The recipe
# fails until the core lands.
[group('hardware')]
zenoh_service_check:
    python3 scripts/check/check-zenoh-profile0.py --slice service

# Judges the Zenoh service client protocol, the constants and layouts that a local holder and the service
# share. The judge reads the schema as text and checks it against the IO0 and grants contracts. The expectation
# is scripts/lib/zenoh_client_exam.py. Nothing here needs a registry. The recipe fails until the generated
# constants file lands.
[group('hardware')]
zenoh_service_client_check:
    python3 scripts/check/check-zenoh-profile0.py --slice client

# Judges the Zenoh service client protocol of version 2, which moves one sample of up to 8176 bytes in two chunks of the
# 4096-byte data page. The judge reads the schema as text, checks it against version 1, the IO0 contract and the grants
# contract, and requires the committed Rust constants to equal the generator's output. The expectation is
# scripts/lib/zenoh_client_v2_exam.py. The recipe fails until the generated constants file lands.
[group('hardware')]
zenoh_service_client_v2_check:
    python3 scripts/check/check-zenoh-profile0.py --slice client-v2

# Judges the wire records of the Zenoh service client protocol version 2, the encoders and decoders a holder and the
# service share for a chunked sample. The judge renders them from the schema's layouts, requires the committed Rust file
# to equal that text, and compares the bytes the Rust test prints with what Python's struct writes from the same layouts.
# The expectation is scripts/lib/zenoh_client_v2_wire_exam.py. The recipe fails until the generated file lands.
[group('hardware')]
zenoh_service_client_v2_wire_check:
    python3 scripts/check/check-zenoh-profile0.py --slice client-v2-wire

# Judges the wire records of the Zenoh service client protocol, the encoders and decoders a holder and the service
# share. The judge renders them from the schema's layouts, requires the committed Rust file to equal that text, and
# compares the bytes the Rust test prints with what Python's struct writes from the same layouts. The expectation is
# scripts/lib/zenoh_client_wire_exam.py. Nothing here needs a registry. The recipe fails until the generated file
# lands.
[group('hardware')]
zenoh_service_client_wire_check:
    python3 scripts/check/check-zenoh-profile0.py --slice client-wire

# Judges the generation builder's Zenoh grants table and the system spec admission that runs it. The judge builds the
# table from a manifest and from a spec, requires the encoder's bytes, the independent struct writer's bytes and a decode
# back to the declared rows, and refuses each input the contract and the manifest forbid. The expectation is
# scripts/lib/zenoh_grants_builder_exam.py. Nothing here needs a Zenoh service instance to exist.
[group('hardware')]
zenoh_service_grants_builder_check:
    python3 scripts/check/check-zenoh-grants-builder.py

# Judges the path that carries the Zenoh grants table from the generation to the Zenoh service. The judge requires the
# read label in the contract and its generated outputs, the manifest and system spec fields, the `slime-root` reader
# that serves the table to the instance named `zenoh-service`, and the runtime wrapper. It runs the reader's two tests
# alone under the AArch64 recipe `test_sel4_root` uses, and holds the run to the count of host tests in the source. The
# expectation is scripts/lib/zenoh_grants_reader_exam.py.
[group('hardware')]
zenoh_service_grants_reader_check:
    python3 scripts/check/check-zenoh-profile0.py --slice grants-reader

# Judges the server half of the Zenoh service client protocol. The Rust test sends the client's requests to the server
# half and prints each answer. The judge writes every request and completion again with Python's struct from the
# schema's layout, requires the same bytes, and requires that no completion is one the client refuses. The expectation
# is scripts/lib/zenoh_server_exam.py. The recipe fails until the server half lands.
[group('hardware')]
zenoh_service_server_check:
    python3 scripts/check/check-zenoh-profile0.py --slice server

# Judges three cases of the Zenoh service server half that the booted run does not show, on the host. The Rust
# test drives the server half over a link pair. It runs a second boot, a set of malformed requests and a stalled
# link. The judge writes every request and completion again with Python's `struct` from the schema's layout. It
# requires the second boot to repeat the first. It requires every malformed request to change no ring, session
# or stream byte. It requires a publication that the link cannot flush to be answered link-closed with no ring
# changed. The expectation is scripts/lib/zenoh_grading_exam.py. Nothing here boots QEMU or needs a registry. The recipe fails
# until the test lands.
[group('hardware')]
zenoh_service_grading_check:
    python3 scripts/check/check-zenoh-profile0.py --slice grading

# Judges the generation builder's Zenoh limits record and the system spec admission that runs it. The judge builds the
# record from a manifest and from a spec, requires the encoder's bytes and the independent struct writer's bytes, holds the
# rows to the holders, subscriptions and key length the record declares, and refuses each input the contract and the
# manifest forbid. The expectation is scripts/lib/zenoh_limits_builder_exam.py. The recipe fails until the implementation lands.
[group('hardware')]
zenoh_service_limits_builder_check:
    python3 scripts/check/check-zenoh-limits-builder.py

# Judges the Zenoh service limits record, the six limits of the grants record that the generation carries and the root
# serves, and the places that must carry them. The judge writes each record again with Python's struct from the schema's
# layout, refuses each corruption of a record, and requires the generated binding to equal the renderer's output. It also
# requires declarations the files must hold: the system spec and manifest fields and their derivation, the closure release
# inputs, the builder's dispatch, the root's locate and dispatch, and the service's read. A declaration shows that code exists
# and not what it does. The expectation is scripts/lib/zenoh_limits_exam.py. The recipe fails until the implementation lands.
[group('hardware')]
zenoh_service_limits_check:
    python3 scripts/check/check-zenoh-profile0.py --slice limits

# Judges that the Zenoh service component exists and is registered. The judge requires the crate and its manifest, the
# release profile, the component spec, the library export of the server half, and the calls that read the grants,
# decode them, own the link and use the server half. The expectation is scripts/lib/zenoh_service_component_exam.py.
# The recipe fails until the component lands.
[group('hardware')]
zenoh_service_component_check:
    python3 scripts/check/check-zenoh-profile0.py --slice service-component

# Judges the composition that runs the Zenoh service with two holders, and boots it. The judge requires the system
# spec, the manifest derived from it, the composition inventory row and the arm of the network plane checker, and then
# runs that arm under QEMU. The arm requires the holders to exchange through the service and requires the service to
# refuse a key that a holder lacks. The expectation is scripts/lib/zenoh_service_component_exam.py and the marker
# chains in scripts/check/check-sel4-io-network-plane.py. The recipe is in no aggregate. It fails until the
# composition lands.
[group('hardware')]
zenoh_service_booted_check:
    python3 scripts/check/check-zenoh-profile0.py --slice service-booted

# Judges that a peer which subscribes receives what a holder publishes through the Zenoh service. The judge requires the
# peer's source, its component spec and the system spec to hold the declarations, boots the composition under QEMU
# through the arm of the network plane checker, and reads the lines of the service and of the peer. The peer must declare
# one subscriber on the key of `alpha` and receive each of `alpha`'s four publications once. The service must report
# `peer=sent` for each. The expectation is scripts/lib/zenoh_service_peer_exam.py. The recipe is in no aggregate. It fails
# until the peer subscribes.
[group('hardware')]
zenoh_service_peer_check:
    python3 scripts/check/check-zenoh-profile0.py --slice service-peer

# Judges the composition that runs the Zenoh service with four holders and six rows, and boots it. The judge requires the
# component constants, the system spec, the manifest, the inventory row and the arm of the network plane checker. The arm
# requires `alpha` to publish four samples that each reach `beta`, `gamma` and `delta`, with `gamma` and `delta` delivered on
# their second row, and the peer to receive each once. The service must refuse `beta` once. The expectation is
# scripts/lib/zenoh_service_four_exam.py. The recipe is in no aggregate. It fails until the composition lands.
[group('hardware')]
zenoh_service_four_check:
    python3 scripts/check/check-zenoh-profile0.py --slice service-four

# Judges the Zenoh service grants table, the form of the grants that the generation carries and the root serves. The
# judge writes each table again with Python's struct from the schema's layout, requires the encoder, the generated wire
# records and the Rust decoder to agree with it, and refuses each corruption of a table. The expectation is
# scripts/lib/zenoh_grants_table_exam.py. The recipe fails until the generated file, the decoder and the test land.
[group('hardware')]
zenoh_service_grants_table_check:
    python3 scripts/check/check-zenoh-profile0.py --slice grants-table

# Judges the Zenoh service client adapter, which speaks the client protocol over one IO0 ring. The judge reads what
# the Rust test prints from a scripted service and requires every request, every refusal and every returned loan to
# be the ones it lists. The expectation is scripts/lib/zenoh_client_io_exam.py. The wire records run beside it. The
# recipe fails until the adapter lands.
[group('hardware')]
zenoh_service_client_io_check:
    python3 scripts/check/check-zenoh-profile0.py --slice client-io

# Judges the chunked Zenoh service client adapter, which moves one sample of up to 8176 bytes in two chunks of the
# 4096-byte data page over one IO0 ring. The judge reads what the Rust test prints from a scripted service and requires
# every request, every chunk, every refusal and every returned loan to be the ones it lists. The expectation is
# scripts/lib/zenoh_client_v2_io_exam.py. The v2 schema and wire records run beside it. The recipe fails until the
# adapter lands.
[group('hardware')]
zenoh_service_client_v2_io_check:
    python3 scripts/check/check-zenoh-profile0.py --slice client-v2-io

# Judges what the Zenoh service client adapter does when an attach fails after both loans arrived. The judge reads
# what the Rust test prints from a scripted service and requires the loans back before the abort, the attach answer
# read before the abort is sent, and no abort where the service holds no session. The expectation is
# scripts/lib/zenoh_client_abort_exam.py. The recipe fails until the adapter's test prints these lines.
[group('hardware')]
zenoh_service_client_abort_check:
    python3 scripts/check/check-zenoh-profile0.py --slice client-abort

# Judges the version 2 server half of the Zenoh service client protocol, which serves a take and a publication in chunks over a
# real core and a link that reassembles fragments. The judge reads what the Rust test prints, writes every request, completion
# and page from the version 2 layout, and requires a holder of version 1 to get the bytes the version 1 server gives, except for
# the one publication that needs fragments. The expectation is scripts/lib/zenoh_server_v2_exam.py. The recipe fails until the
# server lands.
[group('hardware')]
zenoh_service_server_v2_check:
    python3 scripts/check/check-zenoh-profile0.py --slice server-v2

# Judges the composition that moves one sample of 8176 bytes through the Zenoh service in two chunks, and boots it. A publisher
# holder publishes the sample in two chunks, a subscriber holder takes it in two, and a peer on a heap link joins it from
# fragments. The judge requires the three to agree on its length and SHA-256, and the service to print one publication and one
# delivery for it. The expectation is scripts/lib/zenoh_service_chunks_exam.py. The recipe is in no aggregate. It fails until the
# composition lands and until the service's `holders.rs` gives a version 2 holder a version 2 loan and prints one line for a
# chunked sample. That fix merges before the composition does.
[group('hardware')]
zenoh_service_chunks_check:
    python3 scripts/check/check-zenoh-profile0.py --slice service-chunks

# Judges which declared limits a Zenoh service honors. The rule is `Limits::honored_by` in `slime-proto`: every limit is at
# most its ceiling, and the ring depth equals it, because the core fixes the ring depth in its type. A sample size below the
# ceiling is honored. The judge reads what the Rust test prints, one line for each declaration it asked about. The
# expectation is scripts/lib/zenoh_limits_honor_exam.py. The recipe fails until the implementation lands.
[group('hardware')]
zenoh_service_limits_honor_check:
    python3 scripts/check/check-zenoh-profile0.py --slice limits-honor

# Judges that the Zenoh service is wired for 8176-byte samples over a heap link. The judge reads the declarations of `main.rs`,
# `holders.rs` and `SERVICE`: the heap link, a payload of 8176, a stack of 65536, the arena, the heap and the stages as statics,
# and the version 2 server with the heap. A declaration shows that code exists and not what it does, so the booted checks of the
# same item show the rest. The expectation is scripts/lib/zenoh_heap_wiring_exam.py. The recipe fails until the implementation
# lands, and the other exams of the stack and the link accept both forms.
[group('hardware')]
zenoh_service_heap_wiring_check:
    python3 scripts/check/check-zenoh-profile0.py --slice heap-wiring

# Judges that the holder and row counts of the Zenoh service come from the generation's manifest. The judge reads the
# declarations of the builder, the knob list of build-support and main.rs, and runs the builder function on synthetic manifests:
# it exports the counts, exports none for a manifest without the service, and refuses a count that is not a positive integer.
# `option_env!` end to end is shown by the booted checks of the service. The expectation is scripts/lib/zenoh_counts_exam.py.
# The recipe fails until the implementation lands.
[group('hardware')]
zenoh_service_counts_check:
    python3 scripts/check/check-zenoh-profile0.py --slice counts

# Judges the Zenoh service core over a link. The core queues a declaration or a publication through the
# link's single send slot and delivers to its rings after the slot flushed. The judge reads what the Rust
# test prints. The expectation is scripts/lib/zenoh_service_link_exam.py. The subscribers, links and
# stock-peer exams run beside it. Nothing here needs a registry. The recipe fails until the link-facing
# core lands.
[group('hardware')]
zenoh_service_link_check:
    python3 scripts/check/check-zenoh-profile0.py --slice service-link

# Judges how the Zenoh service core stores a sample. Each ring slot owns one cell of an arena the owner lends, so the size of
# the core does not depend on the payload bound. The Rust test builds the core with a 12-byte cell and with a 1024-byte
# cell, and prints what each holder took. The judge writes the payloads from a seed and compares digests. The expectation
# is scripts/lib/zenoh_service_ranges_exam.py. Nothing here needs a registry. The recipe is in no aggregate. It fails until
# the core lands.
[group('hardware')]
zenoh_service_ranges_check:
    python3 scripts/check/check-zenoh-profile0.py --slice service-ranges

# Judges which subscription a Put names after a session joins it from fragments. The Rust test declares two subscriptions on
# ids that are not their position, sends a Put in fragments for each key, once with the key in full and once by an alias, and
# prints the subscription each stored sample names. A Put for a key nobody subscribed to must be refused and store nothing. The
# judge writes the payloads from a seed and compares digests. The expectation is scripts/lib/zenoh_stored_subscription_exam.py.
# The recipe is in no aggregate. It fails until the session and the link carry the id.
[group('hardware')]
zenoh_stored_subscription_check:
    python3 scripts/check/check-zenoh-profile0.py --slice stored-subscription

# Judges how the Zenoh service core receives from a heap-mode link. A link that reassembles fragments joins a peer's Put in a
# heap the owner lends and reuses that heap for the next message, so the core copies the payload into the arena cell of each
# subscribed holder when it takes the notice. The Rust test sends a Put in fragments for each of two keys and prints what each
# holder took. A heap that does not cover a sample routes nothing, and a publication above the frame is refused. The judge
# writes the payloads from a seed and compares digests. The expectation is scripts/lib/zenoh_service_receive_exam.py. The recipe
# is in no aggregate. It fails until the core accepts a heap-mode link.
[group('hardware')]
zenoh_service_receive_check:
    python3 scripts/check/check-zenoh-profile0.py --slice service-receive

# Judges how the Zenoh service core sends a publication above the whole-frame size. A link that reassembles fragments sends
# such a Put as a run of fragments, one for each call with the send slot free between calls. The core queues the next fragment
# when its owner calls `advance`, and `settle` says waiting until the last has left. The Rust test opens a service over a heap
# link and a peer, sends one publication of 3000 bytes, and prints what the peer joined and what each holder took. The local
# copies must not reach a ring before the last fragment. A link that closes mid-run drops them. The judge writes the payload
# from a seed and compares digests. The expectation is scripts/lib/zenoh_service_send_exam.py. The recipe is in no aggregate.
# It fails until the core sends fragments.
[group('hardware')]
zenoh_service_send_check:
    python3 scripts/check/check-zenoh-profile0.py --slice service-send

# Judges the stack the Zenoh service needs at a stated size of 4 holders, 6 rows and 64-byte samples, and at the size the
# component is built for. A Rust test prints the `size_of` of each part and the depth of the call path, which it measures
# by painting free stack. The judge requires each part within the overhead of contracts/zenoh-service-grants/v1 and the
# declared STACK_BYTES to cover the need and not exceed the runtime's stack. The expectation is
# scripts/lib/zenoh_stack_exam.py. Nothing here needs a registry. The recipe fails until the test lands.
[group('hardware')]
zenoh_service_stack_check:
    python3 scripts/check/check-zenoh-profile0.py --slice service-stack

# Judges the composition that runs the Zenoh service with a holder that faults under a supervisor, and boots it. The judge
# requires the system spec, the manifest, the inventory row, the arm of the network plane checker and the two components,
# and then runs the `zenoh-service-fault` arm. The victim attaches and faults, and the supervisor reads the fault. The
# service must reclaim the victim once with the cause `dead`, and `alpha` and `beta` must exchange four samples after it.
# The expectation is scripts/lib/zenoh_service_fault_exam.py. The recipe is in no aggregate. It fails until the composition lands.
[group('hardware')]
zenoh_service_fault_check:
    python3 scripts/check/check-zenoh-profile0.py --slice service-fault

# Judges the composition that runs the Zenoh service with a holder that breaks the protocol, and boots it. The holder sends a
# control message of the wrong length, writes a ring slot with a bad magic, detaches, and sends one more request. The service
# must answer each one, print no reclaim, and still serve `alpha` and `beta`, which exchange four samples after the hostile
# holder has exited. The expectation is scripts/lib/zenoh_service_hostile_exam.py. The recipe is in no aggregate. It fails
# until the composition lands.
[group('hardware')]
zenoh_service_hostile_check:
    python3 scripts/check/check-zenoh-profile0.py --slice service-hostile

# Judges the stack depth the Zenoh service measures on seL4. The service fills 61440 bytes of its stack with a known byte, and
# prints one line at exit with the depth the run reached. The judge requires the paint, the line and the declared stack in
# the source, and then boots `sel4-zenoh-service-four` and requires the depth to exceed the unpainted part and not exceed the
# declared stack. The expectation is scripts/lib/zenoh_stack_boot_exam.py. The recipe is in no aggregate. It fails until
# the service prints the line.
[group('hardware')]
zenoh_stack_boot_check:
    python3 scripts/check/check-zenoh-profile0.py --slice stack-boot

# Judges the stack line that the Zenoh service prints in `sel4-zenoh-service` and in `sel4-zenoh-service-fault`. It boots each
# composition and requires the line to be the last line of the service, with a depth above the unpainted part and at most the
# declared stack. Each transcript must also pass the judge of its composition, so the line weakens neither. The expectation
# is scripts/lib/zenoh_stack_compositions_exam.py. The recipe is in no aggregate. The service already prints the line.
[group('hardware')]
zenoh_stack_compositions_check:
    python3 scripts/check/check-zenoh-profile0.py --slice stack-compositions

# Judges what the root and the Zenoh service print when the holder that faulted is reclaimed. It boots `sel4-zenoh-service-fault`.
# The root must record the victim's termination with the cause `fault`, reclaim its task once, and release its quota once. The
# reclaim must charge as many items as loans the victim mapped, which are the two loans the service lent it. A buffer the
# service creates after its own reclaim must take a slot the victim's buffers held. The expectation is scripts/lib/zenoh_reclaim_release_exam.py. The recipe is in no
# aggregate. The service and the root already print these lines.
[group('hardware')]
zenoh_reclaim_release_check:
    python3 scripts/check/check-zenoh-profile0.py --slice reclaim-release

# Judges that the Zenoh service builds its session parameters from a configuration of `contracts/zenoh-link-limits/v3`. The judge
# requires the link type with 2 aliases, the module of the reader, and the service's call of it, and requires the literal
# `local: 3` to be gone. A Rust test prints the configuration, the stack it requires and the parameters it derives, and the
# judge compares them with the contract's arithmetic and the contract's decoder. The expectation is
# scripts/lib/zenoh_link_v3_reader_exam.py. The recipe is in no aggregate. It fails until the reader lands.
[group('hardware')]
zenoh_link_v3_reader_check:
    python3 scripts/check/check-zenoh-profile0.py --slice link-v3-reader

# Judges the Rust z-serial framer against frames that `z-serial` 0.2.3 wrote. A host reference reproduces all 37 stock frames
# and the 18 stock reads and the one refused write in scripts/lib/zserial_vectors.txt before it judges anything. A Rust test under the module
# path `zenoh_serial::` prints one line for each frame it writes, each wire it reads or refuses and each receive scenario, and
# the judge compares them with the reference. The expectation is scripts/lib/zenoh_serial_frame_exam.py. The recipe is in no
# aggregate. It fails until the framer lands.
[group('hardware')]
zenoh_serial_frame_check:
    python3 scripts/check/check-zenoh-profile0.py --slice serial-frame

# Judges the serial adapter that lets a Zenoh link read and write a UART. The adapter takes each batch of the link with its 2-byte
# length removed, writes it as one z-serial frame in the 52-byte writes of `serial-device` v2, reads frames back in 48-byte reads
# and restores the length on each frame it delivers. A Rust test under the module path `zenoh_serial_link::` prints one line for
# each batch size and write mode, each received byte stream and read size, each device failure and each prefix limit, and one line
# for the first batch of a real link. The judge compares them with `scripts/lib/zserial_wire.py`. The expectation is
# scripts/lib/zenoh_serial_link_exam.py. The recipe is in no aggregate. It fails until the adapter lands.
[group('hardware')]
zenoh_serial_link_check:
    python3 scripts/check/check-zenoh-profile0.py --slice serial-link

# Judges the device binding of the serial adapter. The binding turns each write and read of the adapter into one `serial-device` v2
# request and each reply into the call's result. A Rust test under the module path `zenoh_serial_device::` prints one line for each
# write, each read, each refusal and each invalid reply, and four lines for a link over the binding. The judge
# builds each request from the layout of `contracts/serial-device/v2`. The expectation is scripts/lib/zenoh_serial_device_exam.py.
# The recipe is in no aggregate. It fails until the binding lands.
[group('hardware')]
zenoh_serial_device_check:
    python3 scripts/check/check-zenoh-profile0.py --slice serial-device

# Judges the host end of the serial link plane. The acceptor reads the z-serial frames a connector writes on the second serial port,
# requires its INIT_SYN, OPEN_SYN and CLOSE, and answers with an INIT_ACK and an OPEN_ACK. It runs on the host with no QEMU. The judge
# runs an honest connector in 5 chunkings and refuses corrupted ones. The expectation is scripts/lib/zenoh_serial_acceptor.py.
# The recipe is in no aggregate.
[group('hardware')]
zenoh_serial_acceptor_check:
    python3 scripts/check/check-zenoh-profile0.py --slice serial-acceptor

# Judges that the Zenoh service opens its link at the time its clock reads, not at zero. A lease runs from the time that
# `Link::open` receives, so an open at 0 expires a connection that took longer than one lease to come up. The judge reads
# the component's source as facts and refuses a file set without each of them. The expectation is scripts/lib/zenoh_lease_start_exam.py.
# The recipe is in no aggregate. It fails until the component opens at the clock.
[group('hardware')]
zenoh_lease_start_check:
    python3 scripts/check/check-zenoh-profile0.py --slice lease-start

# Judges the TLS dependency of the Zenoh transport before any link uses it. `slime-components` must build for
# aarch64-unknown-none with and without its `tls` feature, `cargo deny check` must report no error under the
# `deny.toml` policy that the exam pins, and only the component library may declare the TLS crates, as
# optional dependencies that no workspace member enables. The expectation is scripts/lib/zenoh_tls_dependency_exam.py.
# It needs the crates from a registry, so the recipe is explicit and in no aggregate. It fails until a TLS stack
# builds and passes `cargo deny`.
[group('hardware')]
zenoh_tls_dependency_check:
    python3 scripts/check/check-zenoh-profile0.py --slice tls-dependency

# Judges what the Zenoh service does with a holder that faults or never detaches. A reference model of the holder roster
# writes every line of eight scripted scenarios, and the Rust test must print them. The service reclaims a holder whose
# task the root reports dead, expires a holder that has not detached when the wait ends, refuses a reclaimed holder every
# later request, and serves the other holder throughout. Eighteen wrong services and every corrupted line are refused. The
# server half's exam runs beside it. The expectation is scripts/lib/zenoh_holder_fault_exam.py. Nothing here needs a
# registry. The recipe fails until the roster lands. Loans, buffers and a boot under QEMU are not graded.
[group('hardware')]
zenoh_service_holder_fault_check:
    python3 scripts/check/check-zenoh-profile0.py --slice holder-fault

# Judges that the Zenoh service keeps reading the control endpoint of a holder that settled, so the holder gets the
# denial that the server half already answers and does not block. The judge reads the component's holders.rs and
# requires two statements to be absent from its code: the one that clears the endpoint after a detach, and the one in
# reclaim. It refuses ten files. The expectation is scripts/lib/zenoh_lost_holder_exam.py. Nothing here boots QEMU. The recipe fails until
# the implementation removes the two lines. A boot in which a settled holder sends is not graded.
[group('hardware')]
zenoh_service_lost_holder_check:
    python3 scripts/check/check-zenoh-profile0.py --slice lost-holder

# Judges contracts/frame-store/v1, its Rust reader and its MCAP converter. Converts the LiDAR bag named by
# SLIME_LIDAR_BAG (refused unless its SHA-256 is the pinned value) twice and compares every payload with the
# exam's own MCAP reading. The Rust reader must read 70 stores exactly as the exam's decoder does. The
# expectation is scripts/lib/frame_store_exam.py and scripts/lib/mcap_format.py. Needs the bag, which is
# never committed, so it is explicit and in no aggregate.
[group('hardware')]
frame_store_check:
    python3 scripts/check/check-frame-store.py

# Judges contracts/data-volume/v1: scripts/build/build-data-volume.py must write exactly the exam's disk for a
# frame store and refuse three bad inputs; the sel4-data-volume image must boot on aarch64 QEMU with that disk
# attached read-only and report what data-volume-probe read, then refuse fifty disks the exam corrupted, one
# per check of its decoder, each with its check's class. The expectation is scripts/lib/data_volume_exam.py. Explicit, in no aggregate.
[group('hardware')]
data_volume_check:
    python3 scripts/check/check-data-volume.py

# The converter library without the bag: RIHS01 against five published type hashes, the ros2msg field
# forms, and each refusal class. Also proves the committed reader fixture is the one the library writes.
[group('hardware')]
frame_store_tools_check:
    python3 -m unittest discover -s tools/frame-store -p 'test_*.py'
    python3 tools/frame-store/write-fixture.py --check

# R0's end-to-end claim: two node components exchange the declared topic over
# Zenoh Profile 0 under AArch64 QEMU, judged byte for byte against the host wire
# reference. Explicit, never part of `all`; fails until the composition lands.
[group('hardware')]
rpi5_ros2_zenoh_check: sel4_pin_check zenoh_composition_check zenoh_encoder_check zenoh_session_check zenoh_cdr_check zenoh_transport_check
    python3 scripts/check/check-sel4-io-network-plane.py --arm zenoh

# The demo's guest connects out over a NIC to a stock eclipse-zenoh 1.0.0 listener on the
# host, built from a hash-pinned wheel into build/zenoh-external. The listener's own record,
# a packet capture holding exactly one TCP connection to 10.0.2.2:17447 and no DNS or UDP,
# and the guest's report are judged against one another and the host wire reference.
# Needs the wheel from a registry, so it is explicit and not in CI or any aggregate. Fails
# until the sel4-zenoh-external composition (generation 169) lands.
[group('hardware')]
zenoh_external_check: sel4_pin_check
    python3 scripts/check/check-sel4-io-network-plane.py --arm zenoh-external

# 01a19cdb-5986-7d5f-a948-0d23122f52e5: sel4-lidar-external reads the LiDAR frame store from a read-only disk
# and publishes every frame to a stock eclipse-zenoh 1.0.0 peer on the host, built from the wheel pinned for
# this host. The exam encodes the store from the bag SLIME_LIDAR_BAG names, and judges the transcript, the NIC
# capture and the peer's contracts/zenoh-digest-receipt/v1 record against it; the expectation is
# scripts/lib/lidar_publish_exam.py, run by scripts/check/check-lidar-publish.py. Needs the bag and a
# registry, so it is explicit and in no aggregate.
# Fails until the sel4-lidar-external composition lands.
[group('hardware')]
lidar_publish_check: sel4_pin_check
    python3 scripts/check/check-lidar-publish.py

# 01a1a43b-cb66-7d19-8b91-12240b7e1e74: tools/foxglove-bridge/bridge.py forwards the LiDAR Zenoh topic to a
# Foxglove client over the SDK's foxglove.sdk.v1 WebSocket protocol, entirely on the host. A stock Zenoh
# replayer publishes the frame store the exam encodes from the bag SLIME_LIDAR_BAG names, and one sample on another
# key, which the bridge, subscribed to the store's key alone, never receives; an independent client
# (scripts/lib/foxglove_ws.py) judges the channel and every frame. The expectation is
# scripts/lib/foxglove_bridge_exam.py. Needs the bag and a registry, so it is explicit and in no aggregate.
[group('hardware')]
lidar_foxglove_bridge_check:
    python3 scripts/check/check-foxglove-bridge.py

# 01a1a8cb-a7a0-7dc1-bb24-951d0db30d1e: the whole LiDAR chain. tools/foxglove-bridge/bridge.py listens on
# tcp/127.0.0.1:17447, the host peer sel4-lidar-external grants, and an independent Foxglove client subscribes
# its channel before the guest boots with the frame store on a read-only disk. The guest's transcript and NIC
# capture are judged by scripts/lib/lidar_publish_exam.py, the client's session and the bridge's lines by
# scripts/lib/foxglove_bridge_exam.py. It runs lidar_foxglove_bridge_check first, so one run answers both
# acceptances of item 01a1a8cb-a7a0-7dc1-bb24-951d0db30d1e under one execution context. Needs the bag and a
# registry, so it is explicit and in no aggregate.
[group('hardware')]
lidar_foxglove_demo_check: sel4_pin_check lidar_foxglove_bridge_check
    python3 scripts/check/check-lidar-foxglove-demo.py

# A person's view of the LiDAR chain: the bridge on ws://127.0.0.1:{{ port }}, then, after Enter, the guest's
# frames into whatever Foxglove has connected. Judged by no gate; lidar_foxglove_demo_check judges the chain.
# Needs SLIME_LIDAR_BAG and a registry. See docs/operations/lidar-foxglove-demo.md.
[group('hardware')]
lidar_foxglove_demo port="8765":
    python3 tools/foxglove-bridge/demo.py --websocket-port {{ port }}

[group('hardware')]
rpi5_artifact_check: architecture_contract_check rpi5_ros2_demo_contract_v2_check
    python3 scripts/check/check-rpi5-artifacts.py

# Retirement of the RPi5 ROS 2 demo format-1 contract: the artifact gate still
# passes on format 2 alone, and the format-1 contract directory is gone.
[group('hardware')]
rpi5_ros2_demo_v1_retired_check: rpi5_artifact_check
    @if test -e contracts/rpi5-ros2-demo/v1; then echo 'contracts/rpi5-ros2-demo/v1 still exists' >&2; exit 1; fi

# Uses the board-specific bcm2712 prefix, target directory, generation, image,
# and pinned hashes; it is not interchangeable with the qemu-arm-virt build.
[group('hardware')]
sel4_rpi5_image_check: sel4_pin_check
    python3 scripts/build/build-sel4.py --platform bcm2712-rpi5 --skip-pin-check

# No EL0 program of a Raspberry Pi 5 system-timer image names a generic-timer register. Builds the
# product image and the clock-authority image, each with and without --system-timer, and reads the
# root ELF, the root child ELF and every component image; the builds without the flag are its
# controls. Boots nothing and needs no board: whether the system timer works there is an operator's
# observation.
[group('hardware')]
rpi5_system_timer_image_check: sel4_pin_check
    python3 scripts/check/check-el0-generic-timer.py

[group('hardware')]
sel4_duo_image_check: sel4_pin_check
    python3 scripts/build/build-sel4.py --platform cv1800b-duo --skip-pin-check

# Flatten via the media builder: objcopy drops the sectionless loader payload.
# This recipe writes no block device.
[group('hardware')]
rpi5_media_check: sel4_rpi5_image_check
    python3 scripts/build/build-rpi5-media.py

# Physical gate: require ordered boot evidence from the pinned build on UART10.
# Missing board, adapter, media, or serial evidence is a failure, never a skip.
# Copy build/rpi5-media/* to FAT32, reset, then pass the serial device.
[group('hardware')]
rpi5_boot_check serial="": sel4_pin_check rpi5_artifact_check
    python3 scripts/check/check-rpi5-boot.py {{ if serial == "" { "" } else { "--serial " + serial } }}

# Bring-up aid only: monitor debug UART without qualifying the board.
# Exits after 10 seconds of quiet or the requested timeout.
[group('hardware')]
rpi5_serial_monitor serial timeout="120":
    python3 scripts/check/check-rpi5-boot.py --monitor --serial {{ serial }} --timeout {{ timeout }}

# P3.D: build the Milk-V Duo bring-up payload and wrap it in the FIT the board's
# firmware accepts, writing `build/duo-payload/identity.json`. Deploys nothing
# and touches no board, so it is safe to run anywhere `nix` is available.
#
# The payload is a flat binary, not an ELF: this board's vendor U-Boot has no
# `bootelf`, and FIT `/incbin/` does not parse program headers.
[group('hardware')]
duo_payload_check:
    python3 scripts/build/build-duo-payload.py

# P3.D: boot the pinned payload on the named Milk-V Duo and require ordered
# S-mode evidence on UART0 at the baud `sel4/pins.toml [cv1800b_duo]` pins.
# Physical: it proves the FIT is this build's, deploys it to the board's own FAT
# boot partition over USB-NCM, drives U-Boot over serial, and reads a real
# serial device. A QEMU pass cannot complete this milestone (roadmap invariant
# 8), so a missing board, link, adapter, or marker is a failure and never a skip.
#
# Unlike the Pi 5 path there is no removable-media step: the operator's laptop
# has no SD reader, so the board's card never leaves it. Stock `/boot/boot.sd`
# is never modified, so letting autoboot run returns the board to vendor Linux.
#
# Requires a key the board's dropbear already accepts, bootstrapped once over
# the serial console:
#   just duo_boot_check /dev/ttyUSB0
[group('hardware')]
duo_boot_check serial="": duo_payload_check
    python3 scripts/check/check-duo-boot.py {{ if serial == "" { "" } else { "--serial " + serial } }}

# P3.E: build and digest-deploy the Duo sample-plane and bounded early-fault
# FITs, drive four autonomous physical boots, and require identical normalized
# semantics across three successful runs. Each image cold-resets through the
# observed RTC block and the gate waits for vendor Linux before continuing.
[group('hardware')]
duo_sel4_check serial="": riscv64_qemu_check
    python3 scripts/check/check-duo-sel4.py {{ if serial == "" { "" } else { "--serial " + serial } }}

# P3.F: build the target-qualified resident graph with Duo UART0 input, deploy
# its distinct product FIT, drive one bounded Slisp session, and cold-reset only
# through the gate-only terminator after every assertion has passed.
[group('hardware')]
duo_slisp_check serial="": slisp_core_check sel4_component_graph_check
    python3 scripts/check/check-duo-slisp.py {{ if serial == "" { "" } else { "--serial " + serial } }}

# Bring-up aid, not a gate: print whatever the Duo's UART0 emits and assert
# nothing. Builds no artifacts and qualifies no board, so it answers the one
# question `duo_boot_check` cannot when the wire is silent — whether any byte
# reaches this host. Exits on its own after 10s of quiet or the timeout.
#
# just duo_serial_monitor /dev/ttyUSB0
[group('hardware')]
duo_serial_monitor serial timeout="120":
    python3 scripts/check/check-duo-boot.py --monitor --serial {{ serial }} --timeout {{ timeout }}

# P3.D: prove `duo_boot_check`'s marker chain has teeth. Mutates the observed
# board transcript committed under evidence/duo/ — deleting each
# required marker, reordering the terminal one, appending each failure marker —
# and requires every mutation to fail the checker. Touches no hardware, so it
# guards the checker rather than the board.
[group('hardware')]
duo_gate_control_check:
    python3 scripts/check/check-duo-gate-control.py

# Judges the composition that runs a Profile 0 listener link with the router role and a connector link with the client role, and
# boots it. The router listens on 127.0.0.1:7447 over the loopback backend of the network service and the client dials it. The
# judge requires the system spec, the manifest derived from it, the composition inventory row, the test-run record, the two
# components' role calls and the arm of the network plane checker, and then runs that arm under QEMU. The arm requires each
# component to open the session, the client to declare a subscription, the router to publish the sequence numbers 1 to 4, the
# client to receive them and close the session. No byte is compared with a capture, because zenoh_router_link_check does that
# on the host. The expectation is scripts/lib/zenoh_router_boot_exam.py and the marker chains in
# scripts/check/check-sel4-io-network-plane.py. The recipe is in no aggregate. It fails until the composition lands.
[group('hardware')]
zenoh_router_boot_check:
    python3 scripts/check/check-zenoh-profile0.py --slice router-boot

# Judges the composition that runs a router pair node and two clients, and boots it. The pair node listens on 127.0.0.1:7447 over the
# loopback backend of the network service and accepts two connections: the server's first and the caller's second. It opens a router-role
# link on each and moves one `add_two_ints` call of 3 and 4 from the caller to the server and the answer back. The judge requires the
# system spec, the manifest derived from it, the composition inventory row, the test-run record, the components' role calls, the
# caller's two constants and the arm of the network plane checker, and then runs that arm under QEMU. The arm requires each component to
# print its role, the pair node to forward and answer the call, the server to serve it and the caller to read the sum 7. The expectation is
# scripts/lib/zenoh_router_pair_boot_exam.py and the marker chains in scripts/check/check-sel4-io-network-plane.py. The recipe is in no
# aggregate. It fails until the composition lands.
[group('hardware')]
zenoh_router_pair_boot_check:
    python3 scripts/check/check-zenoh-profile0.py --slice router-pair-boot

# Judges the composition that runs the rmw_zenoh node and its native peer, and boots it. The judge requires the system
# spec, the manifest derived from it, the composition inventory row, the test-run record and the arm of the network plane
# checker, and then runs that arm under QEMU. The arm requires each component to publish and receive the sequence numbers
# 1 to 4 and the node to close the session once the exchange is done. The expectation is scripts/lib/zenoh_rmw_arm.py and
# the marker chains in scripts/check/check-sel4-io-network-plane.py. The recipe is in no aggregate.
[group('hardware')]
zenoh_rmw_booted_check:
    python3 scripts/check/check-zenoh-profile0.py --slice rmw-booted
