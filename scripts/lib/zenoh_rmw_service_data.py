"""Bytes `rmw_zenohd` wrote to a Slime-side client that declared the ROS service `/add_two_ints`, captured twice.

Provenance, one x86_64 Linux host, two runs:

* router: `rmw_zenohd` of `rmw_zenoh_cpp` 0.6.10-r1 (ROS 2 Kilted), built by nix-ros-overlay with the pins of
  `zenoh_rmw_peer`, on its default configuration, listening on `tcp/127.0.0.1:7447`. `AMENT_PREFIX_PATH` named the
  ROS environment, which the router needs to start.
* caller: `add_two_ints_client` of `demo_nodes_cpp` 0.36.6-r1, started 2 s after the server declared its service. It
  sent one request, `a = 2` and `b = 3`, and printed `Result of add_two_ints: 5` in both runs.
* server: a host script on `zenoh_wire`, not a ROS node. It wrote an INIT_SYN with `whatami` 2, an OPEN_SYN of a 10 s
  lease and initial sequence number 7 that echoes the router's cookie, and then three FRAMEs. The first declared the key
  alias of the service key and a queryable through that alias. It carried the extension `21 01` after the queryable
  and the sender mapping. The second declared the liveliness token of the node `slime_node`, and the third the token
  of its service server. The script read the first FRAME the router forwarded after that, which holds the REQUEST,
  answered it with a RESPONSE and a RESPONSE_FINAL, and closed.

The router wrote the INIT_ACK of `whatami` 0, an OPEN_ACK and the REQUEST. The INIT_SYN, the OPEN_SYN, the three
declaration FRAMEs and the answer are this side's, so they are not fixtures of the router. The ZID, the cookie, the
sequence number and the caller's attachment differ between runs.

Two facts the capture shows and two it does not. The caller's request carries a mandatory target extension of value 2,
a timeout of 600000 ms, a query body extension of 21 bytes and a 33-byte attachment, so a router forwards a request
that asks for the complete queryables only to a queryable declared with the info extension. A server that declared the
queryable without that extension was not called, and neither was one without the service-server token: in both cases
the caller printed `service not available`. The capture does not show what the first byte of the body means, and it does
not show a reply the caller refused.
"""

SERVER_ZID = bytes(range(1, 17))
SERVER_BATCH = 512
SERVER_LEASE_MS = 10_000
SERVER_INITIAL_SN = 7
SERVICE_KEY = "0/add_two_ints/example_interfaces::srv::dds_::AddTwoInts_/RIHS01_e118de6bf5eeb66a2491b5bda11202e7b68f198d6f67922cf30364858239c81a"
QUERYABLE_ID = 1
ALIAS = 1
FIRST_ARGUMENT = 2
SECOND_ARGUMENT = 3
RESULT = 5
ROUTER_LEASE_MS = 60_000

# (name, INIT_SYN the server wrote, INIT_ACK of the router, OPEN_ACK of the router, the REQUEST FRAME the router forwarded)
RUNS = (
    (
        "service-1",
        "4109f20102030405060708090a0b0c0d0e0f100a0002",
        "6109f02080c80258b474e95da74cba3e6c41d20a00023130ce5602b425fea38327cc5513c94ada13ef2807ec61360d1455bd95595df91cc85dd5275e9ad2c031b21a2cc59b1e599d",
        "623cc783e63f",
        "25c783e63f9c0101a10db40226c0cf24a301c31500000100000200000000000000030000000000000045210100000000000000a5a9df72962def1810dc1aa5d17d8049ed1955e6e99129b4e4",
    ),
    (
        "service-2",
        "4109f20102030405060708090a0b0c0d0e0f100a0002",
        "6109f04da7ff537024ac1a262e98bf2ea748530a0002313038551ef306cb58862b679f8620ea09dcd8205e592e45ad11ae9e4c4168ac9a568851f934bd55ab4334d8443a851fdccd",
        "623cf9b6a773",
        "25f9b6a7739c0101a10db40226c0cf24a301c315000001000002000000000000000300000000000000452101000000000000007b5d7e67982def18103d0c1e7844c5816b9f9305797df8fda4",
    ),
)
