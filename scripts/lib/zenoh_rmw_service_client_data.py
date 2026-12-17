"""Bytes `rmw_zenohd` wrote to a Slime-side caller of the ROS service `/add_two_ints`, captured three times.

Provenance, one x86_64 Linux host, three runs:

* router: `rmw_zenohd` of `rmw_zenoh_cpp` 0.6.10-r1 (ROS 2 Kilted), built by nix-ros-overlay with the pins of
  `zenoh_rmw_peer`, on its default configuration, listening on `tcp/127.0.0.1:7447`.
* server: `add_two_ints_server` of `demo_nodes_cpp` 0.36.6-r1, a stock ROS node, in client mode through the router with
  multicast and gossip off. It logged `Incoming request` once in each run.
* caller: a host script on `zenoh_wire`, not a ROS node. It wrote an INIT_SYN with `whatami` 2, an OPEN_SYN of a 10 s
  lease and initial sequence number 7 that echoes the router's cookie, the liveliness tokens of the node `slime_node` and
  of its service client, and then one FRAME with a REQUEST for the service key, `a = 2` and `b = 3`. It read the first
  FRAME the router forwarded after that and closed.

The router wrote the INIT_ACK of `whatami` 0, an OPEN_ACK and the reply FRAME. The INIT_SYN, the OPEN_SYN, the two token
FRAMEs and the REQUEST are this side's, so they are not fixtures of the router. They are recorded because the stock server
accepted them. The ZID, the cookie, the sequence numbers and the responder's id differ between runs.

The first two runs call with request id 1 and attachment sequence number 1. The third calls with request id 7 and
sequence number 41, so a reply that repeats a constant is told from one that repeats the request. In all three the reply
repeats the request's id and the attachment's sequence number, and the payload is the CDR of the sum, 5.

A fourth run, with the caller declaring no token, got the same reply. The router did not need the caller's tokens to route
the call. That run is not a fixture, and the capture does not show whether `ros2 service list` or `ros2 node list` would
list the caller without them.

The capture does not show what the first byte of the request body means, a reply the stock server sent after a request it
refused, or a call that timed out.
"""

CALLER_ZID = bytes(range(1, 17))
CALLER_BATCH = 512
CALLER_LEASE_MS = 10_000
CALLER_INITIAL_SN = 7
SERVICE_KEY = "0/add_two_ints/example_interfaces::srv::dds_::AddTwoInts_/RIHS01_e118de6bf5eeb66a2491b5bda11202e7b68f198d6f67922cf30364858239c81a"
FIRST_ARGUMENT = 2
SECOND_ARGUMENT = 3
RESULT = 5
TIMEOUT_MS = 600_000
ROUTER_LEASE_MS = 60_000

# (name, INIT_SYN the caller wrote, INIT_ACK of the router, OPEN_ACK of the router, the REQUEST FRAME the caller wrote,
#  the reply FRAME the router forwarded)
RUNS = (
    (
        "client-1",
        "4109f20102030405060708090a0b0c0d0e0f100a0002",
        "6109f084643209a7a95ce2fc830afeef21b9a50a000231300c466b182ddaba536392e54831f2794419df65e0ee5bed03ed6ef885475dff89d75c53e071df44af92a525e1e45f40ea",
        "623c8edac015",
        "2509fc01008101302f6164645f74776f5f696e74732f6578616d706c655f696e74657266616365733a3a7372763a3a6464735f3a3a41646454776f496e74735f2f5249485330315f65313138646536626635656562363661323439316235626461313132303265376236386631393864366636373932326366333033363438353832333963383161a10db40226c0cf24a301c31500000100000200000000000000030000000000000045210100000000000000a5a9df72962def1810dc1aa5d17d8049ed1955e6e99129b4e4",
        "258edac015fb01008101302f6164645f74776f5f696e74732f6578616d706c655f696e74657266616365733a3a7372763a3a6464735f3a3a41646454776f496e74735f2f5249485330315f65313138646536626635656562363661323439316235626461313132303265376236386631393864366636373932326366333033363438353832333963383161a10d4312f027b8aac1374281f4c5f9365b6695420d1e048143210100000000000000b7e0a8abe13aef1810dc1aa5d17d8049ed1955e6e99129b4e40c0001000005000000000000009a01210d",
    ),
    (
        "client-2",
        "4109f20102030405060708090a0b0c0d0e0f100a0002",
        "6109f0aefc49712da60fce223bb3a964d2d87d0a0002313064f3a309cb676565c00f2e906592d54d6f18d86d8025ac8e98b6ef965f1f0a1a309cf325d0e7a61ce07931a994471f68",
        "623cece1b219",
        "2509fc01008101302f6164645f74776f5f696e74732f6578616d706c655f696e74657266616365733a3a7372763a3a6464735f3a3a41646454776f496e74735f2f5249485330315f65313138646536626635656562363661323439316235626461313132303265376236386631393864366636373932326366333033363438353832333963383161a10db40226c0cf24a301c31500000100000200000000000000030000000000000045210100000000000000a5a9df72962def1810dc1aa5d17d8049ed1955e6e99129b4e4",
        "25ece1b219fb01008101302f6164645f74776f5f696e74732f6578616d706c655f696e74657266616365733a3a7372763a3a6464735f3a3a41646454776f496e74735f2f5249485330315f65313138646536626635656562363661323439316235626461313132303265376236386631393864366636373932326366333033363438353832333963383161a10d4312f09271c6b411968caf6cf351c479e4dc041e048143210100000000000000d0dbab7de43aef1810dc1aa5d17d8049ed1955e6e99129b4e40c0001000005000000000000009a01210d",
    ),
    (
        "client-3",
        "4109f20102030405060708090a0b0c0d0e0f100a0002",
        "6109f0da86ea74bd558a6bcacf5faba79a3dd60a00023130018b356974db4cd9f0571d27bdacf3d647b4fe05c26b44b1b0f39f307934aa9bca5061ff01d53a9e29ae10756b8c78e3",
        "623cb5b3af4b",
        "2509fc07008101302f6164645f74776f5f696e74732f6578616d706c655f696e74657266616365733a3a7372763a3a6464735f3a3a41646454776f496e74735f2f5249485330315f65313138646536626635656562363661323439316235626461313132303265376236386631393864366636373932326366333033363438353832333963383161a10db40226c0cf24a301c31500000100000200000000000000030000000000000045212900000000000000a5a9df72962def1810dc1aa5d17d8049ed1955e6e99129b4e4",
        "25b5b3af4bfb07008101302f6164645f74776f5f696e74732f6578616d706c655f696e74657266616365733a3a7372763a3a6464735f3a3a41646454776f496e74735f2f5249485330315f65313138646536626635656562363661323439316235626461313132303265376236386631393864366636373932326366333033363438353832333963383161a10d4312f013aa1002a7e63078e12e0493a8ac42191e048143212900000000000000878dd424363bef1810dc1aa5d17d8049ed1955e6e99129b4e40c0001000005000000000000009a07210d",
    ),
)
