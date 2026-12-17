"""Link-state OAM bodies a stock eclipse-zenoh 1.0.0 peer and router wrote while they gossiped, captured four times.

Provenance, one x86_64 Linux host, loopback only:

* wheel: `eclipse_zenoh-1.0.0-cp38-abi3-manylinux_2_17_x86_64` (SHA-256 1763912951ec...46ff, the pin of `zenoh_listener_peer`).
  Multicast scouting was off and `scouting/gossip/enabled` was true on every node. Every other key kept its default.
* topology: node A listened. A recording TCP proxy sat on each link and cut the stream into batches by their 2-byte length. Node B
  connected through its proxy, and 3 s later node C connected through another. B and C listened too, except in `nolistener`, which
  holds two peers only and a node B with `listen/endpoints` empty. C closed 5 s after it opened, and B and A closed 3 s later.
* roles: `peers` holds three peers. `routers` holds routers A and B and peer C. `mixed` holds router A and peers B and C.
* body: the ZBuf of each OAM with id 1, after its length. The OAM header, the id and the QoS extension are not part of a body.
  `BODIES` lists the bodies in the order the proxy read them: its link name, `>X` toward the connector and `X>` from it.

A node's ZID goes on the wire as the little-endian bytes of the number the peer prints, so a wire ZID is the printed ZID reversed
byte for byte. The peer drops leading zeros when it prints, so `NODES` pads each printed ZID to 32 digits. A role is the byte
`whatami` of a record: 1 router, 2 peer, 4 client. It is not the number a HELLO carries.

What this does not cover: a client, a ZID shorter than 16 bytes, a body that carries a link of a node that has left, a node that
sends a second link-state after its first, and any peer other than eclipse-zenoh 1.0.0.
"""

# scenario: ((printed ZID padded to 32 digits, role byte) for node A, B, C)
NODES = {
    "peers": (
        ("a54df1615a232f5aac2d993f98862bbb", 2),
        ("de09188933fd3143777a5e087a4df874", 2),
        ("b446c4524164372c3dd828e1ff9b67dd", 2),
    ),
    "routers": (
        ("71ef7b4a0a2d7088bd98ce47140505ee", 1),
        ("602ffc82210945a19fc8cf1267f35e84", 1),
        ("02db54b0a642e477bd72bf68f71bb61f", 2),
    ),
    "mixed": (
        ("3d56cc1c79fb3b423ad6a07a80448c0d", 1),
        ("4bfd9e9e786af529e80db0b335cb97dc", 2),
        ("5f0f6ce13f5e4e1eb1a9bd8ced904a48", 2),
    ),
    "nolistener": (
        ("c3cbc501b2964dd1ba8e9807fe1d4281", 2),
        ("b21dfb4c9b1f7906ff9f6303f9b2eb9f", 2),
    ),
}

# (scenario, link name, body as hex)
BODIES = (
    ("peers", ">B", "0207000210bb2b86983f992dac5a2f235a61f14da50201137463702f3132372e302e302e313a3137373030000301001074f84d7a085e7a774331fd33891809de0200"),
    ("peers", "B>", "020700021074f84d7a085e7a774331fd33891809de0201137463702f3132372e302e302e313a31373731310003010010bb2b86983f992dac5a2f235a61f14da50200"),
    ("peers", ">C", "0307000310bb2b86983f992dac5a2f235a61f14da50201137463702f3132372e302e302e313a3137373030000701021074f84d7a085e7a774331fd33891809de0201137463702f3132372e302e302e313a31373731310003020010dd679bffe128d83d2c37644152c446b40200"),
    ("peers", "C>", "0207000210dd679bffe128d83d2c37644152c446b40201137463702f3132372e302e302e313a31373731320003010010bb2b86983f992dac5a2f235a61f14da50200"),
    ("peers", ">B", "0107020210dd679bffe128d83d2c37644152c446b40201137463702f3132372e302e302e313a313737313200"),
    ("routers", ">B", "0207000210ee05051447ce98bd88702d0a4a7bef710101137463702f3132372e302e302e313a3137373230010103010010845ef36712cfc89fa145092182fc2f600100"),
    ("routers", "B>", "0207000210845ef36712cfc89fa145092182fc2f600101137463702f3132372e302e302e313a3137373331010103010010ee05051447ce98bd88702d0a4a7bef710100"),
    ("routers", ">B", "0107010210845ef36712cfc89fa145092182fc2f600101137463702f3132372e302e302e313a31373733310100"),
    ("routers", "B>", "0107010210ee05051447ce98bd88702d0a4a7bef710101137463702f3132372e302e302e313a31373732300100"),
    ("routers", ">C", "0207000210ee05051447ce98bd88702d0a4a7bef710101137463702f3132372e302e302e313a313737323000030100101fb61bf768bf72bd77e442a6b054db020200"),
    ("routers", "C>", "02070002101fb61bf768bf72bd77e442a6b054db020201137463702f3132372e302e302e313a3137373332010103010010ee05051447ce98bd88702d0a4a7bef710100"),
    ("mixed", ">B", "02070002100d8c44807aa0d63a423bfb791ccc563d0101137463702f3132372e302e302e313a31373734300003010010dc97cb35b3b00de829f56a789e9efd4b0200"),
    ("mixed", "B>", "0207000210dc97cb35b3b00de829f56a789e9efd4b0201137463702f3132372e302e302e313a31373735310101030100100d8c44807aa0d63a423bfb791ccc563d0100"),
    ("mixed", ">C", "03070003100d8c44807aa0d63a423bfb791ccc563d0101137463702f3132372e302e302e313a31373734300007010210dc97cb35b3b00de829f56a789e9efd4b0201137463702f3132372e302e302e313a31373735310003020010484a90ed8cbda9b11e4e5e3fe16c0f5f0200"),
    ("mixed", "C>", "0207000210484a90ed8cbda9b11e4e5e3fe16c0f5f0201137463702f3132372e302e302e313a31373735320101030100100d8c44807aa0d63a423bfb791ccc563d0100"),
    ("mixed", ">B", "0107020210484a90ed8cbda9b11e4e5e3fe16c0f5f0201137463702f3132372e302e302e313a313737353200"),
    ("mixed", "B>", "0203020210484a90ed8cbda9b11e4e5e3fe16c0f5f02000600030201137463702f3132372e302e302e313a3137373531020102"),
    ("mixed", "C>", "0203020210dc97cb35b3b00de829f56a789e9efd4b02000600030201137463702f3132372e302e302e313a3137373532020102"),
    ("mixed", "B>", "010600030201137463702f3132372e302e302e313a31373735310101"),
    ("nolistener", ">B", "020700021081421dfe07988ebad14d96b201c5cbc30201137463702f3132372e302e302e313a313738303000030100109febb2f903639fff06791f9b4cfb1db20200"),
    ("nolistener", "B>", "02070002109febb2f903639fff06791f9b4cfb1db20200000301001081421dfe07988ebad14d96b201c5cbc30200"),
)


def rows() -> str:
    """The captures as the Rust test reads them from `ZENOH_LINKSTATE_CAPTURES`, one row to a line."""
    out = []
    for scenario, nodes in NODES.items():
        out += [f"node {scenario} {index} {printed} {role}" for index, (printed, role) in enumerate(nodes)]
    seen: dict[str, int] = {}
    for scenario, link, data in BODIES:
        index = seen.get(scenario, 0)
        seen[scenario] = index + 1
        out.append(f"body {scenario} {index} {link} {data}")
    return "\n".join(out)
