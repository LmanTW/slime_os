"""Bytes `rmw_zenohd` forwarded to, and a stock publisher wrote for, a late subscriber's history query, captured once.

Provenance: one x86_64 Linux host, one run.

* router: `rmw_zenohd` of `rmw_zenoh_cpp` 0.6.10-r1 (ROS 2 Kilted), built by nix-ros-overlay, on its default configuration,
  listening on `tcp/127.0.0.1:7447`.
* publisher: `ros2 topic pub` of the same release on `/durable`, `std_msgs/msg/String`, `transient_local`, depth 3, with
  data `hello`, in client mode through the router with multicast off. It had published before the subscriber started.
* subscriber: `ros2 topic echo --qos-durability transient_local` on the same topic, started after the publisher, in client
  mode through the router. It printed `data: hello`.

The stock publisher offered the QoS extension in its INIT_SYN. The router's INIT_ACK to it carried an extension after the
cookie, which a Slime client never receives. The INIT_ACK below is the router's to a client that offers none. It is copied
from the first run of `zenoh_rmw_service_data`, and its cookie and ZID are not the capture's. The OPEN_ACK is the
capture's, because its sequence number must be the one of the first REQUEST.

The flows are the TCP streams of one `tcpdump` capture of the loopback interface. The router wrote the OPEN_ACK and the two REQUEST FRAMEs to the publisher. The publisher wrote the declarations, the
reply FRAMEs and the last FRAME in answer. The ZIDs, the cookie, the timestamps and the sequence numbers differ between runs.

The first REQUEST is on the key `<topic>/@adv/**`, written as the topic's alias and a suffix. The second is on the
publisher's own queryable, `<topic>/@adv/pub/<zid>/<entity>/_`, written as the alias the publisher declared for it. Each has
the network QoS extension, the target extension with value 1 and a timeout extension of nine bytes of `0xff`. Its query body
has consolidation `None` and the parameters `_max=3;_anyke`. The first FRAME answers the first request with three
RESPONSE messages and a RESPONSE_FINAL, and the second answers the second request with three RESPONSE messages. The last FRAME holds the
second RESPONSE_FINAL. Each RESPONSE names the topic key in full, and its put carries a timestamp, a source-info extension
and a 33-byte attachment. The attachments' sequence numbers are 7, 8 and 9, and the payload is the CDR of `hello`.

The capture does not show a cache of depth 1, keep-all history or a cache shorter than `_max`. It does not show a queryable
that refuses a parameter other than `_max`.
"""

TOPIC_KEY = "0/durable/std_msgs::msg::dds_::String_/RIHS01_df668c740482bbd48fb39d76a70dfd4bd59db1288021743503259e948f6b1a18"
DEPTH = 3
PAYLOAD = bytes.fromhex("000100000600000068656c6c6f00")

# The router's INIT_ACK to a client with no QoS offer, copied from the first run of `zenoh_rmw_service_data`, and the
# router's OPEN_ACK to the publisher, whose sequence number is the one of the first REQUEST.
INIT_ACK = "6109f02080c80258b474e95da74cba3e6c41d20a00023130ce5602b425fea38327cc5513c94ada13ef2807ec61360d1455bd95595df91cc85dd5275e9ad2c031b21a2cc59b1e599d"
OPEN_ACK = "623cd8f8cb6e"

# The two FRAMEs in which the publisher declared the topic key as alias 15, then the history key as alias 16 with its queryable
# and a token on it. The exam compares the declarations it writes with these.
DECLARES = (
    "a5fcae943a31009e2108200f006e302f64757261626c652f7374645f6d7367733a3a6d73673a3a6464735f3a3a537472696e675f2f5249485330315f64663636386337343034383262626434386662333964373661373064666434626435396462313238383032313734333530333235396539343866366231613138f90f530f2108",
    "a5fdae943a31009e21082010009c01302f64757261626c652f7374645f6d7367733a3a6d73673a3a6464735f3a3a537472696e675f2f5249485330315f646636363863373430343832626264343866623339643736613730646664346264353964623132383830323137343335303332353965393438663662316131382f406164762f7075622f376561653537363239363933383462646339313062366539613532616535312f32312f5f9e21084410109e2108461110",
)

# The two REQUEST FRAMEs the router forwarded to the publisher: on `<topic>/@adv/**`, then on the publisher's queryable key.
REQUESTS = (
    "25d8f8cb6ebc010f082f406164762f2a2aa10db40126ffffffffffffffffff63010d5f6d61783d333b5f616e796b65",
    "25d9f8cb6e9c0210a10db40126ffffffffffffffffff63010d5f6d61783d333b5f616e796b65",
)

# The FRAMEs the publisher wrote in answer, in order.
REPLIES = (
    "25f0ae943afb01006e302f64757261626c652f7374645f6d7367733a3a6d73673a3a6464735f3a3a537472696e675f2f5249485330315f64663636386337343034383262626434386662333964373661373064666434626435396462313238383032313734333530333235396539343866366231613138a10d4312f051ae529a6e0b91dc4b38692976e5ea071604a19094f1f283dadd916b1051ae529a6e0b91dc4b38692976e5ea07c113f051ae529a6e0b91dc4b38692976e5ea07150643210700000000000000e705657341f4f118101fbe4373b3c3a143f86ba4cbb3235f140e000100000600000068656c6c6f00fb01006e302f64757261626c652f7374645f6d7367733a3a6d73673a3a6464735f3a3a537472696e675f2f5249485330315f64663636386337343034383262626434386662333964373661373064666434626435396462313238383032313734333530333235396539343866366231613138a10d4312f051ae529a6e0b91dc4b38692976e5ea071604a1f094e4f293dadd916b1051ae529a6e0b91dc4b38692976e5ea07c113f051ae529a6e0b91dc4b38692976e5ea07150743210800000000000000290bffae41f4f118101fbe4373b3c3a143f86ba4cbb3235f140e000100000600000068656c6c6f00fb01006e302f64757261626c652f7374645f6d7367733a3a6d73673a3a6464735f3a3a537472696e675f2f5249485330315f64663636386337343034383262626434386662333964373661373064666434626435396462313238383032313734333530333235396539343866366231613138a10d4312f051ae529a6e0b91dc4b38692976e5ea071604a1e0d9fcf2a3dadd916b1051ae529a6e0b91dc4b38692976e5ea07c113f051ae529a6e0b91dc4b38692976e5ea07150843210900000000000000cb3f9bea41f4f118101fbe4373b3c3a143f86ba4cbb3235f140e000100000600000068656c6c6f009a01210d",
    "25f1ae943afb02006e302f64757261626c652f7374645f6d7367733a3a6d73673a3a6464735f3a3a537472696e675f2f5249485330315f64663636386337343034383262626434386662333964373661373064666434626435396462313238383032313734333530333235396539343866366231613138a10d4312f051ae529a6e0b91dc4b38692976e5ea071604a19094f1f283dadd916b1051ae529a6e0b91dc4b38692976e5ea07c113f051ae529a6e0b91dc4b38692976e5ea07150643210700000000000000e705657341f4f118101fbe4373b3c3a143f86ba4cbb3235f140e000100000600000068656c6c6f00fb02006e302f64757261626c652f7374645f6d7367733a3a6d73673a3a6464735f3a3a537472696e675f2f5249485330315f64663636386337343034383262626434386662333964373661373064666434626435396462313238383032313734333530333235396539343866366231613138a10d4312f051ae529a6e0b91dc4b38692976e5ea071604a1f094e4f293dadd916b1051ae529a6e0b91dc4b38692976e5ea07c113f051ae529a6e0b91dc4b38692976e5ea07150743210800000000000000290bffae41f4f118101fbe4373b3c3a143f86ba4cbb3235f140e000100000600000068656c6c6f00fb02006e302f64757261626c652f7374645f6d7367733a3a6d73673a3a6464735f3a3a537472696e675f2f5249485330315f64663636386337343034383262626434386662333964373661373064666434626435396462313238383032313734333530333235396539343866366231613138a10d4312f051ae529a6e0b91dc4b38692976e5ea071604a1e0d9fcf2a3dadd916b1051ae529a6e0b91dc4b38692976e5ea07c113f051ae529a6e0b91dc4b38692976e5ea07150843210900000000000000cb3f9bea41f4f118101fbe4373b3c3a143f86ba4cbb3235f140e000100000600000068656c6c6f00",
    "25f2ae943a9a02210d",
)
