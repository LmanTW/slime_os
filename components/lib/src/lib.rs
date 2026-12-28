#![cfg_attr(not(test), no_std)]

#[cfg(feature = "component-runtime")]
pub mod block_io;
#[cfg(feature = "component-runtime")]
pub mod console_line;
pub mod data_volume;
#[cfg(feature = "component-runtime")]
pub mod fabric_boot;
#[cfg(feature = "component-runtime")]
pub mod fabric_matrix;
#[cfg(feature = "component-runtime")]
pub mod fabric_self_view;
#[cfg(feature = "component-runtime")]
pub mod fabric_visibility;
pub mod frame_store;
#[cfg(feature = "component-runtime")]
pub mod generation_composition;
pub mod hmac_drbg;
pub mod http;
pub mod link_frames;
#[cfg(feature = "component-runtime")]
pub mod network_io;
pub mod pl011;
pub mod pl011_probe;
pub mod pl011_serve;
#[cfg(feature = "component-runtime")]
pub mod private_memory_adaptive;
#[cfg(feature = "component-runtime")]
pub mod private_memory_capacity;
#[cfg(feature = "component-runtime")]
pub mod private_memory_matrix;
pub mod ros_cdr;
pub mod servo_failsafe;
#[cfg(feature = "component-runtime")]
pub mod shared_buffer_probe;
pub mod tick_clock;
pub mod uart16550;
pub mod virtio_mmio;
#[cfg(test)]
mod zenoh_best_effort;
#[cfg(test)]
mod zenoh_congestion;
#[cfg(test)]
mod zenoh_lanes;
pub mod zenoh_link;
pub mod zenoh_link_limits_v3;
#[cfg(test)]
mod zenoh_links;
pub mod zenoh_linkstate;
#[cfg(test)]
mod zenoh_liveliness;
pub mod zenoh_node;
#[cfg(test)]
mod zenoh_priorities;
pub mod zenoh_profile0;
#[cfg(test)]
mod zenoh_qos;
#[cfg(test)]
mod zenoh_queries;
#[cfg(test)]
mod zenoh_rmw;
#[cfg(test)]
mod zenoh_rmw_caller;
#[cfg(test)]
mod zenoh_rmw_data;
#[cfg(test)]
mod zenoh_rmw_data_link;
#[cfg(test)]
mod zenoh_rmw_durability;
pub mod zenoh_rmw_graph;
pub mod zenoh_rmw_link;
pub mod zenoh_rmw_router;
pub mod zenoh_rmw_router_pair;
#[cfg(test)]
mod zenoh_rmw_router_pair_tests;
#[cfg(test)]
mod zenoh_rmw_router_tests;
#[cfg(test)]
mod zenoh_rmw_service;
pub mod zenoh_rmw_shared_io;
pub mod zenoh_scouting;
#[cfg(test)]
mod zenoh_send_window;
pub mod zenoh_serial;
pub mod zenoh_serial_device;
pub mod zenoh_serial_link;
pub mod zenoh_serial_node;
pub mod zenoh_service;
#[cfg(feature = "component-runtime")]
pub mod zenoh_service_client;
#[cfg(feature = "component-runtime")]
pub mod zenoh_service_client_v2;
#[cfg(test)]
mod zenoh_service_link;
#[cfg(test)]
mod zenoh_service_ranges;
#[cfg(test)]
mod zenoh_service_receive;
#[cfg(test)]
mod zenoh_service_send;
pub mod zenoh_service_server;
pub mod zenoh_service_server_roster;
pub mod zenoh_service_server_v2;
#[cfg(test)]
mod zenoh_service_stack;
#[cfg(test)]
mod zenoh_stock;
#[cfg(test)]
mod zenoh_stored_subscription;
#[cfg(test)]
mod zenoh_subscribers;
#[cfg(test)]
mod zenoh_tokens;
#[cfg(test)]
mod zenoh_undeclare;
#[cfg(test)]
mod zenoh_wildcard;
