// Package pkt parses and constructs Ethernet frames and IP packets. It also
// implements address translation, path MTU handling, neighbor discovery,
// broadcast rate limiting and a DHCPv4 client for frame streams.
//
// [ParseFrame] returns a decoded header. Pass it together with the same
// bytes to the functions that take both.
package pkt
