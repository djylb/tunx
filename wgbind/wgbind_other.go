//go:build !linux || android

package wgbind

const defaultBatchSize = 1

func newSocket(s packetSocket) socket { return s }
