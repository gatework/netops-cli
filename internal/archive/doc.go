// Package archive implements the CLI-specific v3 TFTP archive transaction.
// Device transfer is injected; file, lock and durable-write mechanisms come
// from netops. Acknowledgment removes staging only, never the server archive.
package archive
