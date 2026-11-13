package model

import "time"

// Event is the wire format shared with the ingestion API. Empty enrichment fields
// are omitted because a process can exit before /proc is read.
type Event struct {
	ID               string    `json:"id"`
	EndpointID       string    `json:"endpoint_id"`
	Timestamp        time.Time `json:"timestamp"`
	Type             string    `json:"event_type"`
	Source           string    `json:"collection_source"`
	BootID           string    `json:"boot_id,omitempty"`
	PID              uint32    `json:"pid"`
	PPID             *uint32   `json:"ppid,omitempty"`
	StartTicks       *uint64   `json:"process_start_ticks,omitempty"`
	ParentStartTicks *uint64   `json:"parent_start_ticks,omitempty"`
	UID              *uint32   `json:"uid,omitempty"`
	GID              *uint32   `json:"gid,omitempty"`
	Executable       string    `json:"executable,omitempty"`
	CommandLine      []string  `json:"command_line,omitempty"`
	Name             string    `json:"process_name,omitempty"`
	ParentExecutable string    `json:"parent_executable,omitempty"`
	ExitCode         *uint32   `json:"exit_code,omitempty"`
}
