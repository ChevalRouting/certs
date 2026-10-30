package certs

import (
	"sync"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

const journalSize = 200

type LogEntry struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"`
	Domain  string    `json:"domain,omitempty"`
	Message string    `json:"message"`
}

type journal struct {
	mu      sync.Mutex
	entries []LogEntry
}

func (j *journal) info(domain, message string) { j.add(zerolog.InfoLevel, domain, message) }

func (j *journal) error(domain, message string) { j.add(zerolog.ErrorLevel, domain, message) }

func (j *journal) add(level zerolog.Level, domain, message string) {
	event := log.WithLevel(level)
	if domain != "" {
		event = event.Str("domain", domain)
	}

	event.Msg("acme: " + message)
	j.mu.Lock()
	defer j.mu.Unlock()
	j.entries = append(j.entries, LogEntry{Time: time.Now(), Level: level.String(), Domain: domain, Message: message})
	if len(j.entries) > journalSize {
		j.entries = j.entries[len(j.entries)-journalSize:]
	}
}

func (j *journal) list() []LogEntry {
	j.mu.Lock()
	defer j.mu.Unlock()
	return append([]LogEntry{}, j.entries...)
}
