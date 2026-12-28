package server

import (
	"context"
	"time"
)

// Sweep reaps sessions whose grant TTL has expired or whose idle window
// elapsed without an authenticated RPC. Sessions are removed from the table
// synchronously (so revoked tokens fail their very next RPC) and their
// containers/exec streams are torn down in the background. Returns how many
// sessions were reaped.
func (s *Service) Sweep() int {
	now := s.now()
	type victim struct {
		id    string
		entry *activeSession
	}
	var victims []victim

	s.mu.Lock()
	for id, entry := range s.sessions {
		expired := !now.Before(entry.expiresAt) ||
			(s.idleTimeout > 0 && now.Sub(entry.lastActive) >= s.idleTimeout)
		if expired {
			delete(s.sessions, id)
			victims = append(victims, victim{id: id, entry: entry})
		}
	}
	s.mu.Unlock()

	for _, v := range victims {
		s.execs.cancelSession(v.id)
		s.auditEvent(context.Background(), "Sweep", v.entry, "", "", -1, "ok", "reaped expired or idle session")
		go destroyDetached(v.entry.session)
	}
	return len(victims)
}

// StartSweeper starts a background ticker that calls Sweep every interval
// until ctx is cancelled. Interval <= 0 defaults to one minute. NewService
// does not start a goroutine automatically so short-lived callers and tests
// control lifecycle explicitly.
func (s *Service) StartSweeper(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.Sweep()
			}
		}
	}()
}

// ActiveSessions reports how many sessions are currently held in the table
// (diagnostics and doctor tests).
func (s *Service) ActiveSessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}
