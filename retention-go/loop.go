package main

import (
	"context"
	"sort"
	"time"
)

const (
	normalInterval = 200 * time.Millisecond
	shortInterval  = 50 * time.Millisecond
	idleInterval   = 500 * time.Millisecond
)

// clockCap is rule 4: the time used for deletion decisions is never later
// than 10 minutes after the end of the newest segment.
const clockCap = 10 * 60 * 1000

func (s *Server) run(ctx context.Context) {
	delay := time.Millisecond
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay = s.sweep()
	}
}

func ruleFor(p *Policy, camera string) Rule {
	if r, ok := p.Cameras[camera]; ok {
		return r
	}
	return p.Cameras["*"]
}

// sweep applies rule 3 (age) and rule 2 (space). It holds the state lock so
// holds cannot change underneath a deletion. It returns how long to wait
// before the next pass.
func (s *Server) sweep() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.damaged || s.policy == nil {
		return normalInterval
	}
	pol := s.policy
	holds := holdsByCamera(s.holds)

	segs, err := scanSegments(s.videoDir)
	if err != nil {
		return idleInterval
	}
	clk, clockOK := readClockMs(s.clockFile)
	var latestEnd int64
	for _, sg := range segs {
		if sg.end > latestEnd {
			latestEnd = sg.end
		}
	}
	var now int64
	if clockOK {
		now = clk
		if capv := latestEnd + clockCap; now > capv {
			now = capv
		}
	}

	deleted := false

	// Rule 3: age. Never with an unreadable clock (rule 4).
	if clockOK {
		for _, sg := range segs {
			if now-sg.end > ruleFor(pol, sg.camera).Max*1000 && !overlapsHold(holds[sg.camera], sg) {
				if deleteSegment(s.videoDir, sg) {
					deleted = true
				}
			}
		}
	}

	free, ok := s.freeFn(s.videoDir)
	if !ok {
		return idleInterval
	}
	if free >= pol.Reserve {
		return normalInterval
	}

	// Rule 2: short on space. Oldest start first over all cameras, held
	// segments never eligible.
	order := make([]segment, 0, len(segs))
	for _, sg := range segs {
		if !overlapsHold(holds[sg.camera], sg) {
			order = append(order, sg)
		}
	}
	sort.Slice(order, func(i, j int) bool {
		a, b := order[i], order[j]
		if a.start != b.start {
			return a.start < b.start
		}
		if a.camera != b.camera {
			return a.camera < b.camera
		}
		return a.name < b.name
	})

	// With an unreadable clock every segment counts as inside its min, so
	// the first pass finds nothing and the second deletes anyway.
	pastMin := func(sg segment) bool {
		return clockOK && now-sg.end > ruleFor(pol, sg.camera).Min*1000
	}

	for _, sg := range order {
		if !pastMin(sg) {
			continue
		}
		if deleteSegment(s.videoDir, sg) {
			deleted = true
			free, _ = s.freeFn(s.videoDir)
			if free >= pol.Reserve {
				break
			}
		}
	}
	if free < pol.Reserve {
		for _, sg := range order {
			if pastMin(sg) {
				continue
			}
			if deleteSegment(s.videoDir, sg) {
				deleted = true
				free, _ = s.freeFn(s.videoDir)
				if free >= pol.Reserve {
					break
				}
			}
		}
	}
	if free >= pol.Reserve {
		return normalInterval
	}
	if deleted {
		return shortInterval
	}
	return idleInterval
}
