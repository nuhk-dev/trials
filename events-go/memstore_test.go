package main

import (
	"context"
	"sort"
	"sync"
)

// memStore mirrors the Postgres store's semantics for handler tests.
type memStore struct {
	mu     sync.Mutex
	users  map[string]string            // id -> role
	grants map[string]map[string]string // user -> camera -> level
	events map[string]Event
	idem   map[string]map[string]struct{ hash, eid string } // user -> key
}

func newMemStore() *memStore {
	return &memStore{
		users:  map[string]string{},
		grants: map[string]map[string]string{},
		events: map[string]Event{},
		idem:   map[string]map[string]struct{ hash, eid string }{},
	}
}

func (m *memStore) Migrate(context.Context) error          { return nil }
func (m *memStore) PurgeExpiredKeys(context.Context) error { return nil }

func (m *memStore) SeedAdmin(_ context.Context, admin string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.users) == 0 {
		m.users[admin] = "admin"
	}
	return nil
}

func (m *memStore) GetAccess(_ context.Context, id string) (*Access, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	role, ok := m.users[id]
	if !ok {
		return nil, nil
	}
	acc := &Access{ID: id, Role: role}
	for cam, lvl := range m.grants[id] {
		acc.Grants = append(acc.Grants, Grant{Camera: cam, Level: lvl})
	}
	sort.Slice(acc.Grants, func(i, j int) bool { return acc.Grants[i].Camera < acc.Grants[j].Camera })
	return acc, nil
}

func (m *memStore) adminCountLocked() int {
	n := 0
	for _, r := range m.users {
		if r == "admin" {
			n++
		}
	}
	return n
}

func (m *memStore) hasManageLocked(user string) bool {
	for _, lvl := range m.grants[user] {
		if lvl == "manage" {
			return true
		}
	}
	return false
}

func (m *memStore) PutUser(_ context.Context, id, role string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, exists := m.users[id]
	if exists && cur == "admin" && role != "admin" && m.adminCountLocked() <= 1 {
		return ErrLastAdmin
	}
	if role == "device" && exists && m.hasManageLocked(id) {
		return ErrRoleDevice
	}
	m.users[id] = role
	return nil
}

func (m *memStore) DeleteUser(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	role, ok := m.users[id]
	if !ok {
		return ErrNotFound
	}
	if role == "admin" && m.adminCountLocked() <= 1 {
		return ErrLastAdmin
	}
	delete(m.users, id)
	delete(m.grants, id)
	delete(m.idem, id)
	return nil
}

func (m *memStore) PutGrant(_ context.Context, user, camera, level string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	role, ok := m.users[user]
	if !ok {
		return ErrUserNotFound
	}
	if role == "device" && level == "manage" {
		return ErrGrantDevice
	}
	if m.grants[user] == nil {
		m.grants[user] = map[string]string{}
	}
	m.grants[user][camera] = level
	return nil
}

func (m *memStore) DeleteGrant(_ context.Context, user, camera string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.grants[user][camera]; !ok {
		return ErrNotFound
	}
	delete(m.grants[user], camera)
	return nil
}

func copyEvent(ev Event) Event {
	out := ev
	out.Labels = append([]string{}, ev.Labels...)
	return out
}

func (m *memStore) CreateEvent(_ context.Context, user string, ev *Event, key, hash string) (*Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if key != "" {
		if e, ok := m.idem[user][key]; ok {
			if e.hash != hash {
				return nil, ErrIdemConflict
			}
			saved := m.events[e.eid]
			return &saved, nil
		}
		if m.idem[user] == nil {
			m.idem[user] = map[string]struct{ hash, eid string }{}
		}
		m.idem[user][key] = struct{ hash, eid string }{hash, ev.ID}
	}
	m.events[ev.ID] = copyEvent(*ev)
	out := copyEvent(*ev)
	return &out, nil
}

func (m *memStore) GetEvent(_ context.Context, id string) (*Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ev, ok := m.events[id]
	if !ok {
		return nil, ErrNotFound
	}
	out := copyEvent(ev)
	return &out, nil
}

func (m *memStore) PatchEvent(_ context.Context, id, note string, version int) (*Event, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ev, ok := m.events[id]
	if !ok {
		return nil, ErrNotFound
	}
	if ev.Version != version {
		return nil, ErrVersion
	}
	ev.Note = note
	ev.Version++
	m.events[id] = ev
	out := copyEvent(ev)
	return &out, nil
}

func (m *memStore) DeleteEvent(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.events[id]; !ok {
		return ErrNotFound
	}
	delete(m.events, id)
	return nil
}

func (m *memStore) ListEvents(_ context.Context, f ListFilter) ([]Event, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	allowed := func(ev Event) bool {
		if !(f.All || contains(f.Cams, ev.Camera)) {
			return false
		}
		if f.Camera != "" && ev.Camera != f.Camera {
			return false
		}
		if f.Kind != "" && ev.Kind != f.Kind {
			return false
		}
		if f.HasFrom && ev.At < f.From {
			return false
		}
		if f.HasTo && ev.At >= f.To {
			return false
		}
		if f.HasAfter && !(ev.At < f.AfterAt || (ev.At == f.AfterAt && ev.ID < f.AfterID)) {
			return false
		}
		return true
	}
	var list []Event
	for _, ev := range m.events {
		if allowed(ev) {
			list = append(list, copyEvent(ev))
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].At != list[j].At {
			return list[i].At > list[j].At
		}
		return list[i].ID < list[j].ID
	})
	next := ""
	if len(list) > f.Limit {
		last := list[f.Limit-1]
		next = encodeCursor(last.At, last.ID)
		list = list[:f.Limit]
	}
	if list == nil {
		list = []Event{}
	}
	return list, next, nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
