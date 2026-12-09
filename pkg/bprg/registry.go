package bprg

import (
	"errors"
	"sync"
)

// ErrRegistryFull is returned when GetOrCreate would exceed the key bound.
var ErrRegistryFull = errors.New("bprg: registry cardinality limit reached")

const registryShards = 16

type regEntry struct {
	cfg    Config
	handle *GovernorHandle
}

type regShard struct {
	mu sync.RWMutex
	m  map[string]regEntry
}

// PartitionedRegistry maps stable route keys to governor handles. Handles are
// reused across reloads while their Config is unchanged, so learned survival
// statistics survive endpoint churn and unrelated route edits. BinTables are
// shared between all handles with equal table-relevant config.
type PartitionedRegistry struct {
	maxKeys int
	shards  [registryShards]regShard

	tmu    sync.Mutex
	tables map[tableKey]*BinTables
	count  int
}

// NewPartitionedRegistry creates a registry holding at most maxKeys handles
// (maxKeys <= 0 means unbounded).
func NewPartitionedRegistry(maxKeys int) *PartitionedRegistry {
	r := &PartitionedRegistry{maxKeys: maxKeys, tables: map[tableKey]*BinTables{}}
	for i := range r.shards {
		r.shards[i].m = map[string]regEntry{}
	}
	return r
}

func (r *PartitionedRegistry) shard(key string) *regShard {
	return &r.shards[fnv1a(key)%registryShards]
}

// TablesFor returns shared tables for cfg, building them once.
func (r *PartitionedRegistry) TablesFor(cfg Config) *BinTables {
	k := cfg.tableKey()
	r.tmu.Lock()
	defer r.tmu.Unlock()
	if t, ok := r.tables[k]; ok {
		return t
	}
	t := NewBinTables(cfg)
	r.tables[k] = t
	return t
}

// Get returns the handle for key, if present.
func (r *PartitionedRegistry) Get(key string) (*GovernorHandle, bool) {
	s := r.shard(key)
	s.mu.RLock()
	e, ok := s.m[key]
	s.mu.RUnlock()
	return e.handle, ok
}

// GetOrCreate returns the existing handle for key when its Config equals
// cfg, otherwise builds (and stores) a fresh handle with cfg.
func (r *PartitionedRegistry) GetOrCreate(key string, cfg Config) (*GovernorHandle, error) {
	s := r.shard(key)
	s.mu.RLock()
	e, ok := s.m[key]
	s.mu.RUnlock()
	if ok && e.cfg == cfg {
		return e.handle, nil
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	tables := r.TablesFor(cfg)

	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.m[key]; ok && e.cfg == cfg {
		return e.handle, nil
	}
	_, existed := s.m[key]
	if !existed {
		r.tmu.Lock()
		if r.maxKeys > 0 && r.count >= r.maxKeys {
			r.tmu.Unlock()
			return nil, ErrRegistryFull
		}
		r.count++
		r.tmu.Unlock()
	}
	h, err := NewGovernorHandle(cfg, tables, fnv1a(key))
	if err != nil {
		if !existed {
			r.tmu.Lock()
			r.count--
			r.tmu.Unlock()
		}
		return nil, err
	}
	s.m[key] = regEntry{cfg: cfg, handle: h}
	return h, nil
}

// Retain evicts every key not present in keep. Call it after an atomic
// router swap so deleted routes release their state.
func (r *PartitionedRegistry) Retain(keep map[string]struct{}) int {
	evicted := 0
	for i := range r.shards {
		s := &r.shards[i]
		s.mu.Lock()
		for k := range s.m {
			if _, ok := keep[k]; !ok {
				delete(s.m, k)
				evicted++
			}
		}
		s.mu.Unlock()
	}
	r.tmu.Lock()
	r.count -= evicted
	r.tmu.Unlock()
	return evicted
}

// MaxKeys returns the cardinality bound (<= 0: unbounded).
func (r *PartitionedRegistry) MaxKeys() int { return r.maxKeys }

// Len returns the number of registered handles.
func (r *PartitionedRegistry) Len() int {
	r.tmu.Lock()
	defer r.tmu.Unlock()
	return r.count
}

// Range calls fn for every (key, handle) pair until fn returns false.
func (r *PartitionedRegistry) Range(fn func(key string, h *GovernorHandle) bool) {
	for i := range r.shards {
		s := &r.shards[i]
		s.mu.RLock()
		items := make([]regEntry, 0, len(s.m))
		keys := make([]string, 0, len(s.m))
		for k, e := range s.m {
			keys = append(keys, k)
			items = append(items, e)
		}
		s.mu.RUnlock()
		for j := range keys {
			if !fn(keys[j], items[j].handle) {
				return
			}
		}
	}
}

// fnv1a is the 64-bit FNV-1a hash (deterministic shard and seed selection).
func fnv1a(s string) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}
