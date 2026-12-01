package equipment

import "sync"

// scopeLocks serializes the check-then-write sequences that keep names and DMX
// ranges unique in a project module. CouchDB has no unique constraint across
// documents. The locks live in this process: running several API instances
// would require a shared lock.
type scopeLocks struct {
	locks sync.Map
}

// acquire blocks until the scope is free and returns the function releasing it.
func (l *scopeLocks) acquire(projectID, module string) func() {
	value, _ := l.locks.LoadOrStore(projectID+"/"+module, new(sync.Mutex))
	mutex := value.(*sync.Mutex)
	mutex.Lock()
	return mutex.Unlock
}
