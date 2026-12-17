package upkisync

// syncDir does nothing on Windows: a directory cannot be opened for sync.
func syncDir(string) error { return nil }
