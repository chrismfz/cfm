package main

import "os"

// stateDirMode is /var/lib/cfm's mode: only root lists it, everyone may pass
// through, so the edge workers (cfm user) reach the subdirectories their own
// modes let them into. The unit's StateDirectoryMode= must be the same:
// systemd sets that mode before every start of the daemon, and a stricter one
// shuts the edge out until runDaemon sets this one (virgo, 2026-12-26: a
// worker got "Permission denied" on dump.json during an upgrade).
const stateDirMode os.FileMode = 0o701
