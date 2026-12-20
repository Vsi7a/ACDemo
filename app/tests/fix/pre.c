int access(const char* p, int m) { (void)p; (void)m; return -1; }  /* LD_PRELOAD interposer */
