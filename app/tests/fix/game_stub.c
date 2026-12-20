int JNI_OnLoad(void* vm, void* r) { (void)vm; (void)r; return 0x10006; }
int game_pad(int x) { int s = 0; for (int i = 0; i < 4000; i++) s += x * i; return s; }
