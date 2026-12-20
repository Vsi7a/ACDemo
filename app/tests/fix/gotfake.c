#include <stdio.h>
FILE* fake_fopen(const char* a, const char* b) { (void)a; (void)b; return 0; }
