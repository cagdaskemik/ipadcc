// Plays SpringBoard, claude and "ipadcu button", by the name it is copied to. The files in $KEEP_ROOT/do tell it how to behave.
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <unistd.h>
static char p[600];
static const char *at(const char *name) { snprintf(p, sizeof p, "%s/%s", getenv("KEEP_ROOT"), name); return p; }
static int told(const char *what) { char n[64]; snprintf(n, sizeof n, "do/%s", what); return !access(at(n), F_OK); }
int main(int argc, char **argv) {
    if (argc < 2 || strcmp(argv[1], "button")) for (;;) pause();
    FILE *f = fopen(at("starts"), "a"); fprintf(f, "%d\n", getpid()); fclose(f);
    if (told("crash")) abort();
    if (told("off")) return 3;
    int lock = open(at("button.lock"), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (flock(lock, LOCK_EX | LOCK_NB)) return 5;
    ftruncate(lock, 0); dprintf(lock, "%d\n", getpid());
    if (told("early")) { unlink(p); puts("drawing"); puts("lost it should be on the screen and is not"); return 4; }
    puts("visible"); fflush(stdout);
    char b[64]; ssize_t n;
    while ((n = read(0, b, sizeof b)) > 0) {
        if (told("hang")) { for (;;) pause(); }
        f = fopen(at("asked"), "a"); fputs("?\n", f); fclose(f);
        puts("visible"); fflush(stdout);
    }
    if (told("stuck")) for (;;) pause();
    return 0;
}
