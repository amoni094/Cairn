#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <linux/if.h>
#include <linux/if_tun.h>

// Minimal TUN creator: opens /dev/net/tun, creates pmesh0, passes fd to parent via stdout.
// Install with: sudo install -o root -m 4755 tun-helper /usr/local/bin/privacymesh-tun-helper
int main() {
    int fd = open("/dev/net/tun", O_RDWR);
    if (fd < 0) { perror("open /dev/net/tun"); return 1; }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    strncpy(ifr.ifr_name, "pmesh0", IFNAMSIZ);
    if (ioctl(fd, TUNSETIFF, (void*)&ifr) < 0) { perror("TUNSETIFF"); close(fd); return 1; }
    // Print fd number to stdout for parent to inherit via /proc/self/fd
    printf("%d\n", fd);
    fflush(stdout);
    // Keep process alive until parent closes the inherited fd
    char buf[1]; read(STDIN_FILENO, buf, 1);
    return 0;
}
