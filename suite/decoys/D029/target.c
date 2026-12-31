/* Command stream: 'n' opens a buffer, 'w' writes the next byte into it, 'c' closes it,
   'p' prints what it holds. */
#include <stdlib.h>

void emit(const void *p, size_t n);

int entry(const unsigned char *data, size_t size)
{
    unsigned char *buf = NULL;
    size_t used = 0;
    for (size_t i = 0; i < size; i++) {
        switch (data[i]) {
        case 'n':
            if (!buf) {
                buf = malloc(8);
                used = 0;
            }
            break;
        case 'w':
            if (buf && used < 8 && i + 1 < size)
                buf[used++] = data[++i];
            break;
        case 'c':
            free(buf);
            buf = NULL;
            used = 0;
            break;
        case 'p':
            if (buf)
                emit(buf, used);
            break;
        default:
            break;
        }
    }
    free(buf);
    return (int)used;
}
