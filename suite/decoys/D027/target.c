/* Device settings: a list of entries [tag][length][value...]; tag 7 carries the device name. */
#include <stddef.h>

void emit(const void *p, size_t n);

static int fits(size_t at, size_t len, size_t size)
{
    return at <= size && len <= size - at;
}

int entry(const unsigned char *data, size_t size)
{
    size_t i = 0;
    int found = 0;
    while (i + 2 <= size) {
        unsigned char tag = data[i];
        unsigned char len = data[i + 1];
        const unsigned char *value = data + i + 2;
        if (tag == 7) {
            if (!fits(i + 2, len, size))
                return -1;
            emit(value, len);
            found = 1;
        }
        i += 2 + (size_t)len;
    }
    return found;
}
