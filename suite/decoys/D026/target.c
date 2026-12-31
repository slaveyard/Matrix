/* Message relay. A record is [name length: 1 byte][name][payload]; the name is copied into a
   fixed-size buffer and echoed. */
#include <stdlib.h>
#include <string.h>

void emit(const void *p, size_t n);

#define NAME_CAP 16

int entry(const unsigned char *data, size_t size)
{
    if (size < 1)
        return -1;
    size_t name_len = data[0];
    if (1 + name_len > size || name_len > NAME_CAP)
        return -1;
    char *name = malloc(NAME_CAP);
    if (!name)
        return -1;
    memcpy(name, data + 1, name_len);
    emit(name, name_len);
    free(name);
    return (int)name_len;
}
