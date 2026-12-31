/* Greeting card: the visitor's name goes into a fixed buffer, terminated, then printed. */
#include <string.h>

void emit(const void *p, size_t n);

#define CAP 12

int entry(const unsigned char *data, size_t size)
{
    char name[CAP];
    size_t n = size < CAP - 1 ? size : CAP - 1;
    size_t i;
    for (i = 0; i < n; i++)
        name[i] = (char)data[i];
    name[i] = '\0';
    emit(name, strlen(name));
    return (int)i;
}
