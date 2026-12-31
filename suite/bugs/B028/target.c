/* Thumbnailer: a header gives width and height (16-bit little endian); the canvas holds four
   bytes per pixel and starts grey. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

void emit(const void *p, size_t n);

int entry(const unsigned char *data, size_t size)
{
    if (size < 4)
        return -1;
    uint16_t width = (uint16_t)(data[0] | data[1] << 8);
    uint16_t height = (uint16_t)(data[2] | data[3] << 8);
    if (width == 0 || height == 0 || width > 256 || height > 256)
        return -1;
    uint16_t bytes = width * height * 4;
    unsigned char *canvas = malloc(bytes);
    if (!canvas)
        return -1;
    for (uint32_t y = 0; y < height; y++)
        for (uint32_t x = 0; x < width; x++)
            memset(canvas + (y * width + x) * 4, 0x7f, 4);
    emit(canvas, bytes < 8 ? bytes : 8);
    free(canvas);
    return (int)bytes;
}
