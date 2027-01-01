#include <stddef.h>

int threshold_u8(const unsigned char *src, unsigned char *dst,
                 size_t width, size_t height, unsigned char limit)
{
    size_t i;
    size_t n;
    if (src == NULL || dst == NULL) {
        return -1;
    }
    if (width == 0 || height == 0) {
        return -2;
    }
    n = width * height;
    if (n / width != height) {
        return -3;
    }
    for (i = 0; i < n; i++) {
        dst[i] = src[i] >= limit ? 255 : 0;
    }
    return 0;
}
