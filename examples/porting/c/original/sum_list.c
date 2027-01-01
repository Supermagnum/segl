#include <stddef.h>

int sum_list(const int *xs, size_t n, int *out)
{
    size_t i;
    int sum = 0;

    if (xs == NULL || out == NULL) {
        return -1;
    }
    if (n == 0 || n > 8) {
        return -2;
    }
    for (i = 0; i < n; i++) {
        sum += xs[i];
    }
    *out = sum;
    return 0;
}
