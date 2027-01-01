#include "mixer.h"

class MixBox {
public:
    int add(int a, int b)
    {
        return a + b;
    }
};

extern "C" int mix_pair(int a, int b, int *out)
{
    MixBox box;
    if (out == 0) {
        return -1;
    }
    *out = box.add(a, b);
    return 0;
}
