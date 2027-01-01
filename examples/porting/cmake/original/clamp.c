int clamp(int n, int low, int high)
{
    if (n < low) {
        return low;
    }
    if (n > high) {
        return high;
    }
    return n;
}
