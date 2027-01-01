int clamp(int n, int low, int high);

int main(void)
{
    return clamp(-1, 0, 5) == 0 ? 0 : 1;
}
