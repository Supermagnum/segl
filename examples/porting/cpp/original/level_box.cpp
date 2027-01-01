class LevelBox {
public:
    explicit LevelBox(int limit) : limit_(limit), value_(0) {}

    int set(int value)
    {
        if (value < 0 || value > limit_) {
            throw 1;
        }
        value_ = value;
        return value_;
    }

    int value() const
    {
        return value_;
    }

private:
    int limit_;
    int value_;
};
