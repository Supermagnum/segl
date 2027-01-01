interface Reader {
    int read();
}

final class Counter implements Reader {
    private Integer value;

    Counter(Integer value) {
        this.value = value;
    }

    public int read() {
        if (value == null) {
            throw new IllegalStateException();
        }
        return value;
    }
}
