def clamp(n, low, high):
    if n is None:
        raise ValueError("missing")
    if n < low:
        return low
    if n > high:
        return high
    return n


def find(items, key):
    for entry in items:
        if entry["key"] == key:
            return entry["value"]
    return None
