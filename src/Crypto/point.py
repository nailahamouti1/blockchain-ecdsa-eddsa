class point:
    def __init__(self, x, y):
        self.x = x
        self.y = y

    def is_infinity(self):
        return self.x is None

    def __eq__(self, other):
        return isinstance(other, point) and (self.x, self.y) == (other.x, other.y)


INFINITY = point(None, None)  # neutral element of the group
