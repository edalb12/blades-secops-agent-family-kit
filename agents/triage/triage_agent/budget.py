"""The per-alert budget, enforced in code."""

QUERIES, MODEL_CALLS = 6, 3


class Spent(Exception):
    def __init__(self, code):
        super().__init__(f"the alert's {code} budget is spent")
        self.code = code


class Budget:
    def __init__(self, queries=QUERIES, model_calls=MODEL_CALLS):
        self._limit = {"queries": int(queries), "model_calls": int(model_calls)}
        self._used = {"queries": 0, "model_calls": 0}

    def _take(self, kind):
        if self._used[kind] >= self._limit[kind]:
            raise Spent(kind)
        self._used[kind] += 1

    def query(self):
        self._take("queries")

    def model(self):
        self._take("model_calls")

    def left(self, kind):
        return self._limit[kind] - self._used[kind]

    def used(self):
        return dict(self._used)

    def limits(self):
        return dict(self._limit)
