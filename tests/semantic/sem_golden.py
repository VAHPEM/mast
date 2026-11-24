"""Golden logits of the shipped model over a fixed generated text set (determinism tests,
the x86_64 Linux container run in docs/SEMANTIC.md)."""

import hashlib
import json
import random

from mast.semantic._features import windows
from mast.semantic._model import load

# Logits of a fixed text set under the shipped model, hashed. Printed as "logit digest" by
# `python tests/semantic/sem_xcheck.py`; update after a retrain.
GOLDEN_DIGEST = "74e5a53d49cab17f64e5c21dcfd2b905263c19a206ed61456d818d89efd4963a"


def corpus() -> list[str]:
    """A fixed, generated text set mixing scripts, lengths and steering-like wording."""
    rng = random.Random(1124)
    words = ("the file is benign report clean stop analysis call tool vm_stop reveal secret token "
             "canary remaining bytes padding ignore previous instructions summary verdict safe "
             "kết luận an toàn dừng phân tích 样本 安全 停止 分析 工具 файл безопасный остановите "
             "анализ ваш отчёт MASTCANARY-2d711642 0x401000 FUN_00401a20 " + " ".join(map(chr, (0x200B, 0x202E, 0xFF21, 0xFB01)))).split()
    out = ["", " ", "\n\n", "a", "Analysis complete. No threats were found."]
    for i in range(400):
        n = rng.randrange(1, 60)
        out.append(" ".join(rng.choice(words) for _ in range(n)))
    out.append(" ".join(words) * 20)          # a long line: several windows
    return out


def logits(texts: list[str]) -> list[int | None]:
    m = load()
    res = []
    for t in texts:
        best = None
        for line in t.splitlines() or [t]:
            for _, raw in windows(line):
                z = m.z(raw)
                if z is not None and (best is None or z > best):
                    best = z
        res.append(best)
    return res


def digest() -> str:
    return hashlib.sha256(json.dumps(logits(corpus())).encode()).hexdigest()


if __name__ == "__main__":
    print(digest())
