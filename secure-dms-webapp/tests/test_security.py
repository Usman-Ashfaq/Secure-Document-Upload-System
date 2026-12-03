"""unittest wrapper: `python -m unittest discover -s tests -v` (no third-party packages needed)."""
import shutil
import unittest

from tests import security_scenarios as sc


class SecurityScenarios(unittest.TestCase):
    def _run(self, fn):
        env = sc.Env()
        try:
            result = fn(env)
        finally:
            env.close()
            shutil.rmtree(env.tmp, ignore_errors=True)
        self.assertTrue(result.passed, f"{result.name}: {result.actual}\n" + "\n".join(result.evidence))


def _make(fn):
    return lambda self: self._run(fn)


for _fn in sc.SCENARIOS:
    setattr(SecurityScenarios, f"test_{_fn.__name__}", _make(_fn))

if __name__ == "__main__":
    unittest.main()
