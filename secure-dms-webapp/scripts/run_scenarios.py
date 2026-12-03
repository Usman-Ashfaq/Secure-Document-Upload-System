"""Run all Part-3 security scenarios and write evidence/SECURITY_TEST_REPORT.md."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from tests.security_scenarios import render_markdown, run_all  # noqa: E402

if __name__ == "__main__":
    results = run_all()
    report = render_markdown(results)
    out = ROOT / "evidence" / "SECURITY_TEST_REPORT.md"
    out.parent.mkdir(exist_ok=True)
    out.write_text(report, encoding="utf-8")
    print(report)
    print(f"\nReport written to {out}")
    sys.exit(0 if all(r.passed for r in results) else 1)
