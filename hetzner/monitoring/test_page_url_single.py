"""The workflow's one-page-URL check passes one URL and fails two.

ci-config-validate.yml publishes to the page receivers' ntfy URL, and it refuses a
rendered Alertmanager config whose page receivers post to two different ntfy URLs.
The check is the `page_url=` line (`sort -u`) and the `wc -l` line after it. This test
reads those lines from the workflow itself, not a copy, and runs them in a shell on
fixture Alertmanager configs. The last case swaps `sort -u` for `head -1` to show the
two-URL case then gets through, so the test is what catches that edit.
"""

import pathlib
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW = REPO / ".github" / "workflows" / "ci-config-validate.yml"
PAGE_URL_LINE = "page_url=$(grep -o"
COUNT_LINE = '[ "$(wc -l'
SORT_UNIQUE = "sort -u"


def _check_lines() -> str:
    lines = WORKFLOW.read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(lines) if PAGE_URL_LINE in line)
    end = next(i for i in range(start, len(lines)) if COUNT_LINE in lines[i])
    return "\n".join(line.strip() for line in lines[start : end + 1]) + "\n"


def _receiver(url: str) -> str:
    return f"      - url: '{url}'\n"


def _config(urls: list[str]) -> str:
    return "receivers:\n" + "".join(_receiver(url) for url in urls)


SAME_URL = "http://ntfy:80/branchleft-pages?template=alertmanager&priority=5"
OTHER_URL = "http://ntfy:80/branchleft-pages?template=alertmanager&priority=4"


class PageUrlSingleTest(unittest.TestCase):
    def _run_check(self, config: str, check: str) -> int:
        # The fixture is removed by walking it with absolute paths. shutil.rmtree
        # (which TemporaryDirectory uses) opens the fixture's `hetzner` entry by its
        # bare name, and trace_reads then mistakes it for a read of the repo's hetzner/.
        root = pathlib.Path(tempfile.mkdtemp())
        try:
            alertmanager = root / "hetzner" / "monitoring" / "stack" / "alertmanager"
            alertmanager.mkdir(parents=True)
            (alertmanager / "alertmanager.yml").write_text(config, encoding="utf-8")
            completed = subprocess.run(
                ["bash", "-eo", "pipefail", "-c", check],
                cwd=root,
                capture_output=True,
                text=True,
                check=False,
            )
            return completed.returncode
        finally:
            for path in sorted(root.rglob("*"), key=lambda p: len(p.parts), reverse=True):
                if path.is_dir() and not path.is_symlink():
                    path.rmdir()
                else:
                    path.unlink()
            root.rmdir()

    def test_several_receivers_sharing_one_url_pass(self) -> None:
        config = _config([SAME_URL, SAME_URL, SAME_URL])
        self.assertEqual(self._run_check(config, _check_lines()), 0)

    def test_two_different_urls_fail(self) -> None:
        config = _config([SAME_URL, OTHER_URL])
        self.assertNotEqual(self._run_check(config, _check_lines()), 0)

    def test_no_page_url_fails(self) -> None:
        config = _config([])
        self.assertNotEqual(self._run_check(config, _check_lines()), 0)

    def test_head_instead_of_sort_unique_lets_two_urls_through(self) -> None:
        # The sabotage: with `head -1` the count is always one, so case 2 passes.
        # This is why the test above fails on `head -1` and not on `sort -u`.
        check = _check_lines()
        self.assertIn(SORT_UNIQUE, check)
        sabotaged = check.replace(SORT_UNIQUE, "head -1")
        config = _config([SAME_URL, OTHER_URL])
        self.assertEqual(self._run_check(config, sabotaged), 0)


if __name__ == "__main__":
    unittest.main()
