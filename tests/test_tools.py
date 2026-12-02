"""The developer tools run: `scripts/compare_masking.py` against the checked-out revision.

Run from the repo root: python -m unittest discover tests
"""
import os
import shutil
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@unittest.skipUnless(shutil.which('git') and os.path.exists(os.path.join(ROOT, '.git')), 'needs a git checkout')
class CompareMasking(unittest.TestCase):
    def run_tool(self, *args):
        return subprocess.run([sys.executable, os.path.join(ROOT, 'scripts', 'compare_masking.py'), *args],
                              capture_output=True, text=True, encoding='utf-8', timeout=300)

    def test_reports_against_head(self):
        p = self.run_tool('HEAD')
        self.assertEqual(p.returncode, 0, p.stderr)
        last = p.stdout.strip().splitlines()[-1]
        self.assertRegex(last, r'^\d+ inputs x 5 modes against HEAD: \d+ differences, \d+ of them print')
        self.assertGreater(int(last.split()[0]), 300)       # the test strings were found

    def test_unknown_revision_is_an_error(self):
        p = self.run_tool('no-such-revision')
        self.assertNotEqual(p.returncode, 0)
        self.assertIn('cannot read no-such-revision', p.stderr)


if __name__ == '__main__':
    unittest.main()
