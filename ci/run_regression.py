import unittest
s = unittest.defaultTestLoader.discover('tests/unit')
if s.countTestCases()!=191: raise SystemExit('BLOCKED: Expected 191 tests')
r = unittest.TextTestRunner(verbosity=1).run(s)
if not r.wasSuccessful() or r.skipped or r.expectedFailures or r.testsRun!=191:
    raise SystemExit('BLOCKED: Installed regression failed')
print('INSTALLED REGRESSION: 191/191 PASS')
