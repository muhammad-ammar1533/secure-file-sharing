"""Run an isolated tampering regression; never modify personal files."""
import unittest
from test_security import SecurityTests
if __name__=='__main__':
    suite=unittest.TestSuite([SecurityTests('test_nonce_ciphertext_tag_changes_rejected_and_logged'),SecurityTests('test_truncated_appended_and_swapped_ciphertext_rejected')])
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(not result.wasSuccessful())
