import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import polld  # noqa: E402


class DefaultRequestTest(unittest.TestCase):
    def test_request_without_configured_topics(self):
        self.assertEqual(
            getattr(polld, "REQUEST", None),
            b"GET nodeinfo statistics neighbours wireguard",
        )


if __name__ == "__main__":
    unittest.main()
