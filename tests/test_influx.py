import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from influxdb_writer import line_protocol  # noqa: E402


class LineProtocolTest(unittest.TestCase):
    def test_types_and_escaping(self):
        point = {
            "measurement": "wire guard,x",
            "tags": {"interface": "wg 0", "peer": "a=b,c\\", "empty": ""},
            "fields": {"rx": 5, "rtt": 0.25, "up": True, "none": None, "s": 'a"b'},
        }
        self.assertEqual(
            line_protocol(point),
            "wire\\ guard\\,x,interface=wg\\ 0,peer=a\\=b\\,c\\\\ "
            'rx=5i,rtt=0.25,up=True,s="a\\"b"',
        )


if __name__ == "__main__":
    unittest.main()
