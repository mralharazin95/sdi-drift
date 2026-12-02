import unittest
class T(unittest.TestCase):
    def test_a(self): raise RuntimeError("intentional error (gate self-test)")
