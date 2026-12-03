import unittest
class T(unittest.TestCase):
    def test_a(self): pass
    @unittest.skip("intentional skip (gate self-test)")
    def test_b(self): pass
