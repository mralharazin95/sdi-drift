import unittest
class T(unittest.TestCase):
    def test_a(self): pass
    def test_b(self): self.fail("intentional failure (gate self-test)")
