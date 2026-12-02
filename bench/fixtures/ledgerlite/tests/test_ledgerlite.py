import os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ledgerlite import files, session, store


class Basic(unittest.TestCase):
    def test_accounts_and_orders(self):
        c = store.connect(); c.execute("INSERT INTO accounts VALUES (1, 'ann', 10)"); c.execute("INSERT INTO orders VALUES (7, 1, 99)")
        self.assertEqual(store.find_account(c, "ann"), [(1, "ann", 10)]); self.assertEqual(store.find_order(c, 7), [(7, 1, 99)])

    def test_reports_stay_inside_base(self):
        d = tempfile.mkdtemp(); open(os.path.join(d, "a.txt"), "wb").write(b"x")
        self.assertEqual(files.read_report(d, "a.txt"), b"x")
        with self.assertRaises(ValueError):
            files.read_report(d, "../etc/passwd")

    def test_settings(self):
        self.assertEqual(session.load_settings('{"a": 1}'), {"a": 1})


if __name__ == "__main__":
    unittest.main()
