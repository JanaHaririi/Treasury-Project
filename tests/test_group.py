import unittest

from treasury.config import G, P, Q, is_group_element


class GroupTests(unittest.TestCase):
    def test_parameters(self):
        self.assertEqual(P.bit_length(), 2048)
        self.assertEqual(Q, (P - 1) // 2)
        self.assertEqual(pow(G, Q, P), 1)      # g generates the subgroup of order q
        self.assertEqual(pow(2, P - 1, P), 1)  # catches a typo in the copied prime

    def test_group_element_check(self):
        self.assertTrue(is_group_element(G))
        self.assertTrue(is_group_element(pow(G, 12345, P)))
        for bad in (0, 1, P - 1, P, P + 4):
            self.assertFalse(is_group_element(bad))


if __name__ == "__main__":
    unittest.main()