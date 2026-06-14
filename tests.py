"""
This is the test cases for our simple DES implement.
"""
import unittest

from des import DESCipher

#TODO Read the following code and add error message for each assert.
class TestDESCipher(unittest.TestCase):
    def test_init_invalid_length(self):
        with self.assertRaises(ValueError):
            DESCipher("1337", "beef")

    def test_init_invalid_hex(self):
        key = "hhhhhhhhhhhhhhhh"
        iv = "xxxxxxxxxxxxxxxx"
        with self.assertRaises(ValueError):
            DESCipher(key, iv)

    def test_init_valid(self):
        key = "38539b99fe1ee437"
        iv  = "0790d9a4a7463353"
        cipher = DESCipher(key, iv)
        key = bytes.fromhex(key)
        iv  = bytes.fromhex(iv)
        self.assertEqual(
            cipher.key,
            key
        )
        self.assertEqual(
            cipher.iv,
            iv
        )

    def test_base_permute(self):
        key = 0b10101100
        permutation = [1, 0, 2, 4]
        res = DESCipher._permute(key, 8, permutation)
        self.assertEqual(bin(res), '0b111')

    def test_pc1_permute(self):
        left, right = DESCipher.pc1_permute(0)
        self.assertEqual(left, 0)
        self.assertEqual(right, 0)
        left, right = DESCipher.pc1_permute((1 << 64) - 1)
        self.assertEqual(left, (1 << 28) - 1)
        self.assertEqual(right, (1 << 28) - 1)
        # 下面两个 key 仅 7、15、23、31、39、47、55、63 位不同
        key = 0b01110110_01110111_01110110_01110111_01110111_01110110_01110110_01110111
        left_1, right_1 = DESCipher.pc1_permute(key)
        key = 0b01110111_01110110_01110110_01110110_01110110_01110111_01110111_01110111
        left_2, right_2 = DESCipher.pc1_permute(key)
        self.assertEqual(left_1, left_2)
        self.assertEqual(right_1, right_2)
        # Hint: Feel free to add more test cases.

    def test_rotate(self):
        key = 0x37AC981
        key = DESCipher.rotate(key, 4)
        self.assertEqual(key, 0x7AC9813)
        key = DESCipher.rotate(key, 8)
        self.assertEqual(key, 0xC98137A)
        key = DESCipher.rotate(key, 16)
        self.assertEqual(key, 0x37AC981)

    def test_pc2_permute(self):
        key = DESCipher.pc2_permute(0, 0)
        self.assertEqual(key, 0)
        key = DESCipher.pc2_permute((1 << 28) - 1, (1 << 28) - 1)
        self.assertEqual(key, (1 << 48) - 1)
        # 下面两组 subkeys 仅丢弃掉的位不同
        left  = 0b0101010101101110011111001110
        right = 0b1101001010000101111010101000
        key_1 = DESCipher.pc2_permute(left, right)
        left  = 0b0101010111101110001111000110
        right = 0b1101000011000101111010101100
        key_2 = DESCipher.pc2_permute(left, right)
        self.assertEqual(key_1, key_2)
        # Hint: Feel free to add more test cases.

    def test_round_gene(self):
        cipher = DESCipher("0000000000000000", "FFFFFFFFFFFFFFFF")
        self.assertFalse(any(cipher.round_keys))
        cipher = DESCipher("FFFFFFFFFFFFFFFF", "FFFFFFFFFFFFFFFF")
        self.assertEqual(len(cipher.round_keys), 16)
        self.assertTrue(all(
            [len(bin(key)) == 48+2 for key in cipher.round_keys]
        ))
        # Hint: Feel free to add more test cases.

    def test_encrypt_block(self):
        #HACK: 临时替换 f, IP, IP_INV
        def fake_f(self, block, turn):
            return 0
        key = "38539b99fe1ee437"
        iv  = "0790d9a4a7463353"
        cipher = DESCipher(key, iv)
        # 为什么可以这么做？可以看看以前的序列化的培训🐶
        cipher.f = fake_f.__get__(cipher, DESCipher)
        origin_ip     = DESCipher.IP
        origin_ip_inv = DESCipher.IP_INV
        DESCipher.IP      = list(range(64))
        DESCipher.IP_INV  = list(range(64))
        message_block = int.from_bytes("leetbeef".encode("utf-8"), "big")
        answer_block  = int.from_bytes("beefleet".encode("utf-8"), "big")
        self.assertEqual(
            cipher.encrypt_block(message_block), answer_block,
            "Feistel 网络实现错误"
        )
        DESCipher.IP      = origin_ip
        DESCipher.IP_INV  = origin_ip_inv
