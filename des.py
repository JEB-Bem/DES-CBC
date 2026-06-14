class DESCipher:
    """
    DES 算法的加解密器实现

    Note:
        1. 我们只为 DES 实现 CBC Mode.
        2. 为了实现简便，我们固定了 IV，在真实实现中，你需要一个更安全的 IV
        生成方式，比如 CBC$ 或 CBC-ESSIV.
        3. 所有代码均设计为大端序，为了方便理解，你可以将 key 和 iv 都当作
        字符串来考虑
        4. 索引均为 0-indexed

    Examples:
    >>> cipher = DESCipher("e3bea8550b975db2", "39aad8113b045bd7")
    >>> cipher.encrypt("oops... hacker?").hex()
    '97fda232ea32b3c1c8bfcb445af7dcaa'

    >>> cipher = DESCipher("e3bea8550b975db2", "39aad8113b045bd7")
    >>> cipher.encrypt("bluewhale").hex()
    '325b61967473526ab862ae23985a4897'

    >>> cipher = DESCipher("e3bea8550b975db2", "39aad8113b045bd7")
    >>> cipher.encrypt("blueteam").hex()
    'a69a3a127ab79285e49e1f5bbce3d20a'

    # Substitution boxes (S-boxes)
    # Eech dimension is a box. For example, S[0] is S1 box
    >>> f"0b{DESCipher.S[0][0b101011]:04b}"
    '0b0111'

    # Permuted choice 1 (PC-1)
    # Take PC1_LEFT for example, this box chooses 28 out of 64 bits as a partial
    # subkey for round-key generation.
    # Let the original key be stored in `key`
    >>> DESCipher.PC1_LEFT[0] # Means the first bit of left half is key[56]
    56

    # Other substitution boxes are similar
    """

    PC1_LEFT = [
        56, 48, 40, 32, 24, 16, 8,
        0,  57, 49, 41, 33, 25, 17,
        9,  1,  58, 50, 42, 34, 26,
        18, 10, 2,  59, 51, 43, 35
    ]

    PC1_RIGHT = [
        62, 54, 46, 38, 30, 22, 14,
        6,  61, 53, 45, 37, 29, 21,
        13, 5,  60, 52, 44, 36, 28,
        20, 12, 4,  27, 19, 11, 3
    ]

    PC2 = [
        13, 16, 10, 23, 0,  4,  2,  27,
        14, 5,  20, 9,  22, 18, 11, 3,
        25, 7,  15, 6,  26, 19, 12, 1,
        40, 51, 30, 36, 46, 54, 29, 39,
        50, 44, 32, 47, 43, 48, 38, 55,
        33, 52, 45, 41, 49, 35, 28, 31
    ]

    BITS_ROTATIONS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]

    IP = [
        57, 49, 41, 33, 25, 17, 9,  1,
        59, 51, 43, 35, 27, 19, 11, 3,
        61, 53, 45, 37, 29, 21, 13, 5,
        63, 55, 47, 39, 31, 23, 15, 7,
        56, 48, 40, 32, 24, 16, 8,  0,
        58, 50, 42, 34, 26, 18, 10, 2,
        60, 52, 44, 36, 28, 20, 12, 4,
        62, 54, 46, 38, 30, 22, 14, 6,
    ]

    IP_INV = [
        39, 7, 47, 15, 55, 23, 63, 31,
        38, 6, 46, 14, 54, 22, 62, 30,
        37, 5, 45, 13, 53, 21, 61, 29,
        36, 4, 44, 12, 52, 20, 60, 28,
        35, 3, 43, 11, 51, 19, 59, 27,
        34, 2, 42, 10, 50, 18, 58, 26,
        33, 1, 41, 9,  49, 17, 57, 25,
        32, 0, 40, 8,  48, 16, 56, 24,
    ]

    E = [
        31, 0,   1, 2,  3,  4,  3,  4,
        5,  6,   7, 8,  7,  8,  9,  10,
        11, 12, 11, 12, 13, 14, 15, 16,
        15, 16, 17, 18, 19, 20, 19, 20,
        21, 22, 23, 24, 23, 24, 25, 26,
        27, 28, 27, 28, 29, 30, 31, 0
    ]

    P = [
        15, 6,  19, 20, 28, 11, 27, 16,
        0,  14, 22, 25, 4,  17, 30, 9,
        1,  7,  23, 13, 31, 26, 2,  8,
        18, 12, 29, 5,  21, 10, 3,  24
    ]

    S = [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11]
    ]

    def __init__(self, key_hex: str, iv_hex: str):
        """
        Initialization function for our cipher.

        Args:
            key_hex (str): 十六进制形式的密钥，长度必须为 16，不能使用 '0x' 或
            任何前缀，key_hex 将会被转换为 bytes 储存在 self.key 中.
            iv_hex (str):  十六进制形式的初始向量，长度必须为 16，不能使用 '0x'
            或任何前缀，iv_hex 将会被转换为 bytes 储存在 self.iv 中.
        """

        # TODO Milestone 1： 检查 key_hex 和 iv_hex 的长度是否合法，并在非法时
        # raise ValueError.

        # FIXME Milestone 1: 这个实现无法通过测试，请将 xxx_hex 转换为 xxx
        self.key: bytes = b''
        self.iv:  bytes  = b''

        # Generated the Round keys from self.key.
        self.round_gene()

    @staticmethod
    def _permute(block: int, size: int, permutation: list) -> int:
        """
        Apply a bit-level permutation to a block.

        Thist function is a low-level utility used internally by higer-level
        DES operations such as IP, IP_INV, PC-1, E-expansion ...

        Args:
            block (int): Input block.
            size (int): Bit-width of the input block.
            permutation (list[int]): Permutation table specifying bit positions
            to select

        Returns:
            int: The permuted block.
        """
        res = 0
        for i in permutation:
            # FIXME Milestone 2: 下面的实现有一个错误，请修复它
            res = (res << 1) | ((block >> (size - i)) & 1)
        return res


    @staticmethod
    def pc1_permute(key: int) -> tuple[int, int]:
        """
        PC1 置换，从 64bits 密钥中选择 56 bits，剩下 8 位一般会被丢弃，也可以用
        作奇偶校验（我们不会进行奇偶校验，常见的实现一般也不会进行这一步）

        Args:
            key (int): 用户传入的初始主密钥（64-bit）

        Returns:
            left (int):  用于第一次及之后轮密钥生成的左半部分
            right (int): 用于第一次及之后轮密钥生成的右半部分
        """
        return (DESCipher._permute(key, 64, DESCipher.PC1_LEFT),
                DESCipher._permute(key, 64, []))  # TODO Milestone 3: Replace `[]` with the
                                                  # correct expression

    @staticmethod
    def rotate(key: int, num: int) -> int:
        """
        Rotate the key left by a number of bits.

        Args:
            key (int): Input half.
            num (int): Number of Left rotations

        Returns:
            int: The rotated half.
        """
        # FIXME Milestone 3: 下面的语句有一个错误，请修复它
        return (key << num) | (key >> (28 - num))

    @staticmethod
    def pc2_permute(left: int, right: int) -> int:
        """
        Concatenate halves (left || right), then PC-2 selects the 48-bit subkey
        for each round from the 56-bit key-schedule state.

        Args:
            left (int): The left 28-bit key half.
            right (int): The right 28-bit key half.

        Returns:
            int: The Round(48-bit)
        """
        # TODO Milestone 3: Implement it.
        pass # TODO Milestone 3: Delete this line.

    def round_gene(self):
        """
        Generate 16 round keys from the original key
        Cipher 会储存从用户获得的 key (bytes)，在这个函数中，我们将首先通过
        PC-1 从主密钥中选择 56 位出来，并分成左、右两部分，然后经过 16 轮的旋转
        和 PC-2 压缩置换得到最终轮密钥（Round）.
        """
        left, right = DESCipher.pc1_permute(int.from_bytes(self.key, "big"))
        self.round_keys = list()
        for i in range(16):
            # TODO Milestone 3: Implement it.
            pass # TODO Milestone 3: Delete this line.

    def f(self, block: int, turn: int) -> int:
        """
        Feistel(F) function
        1. 扩展 32 位明文/密文/中间块为 48 位 Block
        2. 使用轮密钥混淆 Block
        3. S-box 非线性代换 Block 得到 32 位 Result
        4. 对 Result 做 P-box 置换，使每个 S-box 的输出位分散到下一轮多个 S-box 的输入中

        Args:
            block (int): 32-bit right half-block.
            turn (int): Specify which round key to use.
        """
        block = DESCipher._permute(block, 32, DESCipher.E) ^ self.round_keys[turn]

        result = 0
        for i in range(0, 8):
            # TODO Milestone 4: Complete it.
            # chunk(yxxxxy) -> index(yyxxxx)
            chunk = 0      # TODO: Replace `0` with the correct expression.
            index = chunk  # TODO: Replace `chunk` with the correct expression.

            # See Exmaples for DESCipher
            chunk = DESCipher.S[i][index]
            result = 0     # TODO: Replace `0` with the correct expression.

        return DESCipher._permute(result, 32, DESCipher.P)

    def encrypt_block(self, message_block: int) -> int:
        """
        Encrypt each block.
        Divide the message block into two halves and iteratively process them
        through 16 Feistel rounds.

        Args:
            message_block (int): Input 64-bit block.

        Returns:
            int: Encrypted block.
        """
        # TODO Milestone 5: Implement it.
        pass  # TODO Milestone 5: Delete this line.

    def encrypt(self, plaintext: str) -> bytes:
        """
        加密明文

        Args:
            plaintext (str): 一个 UTF-8 明文文本

        Returns:
            bytes: 加密后的密文字节流
        """
        # TODO Milestone 6: Process plaintext into blocks

        # TODO Milestone 6: 请自行添加一个 pad() 方法，并使用 unittest 测试它
        #       注意，我们没有提供 pad 方法的测试用例！

        blocks = []
        result = bytes()
        encrypted_block = int.from_bytes(self.iv, "big")
        for block in blocks:
            encrypted_block = self.encrypt_block(
                int.from_bytes(block, "big") ^ encrypted_block
            )
            result += encrypted_block.to_bytes(8, "big")

        return result

    def decrypt_block(self, encrypted_block: int) -> int:
        """
        Decrypt each block.
        Similar to `encrypt_block`

        Args:
            encrypted_block (int): Input 64-bit block.

        Returns:
            int: Decrypted block.
        """
        # TODO Milestone 7: Implement this function
        pass    # TODO: Delete this line

    def decrypt(self, cipher: bytes):
        """
        解密密文

        Args:
            cihper(bytes): 待解密的密文

        Returns:
            解密后的明文字节流
        """
        # TODO Milestone 7: Implement this function
        pass    # TODO: Delete this line

if __name__ == "__main__":
    import doctest
    doctest.testmod()
