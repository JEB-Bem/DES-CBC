# DES-Attack

这是一个用于练习的 DES 实现项目，重点是帮助你理解分组密码的基本流程：

- 密钥置换与轮密钥生成
- Feistel 结构
- S 盒替换与扩散
- CBC 模式下的加密与解密

项目里已经给出了核心代码框架和测试用例，你需要根据 `des.py` 中的注释和 `TODO` 逐步完成实现。

## 项目结构

- `des.py`：DES 加密器的主体实现，包含置换、轮密钥、加密、解密等逻辑。
- `tests.py`：单元测试，用来检查你写的函数是否符合预期。

## 如何运行

如果你使用 `uv`：

```bash
uv sync  # 将会安装 pycryptodome 便于你的调试
uv run python -m unittest -v  # unittest
uv run des.py  # doctest
```

如果你使用系统 Python：

```bash
pip install -r requirements.txt
python -m unittest -v
python des.py
```
