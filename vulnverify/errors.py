"""ツールエラー。CLI はこれを終了コード 2 に変換する。"""


class ToolError(Exception):
    """利用者に見せる文面を持つエラー。"""


class ConfigError(ToolError):
    """引数または設定ファイルの値が正しくない。"""


class InputError(ToolError):
    """スキャン対象を読めない、または入力上限を超えた。"""


class LLMStop(ToolError):
    """これ以上 LLM を呼んではいけない状態。

    resumable は、上限に達しただけで後から続きを実行できる場合に True。
    """

    def __init__(self, code: str, message: str, *, resumable: bool = False):
        super().__init__(message)
        self.code = code
        self.resumable = resumable
