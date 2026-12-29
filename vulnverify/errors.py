"""ツールエラー。CLI はこれを終了コード 2 に変換する。"""


class ToolError(Exception):
    """利用者に見せる文面を持つエラー。"""


class ConfigError(ToolError):
    """引数または設定ファイルの値が正しくない。"""


class InputError(ToolError):
    """スキャン対象を読めない、または入力上限を超えた。"""
