"""テスト全体で、本物の claude を起動できないようにする。必要なテストは FakeCLI に差し替える。"""
from vulnverify import llm


def _blocked(*args, **kwargs):
    raise AssertionError("テストから claude を起動しようとした")


llm.run_process = _blocked
