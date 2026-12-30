"""JSON Schema の読み込みと検証。schemas/ で使っているキーワードだけを扱う。"""
from __future__ import annotations

import json
import re
from pathlib import Path

_DIR = Path(__file__).parent / "schemas"
_TYPES = {"object": dict, "array": list, "string": str, "null": type(None), "boolean": bool}
_KEYWORDS = frozenset({
    "$schema", "$id", "$defs", "$ref", "title", "description", "type", "enum", "required",
    "properties", "additionalProperties", "items", "maxItems", "minLength", "maxLength",
    "pattern", "minimum",
})


def load(name: str) -> dict:
    return json.loads((_DIR / name).read_text(encoding="utf-8"))


def for_cli(schema: dict) -> dict:
    """--json-schema に渡す形。CLI は $schema の参照先を解決できず、付いていると起動しない。"""
    return {k: v for k, v in schema.items() if k not in ("$schema", "$id")}


def _is_type(value, name: str) -> bool:
    if name == "integer":
        return type(value) is int
    return isinstance(value, _TYPES[name])


def errors(value, schema: dict, root: dict | None = None, path: str = "$") -> list[str]:
    """違反の一覧を返す。空なら適合。文面には値を含めない(出力の中身を信頼しないため)。"""
    root = schema if root is None else root
    unknown = set(schema) - _KEYWORDS
    if unknown:     # 黙って無視すると、検証したつもりで素通しになる
        raise ValueError(f"未対応のキーワード: {', '.join(sorted(unknown))}")
    if "$ref" in schema:
        return errors(value, root["$defs"][schema["$ref"].removeprefix("#/$defs/")], root, path)

    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_is_type(value, t) for t in types):
            return [f"{path}: 型が {' | '.join(types)} でない"]
    found = []
    if "enum" in schema and value not in schema["enum"]:
        found.append(f"{path}: 許可された値でない")
    if isinstance(value, str):
        if len(value) < schema.get("minLength", 0):
            found.append(f"{path}: 短すぎる")
        if len(value) > schema.get("maxLength", len(value)):
            found.append(f"{path}: {schema['maxLength']}文字を超えている")
        if "pattern" in schema and not re.search(schema["pattern"], value):
            found.append(f"{path}: 形式が {schema['pattern']} に合わない")
    elif type(value) is int:
        if value < schema.get("minimum", value):
            found.append(f"{path}: {schema['minimum']} 未満")
    elif isinstance(value, list):
        if len(value) > schema.get("maxItems", len(value)):
            found.append(f"{path}: {schema['maxItems']}件を超えている")
        for i, item in enumerate(value):
            found += errors(item, schema.get("items", {}), root, f"{path}[{i}]")
    elif isinstance(value, dict):
        props = schema.get("properties", {})
        found += [f"{path}.{k}: 必須の項目がない" for k in schema.get("required", ())
                  if k not in value]
        if schema.get("additionalProperties") is False and set(value) - set(props):
            found.append(f"{path}: 定義にない項目がある")
        for k, sub in props.items():
            if k in value:
                found += errors(value[k], sub, root, f"{path}.{k}")
    return found
