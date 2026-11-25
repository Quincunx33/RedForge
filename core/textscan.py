"""Shared text helpers for source engines. Comments are not treated as code."""

from __future__ import annotations

from pathlib import Path

TEXT_EXTENSIONS = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".php", ".phtml",
    ".java", ".go", ".rs", ".c", ".h", ".hh", ".cpp", ".cc", ".hpp", ".rb",
    ".html", ".htm", ".xml", ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg",
    ".env", ".cs", ".kt", ".swift", ".sh", ".bash", ".properties", ".gradle",
    ".sql", ".md", ".txt", ".conf", ".vue", ".css", ".scss", ".tf", ".mod",
    ".sum", ".lock", ".plist", ".rules",
}

BINARY_MAGIC = (
    b"\x7fELF",
    b"MZ",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"\x00asm",
    b"PK\x03\x04",
)


def is_probably_binary(sample: bytes) -> bool:
    if b"\x00" in sample[:1024]:
        return True
    return sample.startswith(BINARY_MAGIC)


def read_text(path: Path, limit: int) -> str | None:
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if len(raw) > limit or is_probably_binary(raw[:16]):
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return raw.decode("latin-1")
        except UnicodeDecodeError:
            return None


def line_number(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def comment_mask(text: str, language: str) -> str:
    """Return text with comments replaced by spaces. Newlines stay put."""
    chars = list(text)
    i = 0
    n = len(chars)
    hash_comment = language in {"python", "yaml", "toml", "shell", "ruby", "env", "ini"}
    html_comment = language in {"html", "xml"}
    slash_comment = language in {
        "javascript", "typescript", "java", "go", "rust", "c", "cpp", "php",
        "csharp", "kotlin", "swift", "css", "scss",
    }
    while i < n:
        ch = chars[i]
        nxt = chars[i + 1] if i + 1 < n else ""
        if ch in {"'", '"', "`"} and not html_comment:
            quote = ch
            i += 1
            while i < n:
                if chars[i] == "\\":
                    i += 2
                    continue
                if chars[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if slash_comment or language == "php":
            if ch == "/" and nxt == "/":
                while i < n and chars[i] != "\n":
                    chars[i] = " "
                    i += 1
                continue
            if ch == "/" and nxt == "*":
                chars[i] = " "
                chars[i + 1] = " "
                i += 2
                while i < n - 1 and not (chars[i] == "*" and chars[i + 1] == "/"):
                    if chars[i] != "\n":
                        chars[i] = " "
                    i += 1
                if i < n - 1:
                    chars[i] = " "
                    chars[i + 1] = " "
                    i += 2
                continue
        if hash_comment and ch == "#":
            while i < n and chars[i] != "\n":
                chars[i] = " "
                i += 1
            continue
        if html_comment and ch == "<" and text.startswith("<!--", i):
            end = text.find("-->", i + 4)
            end = n if end < 0 else end + 3
            for j in range(i, end):
                if chars[j] != "\n":
                    chars[j] = " "
            i = end
            continue
        if language == "python" and ch in {"'", '"'} and text.startswith(ch * 3, i):
            end = text.find(ch * 3, i + 3)
            end = n if end < 0 else end + 3
            for j in range(i, end):
                if chars[j] != "\n":
                    chars[j] = " "
            i = end
            continue
        i += 1
    return "".join(chars)
